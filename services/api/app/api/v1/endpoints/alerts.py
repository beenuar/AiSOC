"""Alert management endpoints."""

import json
import logging
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import String as SAString
from sqlalchemy import and_, cast, func, or_, select, text, update
from sqlalchemy.exc import IntegrityError

from app.api.v1.deps import AuthUser, DBSession, require_permission
from app.db.rls import TenantDBSession
from app.models.alert import Alert
from app.services import dlp_finding as dlp_finding_svc
from app.services.alert_bulk_close import (
    DEFAULT_MAX_COUNT,
    MAX_BULK_CLOSE_LIMIT,
    BulkCloseEmpty,
    BulkCloseOverMatch,
    bulk_close_alerts,
)
from app.services.alert_entity_filter import AlertEntityType, entity_filter
from app.services.alert_queue import (
    AlertAlreadyClaimedError,
    AlertNotFoundError,
    QueueResponse,
    build_queue,
    claim_alert,
    severity_rank_expr,
)
from app.services.alert_rail import (
    MiniTimelineEvent,
    RecommendedAction,
    RelatedEntity,
    build_rail_envelope,
)
from app.services.alert_status import is_resolved, is_unresolved, unresolved_filter
from app.services.audit import emit_audit
from app.services.event_sanitiser import (
    SubmitPayloadTooLarge,
    sanitise_event_batch,
)
from app.services.narrative_loader import build_narrative
from app.services.narrative_projection import project_alert_to_narrative_inputs
from app.services.timestamp_bounds import coerce_with_bounds, now_utc

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/alerts", tags=["alerts"])

# ─── idempotency-key validation ─────────────────────────────────────────────
# Per RFC draft "The Idempotency-Key HTTP Header Field", clients pick an
# opaque key. We restrict the alphabet so the key can be stored as TEXT
# without breaking the DB column (128 chars, ASCII-safe, no whitespace).
# Anything else is a 400 — better to reject early than mint a partial
# row that can't be looked up on retry.
_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:\-]{8,128}$")


def _log_safe(value: str | None) -> str | None:
    """Strip CR/LF from a user-supplied string before it enters a log record.

    The idempotency key and ``connector_type`` are validated upstream
    (regex / Pydantic) and cannot in practice contain newlines, but static
    analysis (CodeQL ``py/log-injection``) does not recognise the regex as
    a sanitiser. This helper makes the cleansing explicit so the taint
    tracker treats the value as safe, while remaining a no-op for any
    well-formed input.
    """
    if value is None:
        return None
    return value.replace("\r", "").replace("\n", " ")


class AlertResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    title: str
    description: str | None
    severity: str
    status: str
    priority: int
    category: str | None
    mitre_tactics: list
    mitre_techniques: list
    connector_type: str | None
    ai_score: float | None
    ai_summary: str | None
    ai_recommendations: list
    # Fusion confidence (W3). `confidence` is an integer 0-100; the band is
    # carried in `confidence_label` (high/medium/low) and the contributing
    # factors in `confidence_rationale`. All three can be NULL for legacy
    # alerts created before the fusion service emitted confidence.
    confidence: int | None = None
    confidence_label: str | None = None
    confidence_rationale: list | None = None
    disposition: str | None = None
    # Calibrated closure scorer output at verdict time (NULL = not scored).
    closure_score: float | None = None
    closure_score_model_version: int | None = None
    # Anonymizer or hosting class of the source address, stamped at ingest
    # from a pinned local dataset (depth plan wave 2, 1.6). NULL means the
    # dataset had no entry, which is the ordinary case: three of the five
    # classes ship with no records. The console renders NULL as nothing at
    # all rather than as a reassuring "not an anonymizer" chip, and the
    # dataset version is sent with it so a six-month-old alert can be dated.
    src_ip_class: str | None = None
    src_ip_class_dataset_version: str | None = None
    affected_ips: list
    affected_hosts: list
    affected_users: list
    case_id: uuid.UUID | None
    tags: list
    event_time: datetime
    first_seen: datetime
    last_seen: datetime
    snoozed_until: datetime | None = None
    snoozed_by_id: uuid.UUID | None = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AlertDetailResponse(AlertResponse):
    """Alert response enriched with everything the Investigation Rail needs.

    The list endpoint stays on the smaller :class:`AlertResponse` shape
    to keep paginated payloads light. The detail endpoint promotes to
    this enriched shape so the rail renders without extra round-trips:

    * ``narrative`` — deterministic correlation prose. Cached on the
      ``Alert`` row by the fusion service; lazily filled by the
      endpoint when missing (legacy rows). Always a string by the
      time it leaves the API.
    * ``related_entities`` — pivotable entities grouped by
      principal / network / workflow / tenant.
    * ``mini_timeline`` — up to ``MAX_TIMELINE_EVENTS`` recent events
      merged from the case timeline and the audit log.
    * ``recommended_actions`` — normalised structured actions from
      the ResponderAgent (or the legacy list-of-strings shape).
    """

    narrative: str | None = None
    related_entities: list[RelatedEntity] = []
    mini_timeline: list[MiniTimelineEvent] = []
    recommended_actions: list[RecommendedAction] = []
    # The Raw tab reads alert.rawEvent; the parent list shape stays lean,
    # but the detail endpoint must carry the original payload or the tab
    # renders "not available" for every alert (they all have one in DB).
    raw_event: dict = {}
    # Parsed source-HIDS location info (rule id, agent, original alert id) so an
    # analyst can find the SAME event in the source console.
    wazuh_locator: dict = {}


def _mapping_section(source: dict[str, Any], key: str) -> dict[str, Any]:
    """One nested object from a raw event, or an empty dict.

    Written out rather than inlined as
    `source.get(k) if isinstance(source.get(k), dict) else {}`. That form reads
    the key twice and, more to the point, mypy cannot narrow it: the true
    branch keeps `.get()`'s `Any | None`, so every `.get()` on the result was a
    `union-attr` error even though the isinstance guard makes it safe. Seven of
    them, on code that works.
    """
    value = source.get(key)
    return value if isinstance(value, dict) else {}


def _build_wazuh_locator(raw_event: dict) -> dict:
    """Extract where-in-the-source-HIDS coordinates from a stored alert payload.

    The ingested shape varies (OCSF-envelope with raw_data string, or a
    native HIDS alert). Extract every identifier an analyst can search
    the source console by, whatever the shape, and return the non-empty subset.
    """
    raw: dict = {}
    rd = raw_event.get("raw_data")
    if isinstance(rd, str) and rd.strip().startswith("{"):
        try:
            raw = json.loads(rd)
        except Exception:  # noqa: BLE001
            raw = {}
    elif isinstance(rd, dict):
        raw = rd
    merged = {**raw, **{k: v for k, v in raw_event.items() if k != "raw_data"}}

    rule = _mapping_section(raw_event, "rule")
    agent = _mapping_section(raw_event, "agent")
    data = _mapping_section(raw_event, "data")
    finding = _mapping_section(raw_event, "finding")
    device = _mapping_section(raw_event, "device")

    candidates = {
        "wazuh_alert_id": merged.get("alert_id") or rule.get("alert_id") or finding.get("uid") or raw_event.get("id"),
        "rule_id": rule.get("id") or data.get("id") or merged.get("rule_id"),
        "rule_description": rule.get("description"),
        "agent_id": agent.get("id") or merged.get("agent_id"),
        "agent_name": agent.get("name") or merged.get("agent_name") or device.get("name"),
        "agent_ip": agent.get("ip") or merged.get("agent_ip"),
        "full_log": rule.get("full_log") or data.get("full_log") or merged.get("full_log"),
        "timestamp": raw_event.get("timestamp") or raw_event.get("time") or merged.get("timestamp"),
    }
    return {k: v for k, v in candidates.items() if v not in (None, "", {}, [])}


class AlertSnoozeRequest(BaseModel):
    """Snooze an alert from the mobile responder PWA."""

    duration_minutes: int | None = None
    until: datetime | None = None
    reason: str | None = None


class AlertFacetCounts(BaseModel):
    """Counts over the whole filtered result set, not the returned page.

    The console's Critical / High / Unresolved tiles used to be
    `alerts.filter(...)` over the 25 rows it had loaded, rendered beside a
    server-side `total` in the hundreds — so the tiles were arithmetically
    capped at the page size and changed when the analyst paged.

    Computed from the same `WHERE` clause as `total` rather than over the
    whole tenant, so all four numbers on that strip describe one set of rows.
    """

    by_severity: dict[str, int] = Field(default_factory=dict)
    by_status: dict[str, int] = Field(default_factory=dict)
    #: Resolved through `app.services.alert_status`, not by counting `new` —
    #: `triaging` and `in_progress` are outstanding work too.
    unresolved: int = 0


class AlertListResponse(BaseModel):
    items: list[AlertResponse]
    total: int
    page: int
    page_size: int
    pages: int
    facets: AlertFacetCounts = Field(default_factory=AlertFacetCounts)


#: Fields this endpoint cannot apply, mapped to the route that can.
#:
#: Each key is a real ``Alert`` column, which is why they arrive here and
#: why dropping them silently was expensive: the caller is asking for
#: something the platform does support, just not through this verb.
_ALERT_UPDATE_ELSEWHERE = {
    "disposition": "POST /api/v1/feedback/alert-override",
    "corrected_verdict": "POST /api/v1/feedback/alert-override",
    "verdict": "POST /api/v1/feedback/alert-override",
    "severity": "POST /api/v1/alerts/{alert_id}/escalate",
    "snoozed_until": "POST /api/v1/alerts/{alert_id}/snooze",
}


class AlertUpdateRequest(BaseModel):
    #: ``extra="forbid"``, because the default is ``ignore`` and this is a
    #: write endpoint. An ignored field on a read is a tolerated unknown;
    #: on a write it is a 200 reporting a change that did not happen, and
    #: nothing in the response body distinguishes the two.
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    status: str | None = None
    priority: int | None = None
    tags: list[str] | None = None
    # The queue UI releases alerts with {"assignee": null}; accept both the
    # canonical field name and that alias.
    assigned_to_id: uuid.UUID | None = Field(default=None, alias="assignee")
    case_id: uuid.UUID | None = None

    @model_validator(mode="before")
    @classmethod
    def _name_the_route_that_applies_it(cls, data: Any) -> Any:
        """Refuse an unapplicable field by name, and say where it does apply.

        ``extra="forbid"`` alone answers "Extra inputs are not permitted",
        which tells an operator their call was wrong without telling them
        what is right. Three of these fields have a route that works.
        """
        if not isinstance(data, dict):
            return data

        accepted = {"status", "priority", "tags", "assigned_to_id", "assignee", "case_id"}
        unknown = [str(key) for key in data if str(key) not in accepted]
        if not unknown:
            return data

        parts = []
        for key in sorted(unknown):
            route = _ALERT_UPDATE_ELSEWHERE.get(key)
            parts.append(f"{key} (use {route})" if route else key)
        raise ValueError(f"PATCH /alerts cannot apply: {', '.join(parts)}. It accepts only: {', '.join(sorted(accepted))}.")


class AlertStatsResponse(BaseModel):
    total: int
    by_severity: dict[str, int]
    by_status: dict[str, int]
    new_last_24h: int
    critical_open: int


class AlertSubmitRequest(BaseModel):
    """Direct-write alert submission payload.

    The founder-flow demo (`aisoc submit <file>`) and any operator who wants
    to land a hand-crafted alert on the local dev stack without a connector
    POST one of these. The body intentionally mirrors the ingest envelope
    used by real connectors so the same fixture works against either path:

        { connector_id, connector_type, source_format, events: [...] }

    The single payload synthesises one ``Alert`` row, written directly into
    the tenant's database, so the result is visible in
    ``GET /api/v1/alerts`` and the web console within the same second.
    This deliberately bypasses the Kafka detection/correlation pipeline
    (which fresh clones don't run by default) so the documented "alert in
    seconds" promise in the quickstart actually holds.
    """

    events: list[dict] = []
    connector_id: str | None = None
    connector_type: str | None = None
    source_format: str | None = None
    title: str | None = None
    description: str | None = None
    severity: str | None = None
    tags: list[str] | None = None


# Map vendor-native severity strings to the canonical AiSOC severity ladder.
# Keep this in sync with the five-tier ladder documented in AGENTS.md
# (info | low | medium | high | critical).
_SEVERITY_MAP = {
    "info": "info",
    "informational": "info",
    "debug": "info",
    "low": "low",
    "minor": "low",
    "warning": "low",
    "medium": "medium",
    "moderate": "medium",
    "warn": "medium",
    "high": "high",
    "error": "high",
    "major": "high",
    "critical": "critical",
    "crit": "critical",
    "severe": "critical",
    "fatal": "critical",
    "emergency": "critical",
}
_SEVERITY_PRIORITY = {
    "info": 10,
    "low": 30,
    "medium": 50,
    "high": 75,
    "critical": 95,
}


def _normalize_severity(raw: str | None) -> str:
    if not raw:
        return "medium"
    return _SEVERITY_MAP.get(raw.strip().lower(), "medium")


def _max_severity(values: list[str]) -> str:
    """Pick the highest severity from a list using the canonical ladder."""
    ladder = ["info", "low", "medium", "high", "critical"]
    best = "info"
    for v in values:
        if ladder.index(v) > ladder.index(best):
            best = v
    return best


def _coerce_published(event: dict, now: datetime | None = None) -> tuple[datetime | None, bool]:
    """Extract a bounded event timestamp from an OCSF / Okta-shaped dict.

    Thin wrapper around :func:`app.services.timestamp_bounds.coerce_with_bounds`
    that gives the rest of this module a stable, locally-named helper. The
    underlying function scans the canonical timestamp fields
    (``published`` / ``time`` / ``@timestamp`` / ``timestamp`` / ``eventTime``),
    parses strings, ``datetime`` objects, and Unix epochs (seconds **or**
    milliseconds), and clamps out-of-window values to the configured
    ``MIN_AGE`` / ``MAX_FUTURE`` window so a broken connector can't poison
    SLA timers with a 1970 or 2099 timestamp.

    Returns ``(datetime | None, was_clamped)`` — ``was_clamped`` is ``True``
    iff the parsed timestamp had to be pinned to a boundary, useful so the
    caller can audit-tag the resulting alert.
    """
    return coerce_with_bounds(event, now=now)


def _synthesise_alert_from_events(
    *,
    tenant_id: uuid.UUID,
    events: list[dict],
    connector_type: str | None,
    override_title: str | None,
    override_description: str | None,
    override_severity: str | None,
    override_tags: list[str] | None,
    idempotency_key: str | None = None,
) -> Alert:
    """Build a single ``Alert`` row that represents the submitted event batch.

    The shape of incoming events is intentionally loose — they may be raw
    OCSF, Okta system-log entries, or any dict with the usual suspects
    (``displayMessage``, ``severity``, ``actor``, ``client``, ``published``).
    The function extracts what it can and falls back to safe defaults.

    Callers should hand us **already sanitised** events
    (:func:`app.services.event_sanitiser.sanitise_event_batch`) so that
    bearer tokens / API keys / passwords embedded in connector payloads
    never reach ``alerts.raw_event``. We do **not** redact in here because
    we still want to surface the raw shape for diagnostics — sanitisation
    is the endpoint's responsibility, this function trusts its input.

    ``idempotency_key`` is plumbed through to the resulting ORM instance
    so the caller can persist it atomically with the row. The synthesise
    function itself does no lookup — that's the endpoint's job.
    """
    first = events[0] if events else {}

    # Title
    title = override_title or first.get("displayMessage") or first.get("eventType") or first.get("name") or "AiSOC submitted alert"

    # Severity: pick the highest in the batch unless overridden
    severities = [_normalize_severity(e.get("severity")) for e in events]
    severity = _normalize_severity(override_severity) if override_severity else (_max_severity(severities) if severities else "medium")
    priority = _SEVERITY_PRIORITY[severity]

    # Description: count + first event hint
    description = override_description or (f"Submitted via aisoc submit / API. {len(events)} event(s) in batch. First event: {title}.")

    # Affected entities
    affected_ips: list[str] = []
    affected_hosts: list[str] = []
    affected_users: list[str] = []
    earliest: datetime | None = None
    latest: datetime | None = None
    # We need a single ``now`` reference so every timestamp in the batch
    # is clamped against the same window — otherwise a batch that takes
    # 50ms to process could clamp the first event's "max future" to one
    # value and the last event's to another, which would be confusing
    # to debug and arguably wrong.
    now = now_utc()
    any_clamped = False

    for event in events:
        actor = event.get("actor") or {}
        client = event.get("client") or {}

        # User: collect candidate identifiers in priority order; skip the
        # actor entirely if *any* of them already appears in
        # ``affected_users`` (i.e. we've already recorded this person under
        # a different identifier in an earlier event).
        actor_identifiers = [
            actor[key] for key in ("alternateId", "displayName", "email", "name", "id") if isinstance(actor.get(key), str) and actor[key]
        ]
        if actor_identifiers and not any(ident in affected_users for ident in actor_identifiers):
            affected_users.append(actor_identifiers[0])

        # IP from client
        ip = client.get("ipAddress") or client.get("ip")
        if isinstance(ip, str) and ip and ip not in affected_ips:
            affected_ips.append(ip)

        # Host from client geographicalContext or client.id
        geo = client.get("geographicalContext") or {}
        host_hint = client.get("device") or client.get("id") or geo.get("city")
        if isinstance(host_hint, str) and host_hint and host_hint not in affected_hosts:
            affected_hosts.append(host_hint)

        # Timestamps — bounded against MIN_AGE / MAX_FUTURE so a broken
        # connector emitting 1970-01-01 or 2099-12-31 doesn't poison the
        # SLA timers or push the alert outside the retention window.
        ts, clamped = _coerce_published(event, now=now)
        if clamped:
            any_clamped = True
        if ts is not None:
            if earliest is None or ts < earliest:
                earliest = ts
            if latest is None or ts > latest:
                latest = ts

    event_time = latest or earliest or now
    first_seen = earliest or now
    last_seen = latest or now

    # Tags: combine override + a marker so demo alerts are recognisable.
    # When *any* event in the batch had its timestamp clamped, drop an
    # ``ts-clamped`` tag so analysts (and the audit log) can spot a
    # source-side timestamp problem without re-running the math.
    tags = list(override_tags or [])
    if "submitted" not in tags:
        tags.append("submitted")
    if connector_type and connector_type not in tags:
        tags.append(connector_type)
    if any_clamped and "ts-clamped" not in tags:
        tags.append("ts-clamped")

    return Alert(
        tenant_id=tenant_id,
        title=title,
        description=description,
        severity=severity,
        status="new",
        priority=priority,
        category="identity" if "okta" in (connector_type or "").lower() else None,
        connector_type=connector_type,
        # JSONB list columns: populate explicitly so the response model
        # validation never trips on ``None`` for fresh inserts (the
        # ``default=list`` column default only fires after a real flush
        # against Postgres, not in unit tests with a mocked session).
        mitre_tactics=[],
        mitre_techniques=[],
        ai_recommendations=[],
        affected_ips=affected_ips,
        affected_hosts=affected_hosts,
        affected_users=affected_users,
        tags=tags,
        raw_event={
            "events": events,
            "connector_type": connector_type,
            "source": "aisoc-submit-api",
            "timestamps_clamped": any_clamped,
        },
        event_time=event_time,
        first_seen=first_seen,
        last_seen=last_seen,
        created_at=now,
        updated_at=now,
        idempotency_key=idempotency_key,
    )


@router.post(
    "/submit",
    response_model=AlertResponse,
    status_code=status.HTTP_201_CREATED,
)
async def submit_alert(
    payload: AlertSubmitRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: TenantDBSession,
    idempotency_key: Annotated[
        str | None,
        Header(
            alias="Idempotency-Key",
            description=(
                "Optional opaque client-supplied key (8–128 chars, "
                "[A-Za-z0-9._:-]). When supplied, a retry of the same key "
                "for the same tenant returns the existing alert with HTTP "
                "200 instead of creating a duplicate."
            ),
        ),
    ] = None,
) -> AlertResponse:
    """Submit one alert directly from an OCSF event batch.

    This is the destination for `aisoc submit <file>` and the local-dev fast
    path documented in the quickstart. We deliberately bypass the Kafka
    detect/correlate/fuse pipeline (which fresh clones don't run by default)
    so that a hand-crafted fixture lands in the database — and therefore in
    ``GET /api/v1/alerts`` and the web console — within the same second.

    **Hardening (Batch 8 / H-5)**:

    * **Payload caps** — events are first run through
      :func:`app.services.event_sanitiser.sanitise_event_batch`, which
      enforces ``AISOC_SUBMIT_MAX_EVENTS`` (default 200), per-event size
      ``AISOC_SUBMIT_MAX_EVENT_BYTES`` (default 64 KiB), and total batch
      size ``AISOC_SUBMIT_MAX_TOTAL_BYTES`` (default 1 MiB). Violations
      return ``413 Payload Too Large`` rather than the 200 OK + truncated
      alert we used to silently emit.
    * **Secret redaction** — the sanitiser also redacts keys matching
      common secret patterns (``password``, ``token``, ``api_key``, …)
      *before* the payload is persisted to ``alerts.raw_event``, so a
      leaky connector cannot smuggle bearer tokens into the alert table
      where they would be visible to every analyst with ``alerts:read``.
    * **Idempotency** — when the client supplies an ``Idempotency-Key``
      header, the resulting alert is keyed ``(tenant_id, idempotency_key)``
      via a partial unique index (migration ``044``). A retry of the
      same key resolves to the existing row and returns HTTP ``200``
      instead of creating a duplicate, so at-least-once connectors and
      the ``aisoc submit`` CLI can retry safely on network blips.
    * **Timestamp bounds** — event timestamps outside the configured
      retention window are clamped (see
      :mod:`app.services.timestamp_bounds`); the resulting alert is
      tagged ``ts-clamped`` so analysts can see the connector misbehaved.

    Authorisation: requires ``alerts:write``. In development mode the
    auth bypass in :mod:`app.api.v1.deps` resolves to the deterministic
    demo tenant, so the documented ``aisoc submit`` CLI works against a
    fresh clone with no token plumbing.
    """
    if not payload.events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="events must be a non-empty list",
        )

    # Validate Idempotency-Key shape early so a bad header fails fast
    # and never costs us a DB round-trip. We only enforce the regex when
    # the client *supplied* a key — the column itself remains nullable.
    #
    # We also strip CR/LF immediately after the regex passes. The regex
    # already forbids those characters (the charset is [A-Za-z0-9._:-]),
    # so this is a no-op for any well-formed key, but it makes the
    # sanitisation explicit at the source. CodeQL's ``py/log-injection``
    # taint analysis does not understand regex-based validation, so
    # without this explicit ``.replace`` it keeps flagging every
    # downstream ``logger.*(extra={"idempotency_key": idempotency_key})``
    # call as a log-injection sink.
    if idempotency_key is not None:
        idempotency_key = idempotency_key.strip().replace("\r", "").replace("\n", " ")
        if not _IDEMPOTENCY_KEY_RE.match(idempotency_key):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=("Idempotency-Key must be 8–128 ASCII chars matching [A-Za-z0-9._:-]"),
            )

        # Cheap check first — if a row with this (tenant, key) already
        # exists, return it without doing any sanitisation/synthesis
        # work. This is the hot path for connector retries.
        existing = await db.execute(
            select(Alert).where(
                and_(
                    Alert.tenant_id == current_user.tenant_id,
                    Alert.idempotency_key == idempotency_key,
                )
            )
        )
        cached = existing.scalar_one_or_none()
        if cached is not None:
            logger.info(
                "alert.submitted.idempotent_hit",
                extra={
                    "alert_id": str(cached.id),
                    "tenant_id": str(cached.tenant_id),
                    "idempotency_key": _log_safe(idempotency_key),
                },
            )
            return AlertResponse.model_validate(cached)

    # Sanitise the batch: redact secrets and enforce size caps. Only the
    # *batch-length* cap raises ``SubmitPayloadTooLarge`` (translated to
    # HTTP 413) — per-event and total-bytes overruns are handled inline
    # by the sanitiser by replacing oversized payloads with a small
    # truncation marker, so one rogue event doesn't drop the rest of the
    # batch. The ``stats`` dict gives us a one-line audit summary of what
    # was redacted/truncated.
    try:
        sanitised_events, sanitise_stats = sanitise_event_batch(payload.events)
    except SubmitPayloadTooLarge as exc:
        logger.warning(
            "alert.submit.payload_too_large",
            extra={
                "tenant_id": str(current_user.tenant_id),
                "reason": str(exc),
                "raw_event_count": len(payload.events),
            },
        )
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=str(exc),
        ) from exc

    alert = _synthesise_alert_from_events(
        tenant_id=current_user.tenant_id,
        events=sanitised_events,
        connector_type=payload.connector_type,
        override_title=payload.title,
        override_description=payload.description,
        override_severity=payload.severity,
        override_tags=payload.tags,
        idempotency_key=idempotency_key,
    )

    db.add(alert)
    try:
        await db.flush()
    except IntegrityError as exc:
        # Race condition: another concurrent request landed the same
        # (tenant_id, idempotency_key) between our SELECT above and our
        # INSERT. The partial unique index from migration 044 catches
        # this — rather than 500ing, roll back and return whichever row
        # actually won the race, preserving the idempotency contract.
        await db.rollback()
        if idempotency_key is None:
            # Not an idempotency race — re-raise as a generic 500 so
            # the operator sees the real issue (e.g. NOT NULL violation
            # on a column we forgot to populate).
            logger.exception("alert.submit.integrity_error")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="failed to persist alert",
            ) from exc

        existing = await db.execute(
            select(Alert).where(
                and_(
                    Alert.tenant_id == current_user.tenant_id,
                    Alert.idempotency_key == idempotency_key,
                )
            )
        )
        cached = existing.scalar_one_or_none()
        if cached is None:
            # The unique index complained but no row is visible — this
            # really is a 500. Don't pretend it succeeded.
            logger.exception(
                "alert.submit.idempotency_race_no_row",
                extra={
                    "tenant_id": str(current_user.tenant_id),
                    "idempotency_key": _log_safe(idempotency_key),
                },
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="failed to persist alert",
            ) from exc

        logger.info(
            "alert.submitted.idempotent_race_resolved",
            extra={
                "alert_id": str(cached.id),
                "tenant_id": str(cached.tenant_id),
                "idempotency_key": _log_safe(idempotency_key),
            },
        )
        return AlertResponse.model_validate(cached)

    await db.refresh(alert)

    logger.info(
        "alert.submitted",
        extra={
            "alert_id": str(alert.id),
            "tenant_id": str(alert.tenant_id),
            "severity": alert.severity,
            "events": len(sanitised_events),
            "connector_type": _log_safe(payload.connector_type),
            "idempotency_key": _log_safe(idempotency_key),
            "timestamps_clamped": "ts-clamped" in (alert.tags or []),
            "redacted_keys": sanitise_stats.get("redacted", 0),
            "truncated_events": sanitise_stats.get("truncated", 0),
        },
    )

    return AlertResponse.model_validate(alert)


async def _alert_facets(db: Any, tenant_id: Any, filters: list[Any]) -> AlertFacetCounts:
    """Severity / status breakdown of every row the filters select.

    Two `GROUP BY`s rather than one query per tile: the console renders four
    numbers off this and a per-tile round-trip would make them individually
    stale. `unresolved` is derived from the status breakdown through the
    shared `alert_status` vocabulary so it cannot drift from the four other
    sites that already carry the rule.

    The tenant is a parameter of its own and is applied here rather than
    being left to whatever `filters` happens to contain. The caller does
    pass it, but a predicate reached through a list cannot be seen at the
    statement — not by `check_tenant_query_predicates.py` and not by the
    next reader — and a second caller that forgot it would read every
    tenant's counts while still looking correct.
    """
    scoped = [Alert.tenant_id == tenant_id, *filters]
    sev_rows = (await db.execute(select(Alert.severity, func.count()).where(and_(*scoped)).group_by(Alert.severity))).all()
    status_rows = (await db.execute(select(Alert.status, func.count()).where(and_(*scoped)).group_by(Alert.status))).all()

    by_severity = {row[0]: row[1] for row in sev_rows if row[0]}
    by_status = {row[0]: row[1] for row in status_rows if row[0]}

    return AlertFacetCounts(
        by_severity=by_severity,
        by_status=by_status,
        unresolved=sum(count for state, count in by_status.items() if is_unresolved(state)),
    )


@router.get("", response_model=AlertListResponse)
async def list_alerts(
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: TenantDBSession,
    http_request: Request,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    limit: int | None = Query(
        default=None,
        ge=1,
        le=200,
        description="Alias for `page_size`, bounded identically. Supplying both with different values is a 400.",
    ),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    unresolved_only: bool = Query(
        default=False,
        description="Restrict to unresolved alerts (alert_status.unresolved_filter: any "
        "status that is not terminal). Dashboard tiles deep-link with this so the "
        "clicked number and the resulting list answer the same question.",
    ),
    created_within_hours: Annotated[
        int | None,
        Query(ge=1, le=8760, description="Alerts created within the last N hours (created_at, not event_time)."),
    ] = None,
    disposition: str | None = Query(
        default=None,
        description="Exact-match on the triage disposition (e.g. 'needs_review'). "
        "Composable with `status`; the operator queue uses status-less + "
        "disposition=needs_review to span new+triaged escalated rows.",
    ),
    disposition_source: str | None = Query(
        default=None,
        pattern="^(ai|analyst)$",
        description="Who authored the disposition ('ai' or 'analyst'). Only "
        "meaningful together with `disposition`; lets the console isolate e.g. "
        "AI-benign verdicts that are awaiting closure.",
    ),
    fast_confirm: bool = Query(
        default=False,
        description="Band queue for the calibrated closure scorer: unresolved alerts with a "
        "closeable disposition whose closure_score sits between the active model's "
        "fast_confirm_floor and auto_close_threshold - high-confidence candidates for a "
        "one-click analyst confirm that were not auto-closed.",
    ),
    category: str | None = Query(default=None),
    assigned_to_me: bool = Query(default=False),
    search: str | None = Query(default=None),
    min_confidence: int | None = Query(default=None, ge=0, le=100),
    confidence_label: str | None = Query(default=None),
    sort: Literal["newest", "priority"] = Query(default="newest"),
    event_since: Annotated[AwareDatetime | None, Query(description="Inclusive event_time lower bound")] = None,
    event_until: Annotated[AwareDatetime | None, Query(description="Exclusive event_time upper bound")] = None,
    hostname: Annotated[str | None, Query(min_length=1, max_length=255)] = None,
    entity_type: Annotated[
        AlertEntityType | None,
        Query(description="Optional entity kind. Requires entity_value; omit to match any supported kind."),
    ] = None,
    entity_value: Annotated[
        str | None,
        Query(min_length=1, max_length=2048, description="Exact, case-sensitive entity value; surrounding whitespace is trimmed."),
    ] = None,
) -> AlertListResponse:
    """List alerts for the current tenant with filtering and pagination.

    `min_confidence` / `confidence_label` let the queue workbench (PR-5) and
    /alerts page filter on the fusion-emitted confidence signal (W3). Alerts
    that pre-date the confidence column will have NULL and therefore won't
    match either filter — that's intentional; analysts who care about
    confidence should only see alerts that actually carry the signal.

    `sort` is `newest` (created_at descending) or `priority` (severity
    descending, then created_at descending). It defaults to `newest`: this
    endpoint has generated SDK clients and "page one is the newest rows" is
    part of what they were built against, so changing the order silently
    would alter what every existing caller reads *without* altering the
    schema — which `openapi-breaking.yml` cannot detect. The console asks for
    `priority`, because a noisy low-severity source emitting faster than an
    analyst pages pushes a critical off page one and keeps it there.

    `limit` is an accepted spelling of `page_size`. Supplying both with
    different values is a 400.
    """
    # Why `limit` is declared at all (issue #1246): the route named only
    # `page_size`, and FastAPI discards an undeclared query parameter in
    # silence — `?limit=1000` neither clamped nor 422'd, it served the default
    # 25 under a 200, and `?limit=5` served 25 as well. Declaring the alias
    # with the identical `ge=1, le=200` bound makes both halves loud: an
    # in-range value takes effect, an out-of-range one is refused by the
    # validator `page_size` has always used.
    #
    # Clamping 1000 down to 200 was the other option and is the same defect in
    # better clothing — the caller is served a page size they did not ask for
    # and are not told. Two spellings that disagree are refused for the same
    # reason rather than one being picked.
    if limit is not None:
        # Presence in the raw query string, not value inequality: `page_size`
        # carries a default of 25, so `limit=5&page_size=25` is indistinguishable
        # from `limit=5` by value alone and refusing it would break the alias
        # for every caller who happens to pick the default.
        if "page_size" in http_request.query_params and limit != page_size:
            raise HTTPException(
                status_code=400,
                detail=f"`limit` ({limit}) and `page_size` ({page_size}) disagree. They are the same parameter — supply one.",
            )
        page_size = limit

    filters = [Alert.tenant_id == current_user.tenant_id]

    if entity_type is not None and entity_value is None:
        raise HTTPException(status_code=400, detail="entity_type requires entity_value")
    if entity_value is not None:
        entity_value = entity_value.strip()
        if not entity_value:
            raise HTTPException(status_code=422, detail="entity_value must not be blank")
        filters.append(entity_filter(entity_value, entity_type))

    if event_since is not None and event_until is not None and event_since >= event_until:
        raise HTTPException(status_code=400, detail="event_since must precede event_until")
    if event_since is not None:
        filters.append(Alert.event_time >= event_since)
    if event_until is not None:
        filters.append(Alert.event_time < event_until)
    if hostname is not None:
        # Production fusion writes entities; older imports may use affected_hosts.
        filters.append(or_(Alert.entities.contains([{"type": "host", "value": hostname}]), Alert.affected_hosts.contains([hostname])))

    if severity:
        filters.append(Alert.severity == severity)
    if status:
        filters.append(Alert.status == status)
    if unresolved_only:
        filters.append(unresolved_filter(Alert.status))
    if created_within_hours is not None:
        # Same timestamp column as /alerts/stats new_last_24h; event_since
        # intentionally filters event_time and cannot represent this counter.
        filters.append(Alert.created_at >= datetime.now(UTC) - timedelta(hours=created_within_hours))
    if disposition:
        filters.append(Alert.disposition == disposition)
    if disposition_source:
        filters.append(Alert.disposition_source == disposition_source)
        # A triage queue is by definition open work. `disposition=needs_review`
        # without an explicit status used to return terminal rows too: the Oct-6
        # Wazuh backfill and the agent's empty-verdict fallback (ledger.py:568)
        # left thousands of resolved/false_positive alerts stamped
        # disposition='needs_review', so the default Needs Review queue was
        # buried under closed CVE noise. Couple it to the unresolved statuses
        # unless the caller passes an explicit `status` to override.
        if disposition == "needs_review" and status is None:
            filters.append(unresolved_filter(Alert.status))
    if fast_confirm:
        # The "one click and done" band: the scorer is close but short of the
        # auto-close bar. Subqueries against the ACTIVE model so a weekly
        # refit moves the queue without touching this endpoint.
        from app.models.alert import ClosureScorerModel

        _active_floor = select(ClosureScorerModel.fast_confirm_floor).where(ClosureScorerModel.is_active).scalar_subquery()
        _active_ceiling = select(ClosureScorerModel.auto_close_threshold).where(ClosureScorerModel.is_active).scalar_subquery()
        filters.append(Alert.closure_score.isnot(None))
        filters.append(Alert.closure_score >= _active_floor)
        filters.append(Alert.closure_score < _active_ceiling)
        filters.append(Alert.disposition.in_(("benign", "likely_benign", "false_positive", "benign_true_positive")))
        filters.append(unresolved_filter(Alert.status))
    if category:
        filters.append(Alert.category == category)
    if assigned_to_me:
        filters.append(Alert.assigned_to_id == current_user.user_id)
    if search:
        # Free-text over the columns an analyst pastes into search: alert id,
        # title, rule name/id, entity-ish fields. ILIKE so case never bites;
        # `%` wrapped for substring matching. Cast id to text because the box
        # accepts pasted UUIDs.
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                Alert.title.ilike(pattern),
                Alert.description.ilike(pattern),
                Alert.rule_name.ilike(pattern),
                Alert.rule_id.ilike(pattern),
                Alert.category.ilike(pattern),
                cast(Alert.id, SAString).ilike(pattern),
            )
        )
    if min_confidence is not None:
        filters.append(Alert.confidence >= min_confidence)
    if confidence_label is not None:
        if confidence_label not in {"high", "medium", "low"}:
            # NOTE: the local `status` query parameter shadows the
            # `fastapi.status` module here, so use the literal 400.
            raise HTTPException(
                status_code=400,
                detail="confidence_label must be one of: high, medium, low",
            )
        filters.append(Alert.confidence_label == confidence_label)

    if sort not in ("newest", "priority"):
        # `Literal` makes FastAPI answer 422 before the handler runs, and
        # publishes the enum so an SDK generator knows the allowed values.
        # This guard covers the direct-call path, where `Literal` is not
        # enforced: the branch below treats anything that is not "priority"
        # as "newest", and silently serving an order the caller did not ask
        # for is how a typo becomes a buried critical.
        #
        # Literal 400 because the local `status` parameter shadows
        # `fastapi.status`, same as above.
        raise HTTPException(status_code=400, detail="sort must be one of: newest, priority")

    # Count
    count_result = await db.execute(select(func.count()).select_from(Alert).where(and_(*filters)))
    total = count_result.scalar_one()

    # Facets over the *same* filters as `total`, so the console's stat strip
    # describes one set of rows. It used to derive those tiles from the loaded
    # page, which capped them at `page_size`.
    facets = await _alert_facets(db, current_user.tenant_id, filters)

    # Fetch. `created_at` is always the final key so the order is total and
    # paging cannot repeat or skip a row.
    order_by = [Alert.created_at.desc(), Alert.id.desc()]
    if sort == "priority":
        order_by.insert(0, severity_rank_expr().asc())

    offset = (page - 1) * page_size
    result = await db.execute(select(Alert).where(and_(*filters)).order_by(*order_by).offset(offset).limit(page_size))
    alerts = result.scalars().all()

    return AlertListResponse(
        items=[AlertResponse.model_validate(a) for a in alerts],
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size,
        facets=facets,
    )


@router.get("/stats", response_model=AlertStatsResponse)
async def get_alert_stats(
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: DBSession,
) -> AlertStatsResponse:
    """Get alert statistics for the dashboard."""

    tenant_filter = Alert.tenant_id == current_user.tenant_id

    # Total count
    total_result = await db.execute(select(func.count()).select_from(Alert).where(tenant_filter))
    total = total_result.scalar_one()

    # By severity
    sev_result = await db.execute(select(Alert.severity, func.count()).where(tenant_filter).group_by(Alert.severity))
    by_severity = {row[0]: row[1] for row in sev_result.all()}

    # By status
    status_result = await db.execute(select(Alert.status, func.count()).where(tenant_filter).group_by(Alert.status))
    by_status = {row[0]: row[1] for row in status_result.all()}

    # New last 24h
    cutoff = datetime.now(UTC) - timedelta(hours=24)
    new_24h_result = await db.execute(select(func.count()).select_from(Alert).where(and_(tenant_filter, Alert.created_at >= cutoff)))
    new_last_24h = new_24h_result.scalar_one()

    # Critical open
    crit_result = await db.execute(
        select(func.count()).select_from(Alert).where(and_(tenant_filter, Alert.severity == "critical", unresolved_filter(Alert.status)))
    )
    critical_open = crit_result.scalar_one()

    return AlertStatsResponse(
        total=total,
        by_severity=by_severity,
        by_status=by_status,
        new_last_24h=new_last_24h,
        critical_open=critical_open,
    )


# NOTE: `/queue` is defined here — *before* `/{alert_id}` — on purpose.
# FastAPI matches routes top-down, so a static path must precede the
# parametric path of the same depth or the framework will route
# `GET /alerts/queue` into `get_alert(alert_id="queue")` and 422.
@router.get("/queue", response_model=QueueResponse)
async def get_alert_queue(
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: TenantDBSession,
    owner: Literal["me", "unassigned", "all"] = Query(default="all"),
    period: Literal["24h", "7d", "30d", "all"] = Query(default="all"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> QueueResponse:
    """Investigation Queue workbench feed.

    Returns the prioritised list of alerts the analyst should work on
    next: alerts assigned to them, followed by unassigned
    critical/high alerts, ordered by SLA due time.

    The endpoint also returns ``counts`` for both buckets unconditionally
    so the topbar badge and the workbench tabs can render without an
    extra round-trip.
    """
    return await build_queue(
        db,
        tenant_id=current_user.tenant_id,
        user_id=current_user.user_id,
        owner=owner,
        period=period,
        page=page,
        page_size=page_size,
    )


@router.get("/{alert_id}/dlp-finding", summary="The alert's normalized DLP finding, if it is one")
async def get_alert_dlp_finding(
    alert_id: uuid.UUID,
    db: DBSession,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    """One vocabulary over Netskope, Purview-via-Defender and the M365 audit
    trail: policy, rule, data classes, file, channel, destination and
    its class, what the DLP product itself did, user and device.

    ``finding: null`` is the honest answer for an alert that is not a DLP
    event or whose source has no profile — a finding is never synthesized.
    """
    row = (
        await db.execute(
            text("SELECT connector_type, raw_event FROM alerts WHERE id = :alert_id AND tenant_id = :tenant_id"),
            {"alert_id": str(alert_id), "tenant_id": str(current_user.tenant_id)},
        )
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    raw = row.raw_event if isinstance(row.raw_event, dict) else {}
    finding = dlp_finding_svc.normalise(str(row.connector_type or ""), raw)
    return {"alert_id": str(alert_id), "finding": finding.as_dict() if finding else None}


@router.get("/{alert_id}", response_model=AlertDetailResponse)
async def get_alert(
    alert_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    db: DBSession,
) -> AlertDetailResponse:
    """Get a single alert by ID, enriched with Investigation Rail data.

    The endpoint returns the standard alert fields plus everything the
    rail needs to render in one shot:

    * a deterministic ``narrative`` (lazily filled and persisted if the
      row was created before fusion started emitting it),
    * ``related_entities`` grouped for pivot,
    * a compact ``mini_timeline``,
    * normalised ``recommended_actions``.

    The lazy-fill is best-effort: if the narrative builder ever raises
    we log and return the alert with ``narrative=None`` so the page
    keeps rendering. The frontend already handles the null case.
    """
    result = await db.execute(select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id))
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    # ── Lazy-fill narrative for legacy rows ─────────────────────────────
    # New alerts get a narrative at fusion time. Older rows predate that
    # column being populated; the first detail-view read materialises
    # and persists one so we only pay the cost once per row.
    if not alert.narrative:
        try:
            inputs = project_alert_to_narrative_inputs(alert)
            narrative_text = build_narrative(inputs)
            if narrative_text:
                alert.narrative = narrative_text
                await db.execute(update(Alert).where(Alert.id == alert.id).values(narrative=narrative_text, updated_at=datetime.now(UTC)))
                await db.commit()
        except Exception:  # noqa: BLE001 — never let narrative kill a detail view
            logger.warning(
                "narrative lazy-fill failed for alert %s; serving without narrative",
                alert.id,
                exc_info=True,
            )

    envelope = await build_rail_envelope(db, alert)

    # ``model_validate`` against the parent class to inherit field
    # coercion, then merge the rail fields. We don't add the rail data
    # to the ORM model — keeping the envelope construction in the view
    # layer means the rail can evolve without migrations.
    payload = AlertDetailResponse.model_validate(alert)
    raw_event = alert.raw_event if isinstance(alert.raw_event, dict) else {}
    return payload.model_copy(
        update={
            "raw_event": raw_event,
            "wazuh_locator": _build_wazuh_locator(raw_event),
            "narrative": alert.narrative,
            "related_entities": envelope.related_entities,
            "mini_timeline": envelope.mini_timeline,
            "recommended_actions": envelope.recommended_actions,
        }
    )


#: Columns ``update_alert`` stamps itself rather than taking from the caller.
#:
#: Excluded from the audit payload because they are derived: ``resolved_at``
#: and ``assigned_at`` are a function of the status and assignee transitions
#: recorded beside them, and ``updated_at`` is a function of the write
#: happening at all. Recording them would pad every entry with three rows an
#: auditor has to read past to find the one decision a human made.
_AUDIT_DERIVED_COLUMNS = frozenset({"updated_at", "resolved_at", "assigned_at"})


def _audit_value(value: Any) -> Any:
    """Render a column value for the JSONB ``changes`` payload.

    ``changes`` is serialised with ``json.dumps``, which raises on the UUID and
    datetime values this table stores. A failure there aborts the transaction
    the alert update is in, so an unconvertible value would turn an audit
    improvement into a 500 on the route it was meant to make accountable.
    """
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, list):
        return [_audit_value(v) for v in value]
    return value


@router.patch("/{alert_id}", response_model=AlertResponse)
async def update_alert(
    alert_id: uuid.UUID,
    request: AlertUpdateRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: DBSession,
    http_request: Request,
) -> AlertResponse:
    """Update alert status, priority, tags, assignment, or case link.

    Emits an `alerts:update` audit event carrying a before/after payload for
    the fields this call changed.
    """
    # Until issue #1246 this route emitted nothing, so the only row a closure
    # produced came from `AuditMiddleware` — which builds its `AuditLog` with
    # no `changes` argument and labels the action from the URL. Marking a
    # critical alert as a false positive therefore recorded that *something*
    # changed and never what, which is the one thing an auditor reading that
    # line needs. The payload below is derived from `updates`, the same dict
    # that is written, rather than listed out a second time, so a column added
    # to the write cannot quietly stay out of the trail.
    result = await db.execute(select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id))
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    updates: dict = {}
    if request.status is not None:
        updates["status"] = request.status
        # `is_resolved` rather than a fourth copy of the terminal set: the
        # copy that was here omitted `fp` and `dismissed`, so an alert moved
        # to either kept a null `resolved_at` and every duration measured
        # from it silently excluded the row.
        if is_resolved(request.status):
            updates["resolved_at"] = datetime.now(UTC)
    if request.priority is not None:
        updates["priority"] = request.priority
    if request.tags is not None:
        updates["tags"] = request.tags
    # Explicit null clears the assignment (release back to the pool);
    # absent field means "leave as-is". Key presence, not value truthiness,
    # decides — `is not None` here made release a silent no-op.
    if "assigned_to_id" in request.model_fields_set or "assignee" in request.model_fields_set:
        updates["assigned_to_id"] = request.assigned_to_id
        updates["assigned_at"] = datetime.now(UTC) if request.assigned_to_id else None
    if request.case_id is not None:
        updates["case_id"] = request.case_id

    if updates:
        updates["updated_at"] = datetime.now(UTC)
        # Read the prior values off the loaded row before the write lands.
        # A Core UPDATE synchronises the session, so asking afterwards can
        # return the value we just set and record `{"from": X, "to": X}`.
        changes = {
            column: {"from": _audit_value(getattr(alert, column, None)), "to": _audit_value(value)}
            for column, value in updates.items()
            if column not in _AUDIT_DERIVED_COLUMNS
        }
        # Tenant predicate on the write as well as the read above. The read
        # already 404s another tenant's alert, so this is belt and braces
        # today — but a write scoped only by a preceding read is one reorder
        # away from being scoped by nothing.
        await db.execute(update(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id).values(**updates))
        # Same session, same transaction, committed below: the alert change
        # and the record of it land together or not at all.
        #
        # `http_request` is passed so the row carries the source IP and so
        # `AuditMiddleware` sees the mark and stands down. Without it the
        # request has two audit writers, which is what forked the chain
        # before migration 074 — and the unique index now refuses the second
        # row, so the symptom would be a *dropped* entry rather than a fork.
        await emit_audit(
            db=db,
            tenant_id=current_user.tenant_id,
            actor_id=current_user.user_id,
            actor_email=current_user.email,
            api_key_prefix=getattr(current_user, "api_key_prefix", None),
            action="alerts:update",
            resource="alert",
            resource_id=str(alert_id),
            changes=changes,
            request=http_request,
        )
        await db.commit()
        await db.refresh(alert)

    return AlertResponse.model_validate(alert)


@router.post("/{alert_id}/escalate", response_model=AlertResponse)
async def escalate_alert(
    alert_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: DBSession,
) -> AlertResponse:
    """Escalate an alert (raises severity by one level)."""
    severity_ladder = ["info", "low", "medium", "high", "critical"]

    result = await db.execute(select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id))
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    current_idx = severity_ladder.index(alert.severity) if alert.severity in severity_ladder else 2
    new_severity = severity_ladder[min(current_idx + 1, len(severity_ladder) - 1)]

    await db.execute(
        update(Alert)
        .where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id)
        .values(severity=new_severity, updated_at=datetime.now(UTC))
    )
    await db.commit()
    await db.refresh(alert)

    return AlertResponse.model_validate(alert)


@router.post("/{alert_id}/claim", response_model=AlertResponse)
async def claim_alert_endpoint(
    alert_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: TenantDBSession,
) -> AlertResponse:
    """Atomically claim an unassigned alert for the current user.

    Returns ``409 Conflict`` if the alert is already assigned to someone
    else — the claim is a compare-and-set on ``assigned_to_id``, so two
    analysts racing for the same alert never both win.
    """
    try:
        alert = await claim_alert(
            db,
            alert_id=alert_id,
            tenant_id=current_user.tenant_id,
            user_id=current_user.user_id,
        )
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except AlertAlreadyClaimedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    return AlertResponse.model_validate(alert)


@router.post("/{alert_id}/snooze", response_model=AlertResponse)
async def snooze_alert(
    alert_id: uuid.UUID,
    body: AlertSnoozeRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: TenantDBSession,
) -> AlertResponse:
    """Defer an alert for a fixed window from the mobile responder PWA.

    Either ``duration_minutes`` or ``until`` must be supplied. The alert
    re-surfaces in the queue once ``snoozed_until`` is in the past.
    """
    from datetime import timedelta

    if body.duration_minutes is None and body.until is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either duration_minutes or until must be provided",
        )

    if body.until is not None:
        snoozed_until = body.until.astimezone(UTC) if body.until.tzinfo else body.until.replace(tzinfo=UTC)
    else:
        if (body.duration_minutes or 0) <= 0 or (body.duration_minutes or 0) > 60 * 24 * 30:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="duration_minutes must be between 1 and 43200 (30 days)",
            )
        snoozed_until = datetime.now(UTC) + timedelta(minutes=body.duration_minutes or 0)

    result = await db.execute(select(Alert).where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id))
    alert = result.scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    await db.execute(
        update(Alert)
        .where(Alert.id == alert_id, Alert.tenant_id == current_user.tenant_id)
        .values(
            snoozed_until=snoozed_until,
            snoozed_by_id=current_user.user_id,
            updated_at=datetime.now(UTC),
        )
    )
    await db.commit()
    await db.refresh(alert)

    return AlertResponse.model_validate(alert)


class AlertBulkCloseRequest(BaseModel):
    """Ids or filters — never neither, never a wildcard."""

    model_config = ConfigDict(extra="forbid")

    alert_ids: list[uuid.UUID] | None = Field(default=None, max_length=MAX_BULK_CLOSE_LIMIT)
    statuses: list[str] | None = Field(default=None, max_length=10)
    severities: list[str] | None = Field(default=None, max_length=10)
    categories: list[str] | None = Field(default=None, max_length=20)
    connector_types: list[str] | None = Field(default=None, max_length=20)
    older_than: datetime | None = None
    close_status: Literal["resolved", "false_positive", "closed"] = "resolved"
    max_count: int = Field(default=DEFAULT_MAX_COUNT, ge=1, le=MAX_BULK_CLOSE_LIMIT)
    comment: str | None = Field(default=None, max_length=500)


class AlertBulkCloseResponse(BaseModel):
    matched_count: int
    closed_count: int
    close_status: str
    backup_table: str


@router.post("/bulk-close", response_model=AlertBulkCloseResponse)
async def bulk_close_alerts_endpoint(
    payload: AlertBulkCloseRequest,
    request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("alerts:write"))],
    db: DBSession,
) -> AlertBulkCloseResponse:
    """Close many alerts in one call, with a preflight guard and a snapshot.

    * Pass ``alert_ids`` for an explicit set, or filters
      (``statuses``/``severities``/``categories``/``connector_types``/
      ``older_than``) for a class of alerts. A filter without ``older_than``
      only matches still-open rows.
    * **Dry-run for free:** the first call with a ``max_count`` below the
      real match count returns ``409`` carrying ``matched_count`` — raise
      ``max_count`` past it to execute. Nothing is written on the 409.
    * Every affected row is snapshotted into a dedicated backup table
      (returned in the body) before the UPDATE commits.
    * One audit entry covers the batch (with the backup table name so the
      restore target is recorded next to the action).

    Typical noise sweep::

        POST /api/v1/alerts/bulk-close
        {"categories": ["malware", "vulnerability"],
         "severities": ["low", "informational"],
         "older_than": "2026-10-05T00:00:00Z",
         "max_count": 5000, "comment": "quarterly noise sweep"}
    """
    if not payload.alert_ids and not (
        payload.statuses or payload.severities or payload.categories or payload.connector_types or payload.older_than
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="provide alert_ids or at least one filter (statuses/severities/categories/connector_types/older_than)",
        )

    try:
        outcome = await bulk_close_alerts(
            db,
            tenant_id=current_user.tenant_id,
            actor_id=current_user.user_id,
            close_status=payload.close_status,
            alert_ids=payload.alert_ids,
            statuses=payload.statuses,
            severities=payload.severities,
            categories=payload.categories,
            connector_types=payload.connector_types,
            older_than=payload.older_than,
            max_count=payload.max_count,
            comment=payload.comment,
        )
    except BulkCloseOverMatch as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "over_match",
                "matched_count": exc.matched,
                "max_count": exc.max_count,
                "hint": "raise max_count above matched_count to confirm, or tighten the filter",
            },
        ) from exc
    except BulkCloseEmpty as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no alerts matched the given ids/filter") from exc

    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=getattr(current_user, "email", None),
        action="alerts:bulk_close",
        resource="alert",
        changes={
            "close_status": outcome["close_status"],
            "closed_count": outcome["closed_count"],
            "filters": payload.model_dump(exclude_none=True, exclude={"alert_ids"}),
            "id_count": len(payload.alert_ids or []),
            "comment": payload.comment,
            "backup_table": outcome["backup_table"],
        },
        request=request,
        api_key_prefix=getattr(current_user, "api_key_prefix", None),
    )
    await db.commit()

    return AlertBulkCloseResponse(**outcome)
