"""First-class case management (tier2-cases).

Implements the full case lifecycle: new → triaged → investigating → contained →
resolved → closed.  Each case aggregates multiple alerts, maintains an observable
graph, evidence chain, and MITRE ATT&CK coverage map.

Tenant isolation
----------------
Every query in this module is scoped by ``tenant_id = user.tenant_id``. The
``aisoc_cases`` table has carried a ``tenant_id`` column since migration 012
but the API historically did not filter by it, allowing any authenticated
caller to read or mutate another tenant's cases just by guessing a UUID (or
by guessing the short ``INC-001`` form). Companion tables
(``aisoc_case_comments``, ``aisoc_case_tasks``) gained a ``tenant_id``
column in migration 044 and are backfilled from their parent case so the
same RLS predicate applies uniformly.

The ``_resolve_case_id`` helper is also tenant-scoped — looking up
``INC-001`` for tenant A must never return tenant B's INC-001.

Endpoints
---------
* ``GET  /cases``                  List cases (filterable by status/severity/assignee).
* ``POST /cases``                  Create a new case.
* ``GET  /cases/{id}``             Retrieve a case.
* ``PATCH /cases/{id}``            Update case fields (status, severity, assignee, …).
* ``POST /cases/{id}/alerts``      Link alerts to a case.
* ``POST /cases/{id}/observables`` Add / update observable graph nodes/edges.
* ``POST /cases/{id}/comments``    Add a comment / timeline entry.
* ``GET  /cases/{id}/comments``    List comments for a case.
* ``GET  /cases/{id}/evidence``    Export the evidence chain as a structured report.
"""

from __future__ import annotations

import json
import logging
import os
import re
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, cast
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import AliasChoices, BaseModel, Field
from sqlalchemy import select, text
from starlette.concurrency import run_in_threadpool

from app.api.v1.deps import AuthUser, DBSession, require_permission
from app.core.logging import safe_log_value
from app.db.clickhouse import execute_lake_query
from app.models.investigation import (
    InvestigationArtifact,
    InvestigationEvent,
    InvestigationRun,
)
from app.services import (
    alert_status,
    case_orchestration,
    case_resolution,
    case_root_cause,
    case_status,
    evidence_custody,
)
from app.services.audit import emit_audit
from app.services.branding.resolver import resolve_branding
from app.services.case_fanout import (
    FanoutResult,
    fanout_create_case,
    fanout_status_change,
)
from app.services.case_postmortem import build_case_postmortem
from app.services.case_postmortem_html import render_case_postmortem_html
from app.services.case_summary import build_case_summary
from app.services.case_summary_html import render_case_summary_html
from app.services.incident_timeline import TimelineAlert, build_incident_timeline
from app.services.investigation_pdf import (
    PDF_UNAVAILABLE_DETAIL,
    InvestigationPdfUnavailable,
    render_investigation_html_pdf,
    render_investigation_pdf,
)
from app.services.related_cases import ObservableKind, RelatedCasesResponse, find_related_cases
from app.services.semantic_memory import remember_closed_case

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/cases", tags=["cases"])

# Every read route here took a bare AuthUser: authenticated, never authorized
# (GHSA-wwq7-2xvh-qgq6). Role users all hold `cases:read`, so nothing changes
# for them, but an API key's scopes are enforced only through
# `require_permission`, so a key minted with nothing but `alerts:read` could
# list cases and read their comments, timeline and evidence chain.
CaseReader = Annotated[AuthUser, Depends(require_permission("cases:read"))]

# The agents service owns the actual investigation orchestrator (Pillar-1).
# We keep the route surface on `/cases/{id}/investigate` and
# `/cases/{id}/investigations/{run_id}` for the web console and proxy through
# to the agents service so the front end has a single, stable API origin.
_AGENTS_URL = (os.getenv("AGENTS_SERVICE_URL") or os.getenv("AGENTS_API_URL") or "http://agents:8084").rstrip("/")

# The agents service guards its routes with require_console_or_service_auth:
# it accepts a console JWT or the shared service token paired with an explicit
# tenant header, and fails closed (401 "missing bearer credential") otherwise.
# This proxy forwards the user's *claims* but must present a credential of its
# own: the agents service does not share the API's user database. Resolve the
# same per-service token the agents service verifies (specific first, then
# shared), matching tenant_scope.resolve_service_token's precedence.
_AGENTS_SERVICE_TOKEN = (os.getenv("AISOC_AGENTS_SERVICE_TOKEN") or os.getenv("AISOC_SERVICE_TOKEN") or "").strip()


# Tight allowlist for proxied request paths. We only ever proxy to a fixed
# upstream (`_AGENTS_URL`) on a known set of investigation routes, so the
# path must be a pure relative path — no scheme, no host, no control bytes,
# no traversal sequences. This neutralises partial-SSRF (an attacker cannot
# redirect the request to a different host) and log-injection (the path
# can never contain CR/LF or other control characters).
_SAFE_PROXY_PATH_RE = re.compile(r"^/[A-Za-z0-9_\-./%]*$")


def _validate_agents_path(path: str) -> str:
    """Reject any proxied path that isn't a tightly constrained relative path."""
    if (
        not isinstance(path, str) or not _SAFE_PROXY_PATH_RE.match(path) or ".." in path or path.startswith("//")  # protocol-relative URL
    ):
        raise HTTPException(status_code=400, detail="invalid_request_path")
    return path


# ────────────────────────────────────────────────────────────────────────────
# Pydantic schemas
# ────────────────────────────────────────────────────────────────────────────

CaseStatus = Literal[
    "new",
    "triaged",
    "investigating",
    "contained",
    "resolved",
    "closed",
    # legacy/console aliases, normalized to the ladder above in update_case
    "open",
    "in_progress",
    "pending",
    "pending_closure",
    "cancelled",
]
CaseSeverity = Literal["info", "low", "medium", "high", "critical"]

# Valid forward-only state transitions
# One copy, in `case_status`. This used to be declared here and the
# metrics layer filtered on `"open"` and `"in_progress"` — states this
# machine cannot produce — so two surfaces disagreed about what a case
# status even is.
_TRANSITIONS: dict[str, set[str]] = case_status.TRANSITIONS

# The console historically spoke a second vocabulary (open/in_progress/pending/
# cancelled — see packages/types CaseStatus), so every status the UI can send
# is normalized onto the canonical ladder *before* the transition gate above
# runs. Aliases never bypass validation; they only translate the vocabulary.
_STATUS_ALIASES: dict[str, str] = {
    "open": "new",
    "in_progress": "investigating",
    "pending": "contained",
    "pending_closure": "contained",
    "cancelled": "closed",
}


def _normalize_status(status: str) -> CaseStatus:
    """Map a legacy write vocabulary onto the canonical ladder.

    Returns `CaseStatus` rather than `str` because the result is assigned back
    onto a `CaseStatus`-typed field: every alias resolves to a member of the
    ladder, and annotating it as `str` only moved the mismatch to the caller.
    """
    return cast("CaseStatus", _STATUS_ALIASES.get(status, status))


def _status_transition_ok(current: str, target: str) -> bool:
    """Upstream's canonical gate: every move must be a declared edge in
    `case_status.TRANSITIONS`. Backwards moves and undeclared skips are
    rejected; reopening goes through the explicit reopen action."""
    return target in _TRANSITIONS.get(current, set())


#: The canonical ladder, in order, for the forward-walk used by the
#: agent-launch advance.
_LADDER = list(case_status.ALL_STATUSES)


# Alert states from which launching an investigation may forward-advance an
# alert to 'investigating'. Terminal states (resolved/false_positive/closed)
# and an already-running alert are deliberately excluded: a re-run must never
# drag history backwards.
#
# Read from `alert_status` rather than retyped. This was the *second*
# hand-written copy of the alert vocabulary and the one that happened to be
# right about `triaged` while the canonical tuple was wrong, so the dashboard
# and the case workbench disagreed about whether an auto-triaged alert was
# still open. Two declarations of one vocabulary is the defect; which of them
# is correct is luck.
_ALERT_OPEN_STATUSES: tuple[str, ...] = alert_status.PRE_INVESTIGATION_STATUSES


def _forward_to_investigating_ok(current: str) -> bool:
    """Can an agent-investigation launch move this case to investigating?

    Launching an investigation is a deliberate analyst action taken *on*
    the case, so it may walk the case forward along the canonical ladder
    (new -> triaged -> investigating) in one step. What it may never do
    is move backwards, re-hit the same state, or touch a terminal case --
    reopening remains the explicit POST /reopen path.
    """
    if current not in _LADDER or current in case_status.TERMINAL_STATUSES:
        return False
    return _LADDER.index(current) < _LADDER.index(case_status.INVESTIGATING)


class CreateCaseRequest(BaseModel):
    title: str = Field(..., min_length=3)
    description: str | None = None
    severity: CaseSeverity = "medium"
    assignee: str | None = None
    alert_ids: list[uuid.UUID] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    compliance_frameworks: list[str] = Field(default_factory=list)
    tags: dict[str, str] = Field(default_factory=dict)
    sla_due_at: datetime | None = None
    # Workstream 8 — bidirectional ITSM. When the operator selects one or
    # more connector instances at create time, the API fans the new case
    # out to those external systems and persists the linkage in
    # ``case_external_refs``. Connector instances must be tenant-owned,
    # enabled, and declare ``Capability.PUSH_CASE`` (e.g. Jira,
    # ServiceNow). Empty list = case stays AiSOC-only.
    push_to_connector_ids: list[uuid.UUID] = Field(default_factory=list)


class UpdateCaseRequest(BaseModel):
    title: str | None = None
    description: str | None = None
    severity: CaseSeverity | None = None
    status: CaseStatus | None = None
    assignee: str | None = None
    mitre_techniques: list[str] | None = None
    compliance_frameworks: list[str] | None = None
    tags: dict[str, str] | None = None
    sla_due_at: datetime | None = None
    #: The next-action clock (null clears it) and the agent-run
    #: owner (null releases it). A person owner stays `assignee`.
    next_action_due_at: datetime | None = None
    owner_agent_run_id: uuid.UUID | None = None
    #: Final summary / root cause / remediation. The column has existed since
    #: migration 046 (083 on the consolidated table) and the console has
    #: always rendered a Resolution panel, but nothing could write it: this
    #: model had no field, so whatever the analyst typed was lost on reload
    #: (#1932). An empty string is a valid value (clearing the resolution).
    resolution: str | None = None


class AddAlertsRequest(BaseModel):
    alert_ids: list[uuid.UUID]


class ObservableNode(BaseModel):
    id: str
    kind: ObservableKind
    value: str
    tags: list[str] = Field(default_factory=list)


class ObservableEdge(BaseModel):
    source: str
    target: str
    relation: str


class UpdateObservablesRequest(BaseModel):
    nodes: list[ObservableNode] = Field(default_factory=list)
    edges: list[ObservableEdge] = Field(default_factory=list)


class AddCommentRequest(BaseModel):
    # `comment` is accepted as an alias because the console's
    # ``casesApi.addComment`` sent ``{"comment": ...}`` for several releases
    # while this model only read ``body`` — every post 422'd, and the
    # workspace's optimistic insert made the failure invisible (#1932).
    # Accepting both names fixes deployed consoles against a new API, while
    # the console itself now sends ``body``; new callers should prefer
    # ``body``, which is also what the response and the row column are named.
    body: str = Field(..., min_length=1, validation_alias=AliasChoices("body", "comment"))
    # `is_system` is no longer accepted from callers (GHSA-9mc5-hqgh-j6wf).
    # It was, and `case_summary` renders such a row as an unattributed
    # "System note" while the post-mortem drops it from the analyst record,
    # so any `cases:write` holder could author text the incident report
    # presents as the platform's own. System notes are written by the server
    # itself (author "aisoc"); a client still sending the field is ignored,
    # not refused.


class CaseResponse(BaseModel):
    id: uuid.UUID
    case_number: str | None = None
    title: str
    description: str | None
    severity: str
    status: str
    assignee: str | None
    mitre_techniques: list[str]
    alert_ids: list[uuid.UUID]
    observable_graph: dict[str, Any]
    evidence_chain: list[dict[str, Any]]
    compliance_frameworks: list[str]
    opened_at: datetime
    triaged_at: datetime | None
    resolved_at: datetime | None
    closed_at: datetime | None
    #: When this case was last reopened. `None` means never -- which is the
    #: honest value for every row that predates migration 090, since we
    #: cannot know whether a historical case was reopened and inventing a
    #: timestamp would be worse than saying nothing.
    reopened_at: datetime | None = None
    #: How many times. `reopened_at` is overwritten on each reopen, so it
    #: cannot tell one reopen from four.
    reopen_count: int = 0
    reopen_reason: str | None = None
    created_at: datetime
    updated_at: datetime
    created_by: str | None
    tags: dict[str, Any]
    #: See ``UpdateCaseRequest.resolution``. ``None`` means never written,
    #: which is the honest value for rows that predate the write path.
    resolution: str | None = None
    sla_due_at: datetime | None
    # Workstream 8 — populated only by ``POST /cases`` (create-time
    # fan-out) and ``PATCH /cases/{id}`` when ``status`` is changed.
    # The list is per-connector-instance and includes failures so the
    # UI can show "Jira ✓ · ServiceNow ✗ (timeout)" beside the case
    # without a follow-up GET. ``None`` (default) means "no fan-out
    # was attempted on this call" and is distinct from ``[]`` ("fan-out
    # was attempted but no connectors were selected").
    fanout_results: list[FanoutResult] | None = None


class CommentResponse(BaseModel):
    id: uuid.UUID
    case_id: uuid.UUID
    author: str | None
    body: str
    is_system: bool
    created_at: datetime


class EvidenceReport(BaseModel):
    case_id: uuid.UUID
    title: str
    severity: str
    status: str
    alert_count: int
    mitre_techniques: list[str]
    compliance_frameworks: list[str]
    evidence_chain: list[dict[str, Any]]
    generated_at: datetime


# Timeline / tasks
TaskStatus = Literal["todo", "in_progress", "done"]


class TimelineEvent(BaseModel):
    id: str
    type: str  # 'created' | 'status_change' | 'comment' | 'alert_linked' | 'task'
    timestamp: datetime
    title: str
    description: str | None = None
    actor: str | None = None


class TimelineResponse(BaseModel):
    events: list[TimelineEvent]


class CreateTaskRequest(BaseModel):
    title: str = Field(..., min_length=1)
    status: TaskStatus = "todo"
    assignee: str | None = None
    due_at: datetime | None = Field(None, alias="dueAt")

    model_config = {"populate_by_name": True}


class UpdateTaskRequest(BaseModel):
    title: str | None = None
    status: TaskStatus | None = None
    assignee: str | None = None
    due_at: datetime | None = Field(None, alias="dueAt")

    model_config = {"populate_by_name": True}


class TaskResponse(BaseModel):
    id: str
    title: str
    status: TaskStatus
    assignee: str | None = None
    due_at: datetime | None = Field(None, alias="dueAt")
    created_at: datetime = Field(..., alias="createdAt")

    model_config = {"populate_by_name": True}


def _row_to_task(row: Any) -> TaskResponse:
    return TaskResponse(
        id=str(row.id),
        title=row.title,
        status=row.status,
        assignee=row.assignee,
        dueAt=row.due_at,
        createdAt=row.created_at,
    )


# Investigation proxy schemas (forwarded to the agents service).
class InvestigateRequest(BaseModel):
    alert_summary: str | None = ""


# ────────────────────────────────────────────────────────────────────────────
# Helpers
# ────────────────────────────────────────────────────────────────────────────


def _coerce_mitre(values: Any) -> list[str]:
    """Normalize mitre_techniques to a list of technique IDs.

    Accepts list[str] or list[dict] like ``{"id": "T1041", "name": "..."}``.
    Older seed fixtures stored objects; newer ones store flat IDs.
    """
    if not values:
        return []
    out: list[str] = []
    for item in values:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict):
            tid = item.get("id") or item.get("technique_id") or item.get("name")
            if tid:
                out.append(str(tid))
    return out


def _coerce_tags(value: Any) -> dict[str, Any]:
    """aisoc_cases.tags is JSONB which may be an object or array."""
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        return {"labels": [str(v) for v in value]}
    return {}


def _row_to_case(row: Any) -> CaseResponse:
    return CaseResponse(
        id=row.id,
        case_number=getattr(row, "case_number", None),
        title=row.title,
        description=row.description,
        severity=row.severity,
        status=row.status,
        # `getattr` with a default because this mapper is also handed rows
        # from queries that select an explicit column list.
        reopened_at=getattr(row, "reopened_at", None),
        reopen_count=getattr(row, "reopen_count", 0) or 0,
        reopen_reason=getattr(row, "reopen_reason", None),
        assignee=row.assignee,
        mitre_techniques=_coerce_mitre(row.mitre_techniques),
        alert_ids=list(row.alert_ids or []),
        observable_graph=dict(row.observable_graph or {}),
        evidence_chain=list(row.evidence_chain or []),
        compliance_frameworks=list(row.compliance_frameworks or []),
        opened_at=row.opened_at,
        triaged_at=row.triaged_at,
        resolved_at=row.resolved_at,
        closed_at=row.closed_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
        created_by=row.created_by,
        tags=_coerce_tags(row.tags),
        sla_due_at=row.sla_due_at,
        # `getattr` with a default for the same reason as `reopened_at`
        # above: some callers hand this mapper rows selected with an
        # explicit column list that predates the column.
        resolution=getattr(row, "resolution", None),
    )


async def _resolve_case_id(case_id: str, db: Any, tenant_id: uuid.UUID) -> uuid.UUID:
    """Resolve a case identifier (UUID **or** human-readable case_number) to a UUID
    scoped to the caller's tenant.

    The web console and demo deeplinks use short identifiers like ``INC-001``,
    while the database primary key is a UUID. Accepting both forms here keeps
    the API ergonomic without forcing the front end to do a separate lookup.

    Tenant scoping is enforced in both branches:

    * For the UUID branch we return the parsed UUID without touching the DB;
      callers must still apply ``WHERE tenant_id = :tenant_id`` in their own
      query, which they all do. (We don't probe existence here because every
      caller does its own SELECT and would issue a redundant round-trip.)
    * For the ``case_number`` branch we look up the row with
      ``WHERE tenant_id = :tenant_id AND case_number = :case_number`` so an
      attacker can't enumerate another tenant's INC-NNN identifiers.

    Raises ``404`` if the identifier doesn't match either form within the
    caller's tenant.
    """
    case_id = (case_id or "").strip()
    if not case_id:
        raise HTTPException(status_code=404, detail="Case not found.")

    # Try UUID first — that's the canonical form. Tenant scoping is enforced
    # by the per-endpoint queries that consume the returned UUID, so we
    # don't need a DB round-trip just to validate the format.
    try:
        return uuid.UUID(case_id)
    except (ValueError, AttributeError):
        pass

    # Fall back to case_number lookup. Use a parameterized query — never
    # interpolate the raw string into SQL — and scope by tenant so the
    # short-id form can't be used as a cross-tenant oracle.
    row = (
        await db.execute(
            text(
                "SELECT id FROM aisoc_cases WHERE tenant_id = :tenant_id AND case_number = :case_number ORDER BY created_at DESC LIMIT 1"
            ).bindparams(tenant_id=tenant_id, case_number=case_id)
        )
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Case not found.")
    return row.id


# ────────────────────────────────────────────────────────────────────────────
# Endpoints
# ────────────────────────────────────────────────────────────────────────────


@router.get("", response_model=list[CaseResponse], summary="List cases")
async def list_cases(
    db: DBSession,
    user: CaseReader,
    status_filter: str | None = Query(None, alias="status"),
    severity: str | None = Query(None),
    assignee: str | None = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    search: Annotated[str | None, Query(description="Case-insensitive literal title substring")] = None,
) -> list[CaseResponse]:
    # Tenant scoping is non-optional. The aisoc_cases table has carried a
    # tenant_id column since migration 012; until P2-W1 the API simply
    # ignored it, exposing every tenant's caseload to every authenticated
    # caller. Anchor the WHERE clause on tenant_id so the filter is always
    # present even when the operator passes no other filters.
    where_clauses = ["tenant_id = :tenant_id"]
    params: dict[str, Any] = {
        "limit": limit,
        "offset": offset,
        "tenant_id": user.tenant_id,
    }
    if status_filter == "open":
        # "open" is not a stored status (the CHECK vocabulary is new/triaged/
        # investigating/contained/resolved/closed) but the update schema has
        # always accepted it as a legacy alias, and the console's add-to-case
        # picker queries it. Honouring the alias on write while string-matching
        # it on read meant `?status=open` matched zero rows on every
        # deployment, which silently killed that picker. Expand it through the
        # same predicate the rest of the product uses (case_status.is_open).
        placeholders = ", ".join(f":status_{i}" for i in range(len(case_status.OPEN_STATUSES)))
        where_clauses.append(f"status IN ({placeholders})")
        for i, value in enumerate(case_status.OPEN_STATUSES):
            params[f"status_{i}"] = value
    elif status_filter:
        where_clauses.append("status = :status")
        params["status"] = status_filter
    if severity:
        where_clauses.append("severity = :severity")
        params["severity"] = severity
    if assignee:
        where_clauses.append("assignee = :assignee")
        params["assignee"] = assignee
    if search:
        where_clauses.append("strpos(lower(title), lower(:search)) > 0")
        params["search"] = search

    q = f"""
        SELECT * FROM aisoc_cases
        WHERE {" AND ".join(where_clauses)}
        ORDER BY created_at DESC, id DESC
        LIMIT :limit OFFSET :offset
    """
    try:
        rows = await db.execute(text(q).bindparams(**params))
        return [_row_to_case(r) for r in rows.fetchall()]
    except Exception as exc:
        logger.exception("Database error in cases endpoint")
        raise HTTPException(status_code=503, detail="Database error") from exc


@router.post("", response_model=CaseResponse, status_code=status.HTTP_201_CREATED, summary="Create case")
async def create_case(
    body: CreateCaseRequest, db: DBSession, user: Annotated[AuthUser, Depends(require_permission("cases:write"))]
) -> CaseResponse:
    import json as _json

    case_id = uuid.uuid4()
    now = datetime.now(UTC)
    # Note: PostgreSQL ``::type`` casts inside text() confuse SQLAlchemy's
    # bind-parameter parser; use ``CAST(:param AS TYPE)`` so the bind survives
    # the round-trip (see also Batch 2 / hunts.py for the same gotcha).
    q = text("""
        INSERT INTO aisoc_cases (
            id, tenant_id, title, description, severity, status, assignee,
            mitre_techniques, alert_ids, compliance_frameworks, tags,
            sla_due_at, opened_at, created_at, updated_at, created_by
        ) VALUES (
            :id, :tenant_id, :title, :description, :severity, 'new', :assignee,
            CAST(:mitre AS JSONB), CAST(:alert_ids AS UUID[]),
            CAST(:frameworks AS TEXT[]), CAST(:tags AS JSONB),
            :sla, :now, :now, :now, :user
        ) RETURNING *
    """).bindparams(
        id=case_id,
        tenant_id=user.tenant_id,
        title=body.title,
        description=body.description,
        severity=body.severity,
        assignee=body.assignee,
        mitre=_json.dumps(body.mitre_techniques),
        alert_ids=list(map(str, body.alert_ids)) or [],
        frameworks=body.compliance_frameworks or [],
        tags=_json.dumps(body.tags),
        sla=body.sla_due_at,
        now=now,
        user=getattr(user, "email", None) or "system",
    )
    try:
        row = (await db.execute(q)).fetchone()
        if row is None:
            raise HTTPException(status_code=503, detail="Database error: INSERT returned no row")
        await db.commit()
    except Exception as exc:
        await db.rollback()
        logger.exception("Database error in cases endpoint")
        raise HTTPException(status_code=503, detail="Database error") from exc

    response = _row_to_case(row)

    # Workstream 8 — fan out to operator-selected ITSM connectors. The
    # case is already persisted (commit above) so a flaky Jira can't
    # block the create. ``fanout_create_case`` swallows per-backend
    # errors into the FanoutResult.status field; we only need to
    # commit the ``case_external_refs`` writes it staged.
    if body.push_to_connector_ids:
        try:
            results = await fanout_create_case(
                db,
                case_row=row,
                tenant_id=user.tenant_id,
                connector_ids=body.push_to_connector_ids,
                pushed_by=getattr(user, "email", None),
            )
            await db.commit()
            response.fanout_results = results
        except Exception:
            # Persistence of external refs failed but the AiSOC case
            # itself is fine; surface the partial result and move on.
            logger.exception("cases.create.fanout_persistence_failed case=%s", row.id)
            await db.rollback()
            response.fanout_results = []

    return response


@router.get(
    "/attention",
    summary="Open cases that are unowned or past their next-action time",
)
async def get_cases_attention(
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
) -> dict[str, Any]:
    """The operations dashboard's attention feed, and what the shift
    handoff consumes. ``owner_kind`` is person / agent_run / none;
    ``overdue_seconds`` is null until the due time has passed — null, never
    a confident zero, because "not due yet" and "due exactly now" are
    different facts."""
    rows = (
        await db.execute(
            text(
                """
                SELECT id, case_number, title, status, severity,
                       assigned_to_id, owner_agent_run_id,
                       next_action_due_at, updated_at
                FROM aisoc_cases
                WHERE tenant_id = :tenant_id
                  AND status != 'closed'
                  AND (
                        (assigned_to_id IS NULL AND owner_agent_run_id IS NULL)
                        OR next_action_due_at < now()
                      )
                ORDER BY next_action_due_at ASC NULLS LAST, updated_at ASC
                LIMIT 200
                """
            ),
            {"tenant_id": str(user.tenant_id)},
        )
    ).fetchall()
    now = datetime.now(UTC)
    cases_out: list[dict[str, Any]] = []
    for row in rows:
        if row.assigned_to_id is not None:
            owner_kind = "person"
        elif row.owner_agent_run_id is not None:
            owner_kind = "agent_run"
        else:
            owner_kind = "none"
        due = row.next_action_due_at
        overdue_seconds = None
        if due is not None and due < now:
            overdue_seconds = int((now - due).total_seconds())
        cases_out.append(
            {
                "case_id": str(row.id),
                "case_number": row.case_number,
                "title": row.title,
                "status": row.status,
                "severity": row.severity,
                "owner_kind": owner_kind,
                "owner_agent_run_id": str(row.owner_agent_run_id) if row.owner_agent_run_id else None,
                "next_action_due_at": due.isoformat() if due else None,
                "overdue_seconds": overdue_seconds,
            }
        )
    return {"cases": cases_out, "count": len(cases_out)}


async def _claim_case_for_run(db: DBSession, *, tenant_id: uuid.UUID, case_id: uuid.UUID, run_id: uuid.UUID) -> None:
    """Claim an UNOWNED case for an investigation run.

    Both ownership columns are in the predicate: an agent must never steal
    a case a person already holds, and a second run must not displace the
    first. A claim that matches nothing is a no-op, not an error.
    """
    await db.execute(
        text(
            """
            UPDATE aisoc_cases
            SET owner_agent_run_id = :run_id, updated_at = now()
            WHERE id = :case_id AND tenant_id = :tenant_id
              AND assigned_to_id IS NULL
              AND owner_agent_run_id IS NULL
            """
        ),
        {"run_id": str(run_id), "case_id": str(case_id), "tenant_id": str(tenant_id)},
    )


# Registered BEFORE the parameterized /{case_id} routes on purpose:
# Starlette matches in registration order, so a literal segment placed
# after /{case_id} is swallowed as a case id and 404s.
@router.get("/resolution-policy", summary="This tenant's resolution-contract policy")
async def get_resolution_policy(
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
) -> dict[str, Any]:
    policy = await case_resolution.fetch_policy(db, user.tenant_id)
    return {
        "configured": policy is not None,
        "policy": (policy or case_resolution.ResolutionPolicy()).model_dump(),
    }


@router.put("/resolution-policy", summary="Set this tenant's resolution-contract policy")
async def put_resolution_policy(
    body: case_resolution.ResolutionPolicy,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    """Enforcement is the tenant's deliberate choice (off by default), so
    writing the policy takes settings:write rather than cases:write — an
    analyst records facts; an admin decides whether resolve is gated."""
    await case_resolution.upsert_policy(db, user.tenant_id, body)
    await db.commit()
    return {"recorded": True, "policy": body.model_dump()}


@router.get("/{case_id}", response_model=CaseResponse, summary="Get case")
async def get_case(case_id: str, db: DBSession, user: CaseReader) -> CaseResponse:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    row = (
        await db.execute(
            text("SELECT * FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Case not found.")
    return _row_to_case(row)


class ReopenCaseRequest(BaseModel):
    """Why this case is coming back."""

    reason: str = Field(
        min_length=8,
        max_length=2000,
        description="Why the case is being reopened. Recorded on the case and in the audit log.",
    )
    #: Where it lands. Restricted to the states a case can genuinely resume
    #: in -- reopening straight to `contained` would assert a containment
    #: nobody performed on this pass.
    status: Literal["new", "triaged", "investigating"] = "investigating"


@router.post("/{case_id}/reopen", response_model=CaseResponse, summary="Reopen a closed case")
async def reopen_case(
    case_id: str,
    body: ReopenCaseRequest,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:write"))],
) -> CaseResponse:
    """Bring a terminal case back, deliberately and on the record.

    Its own route rather than a backward edge in `TRANSITIONS`. The forward-only
    machine is what makes "this case was closed" mean something, and adding
    `closed -> investigating` to the table would let an ordinary `PATCH` --
    a title edit that happens to carry a status -- walk a case backwards
    silently. `PATCH` stays forward-only.

    Three things separate this from a status change:

    * a reason is required, because an unexplained reopen is exactly what an
      auditor asks about six months later;
    * `reopen_count` increments, so a case reopened four times is
      distinguishable from one reopened once;
    * `closed_at` and `resolved_at` are cleared, because leaving them set
      would make the case terminal and active at the same time -- and every
      closure metric reads those columns.
    """
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    existing = (
        await db.execute(
            text("SELECT status, reopen_count FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(
                id=cid, tenant_id=user.tenant_id
            )
        )
    ).fetchone()
    if not existing:
        raise HTTPException(status_code=404, detail="Case not found.")

    if existing.status not in case_status.TERMINAL_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Case is {existing.status!r}, which is not a terminal state, so there is nothing "
                f"to reopen. Use PATCH to move it to {sorted(case_status.TRANSITIONS.get(existing.status, set()))}."
            ),
        )

    now = datetime.now(UTC)
    await db.execute(
        text(
            """
            UPDATE aisoc_cases
               SET status = :status,
                   reopened_at = :now,
                   reopen_count = COALESCE(reopen_count, 0) + 1,
                   reopen_reason = :reason,
                   -- Cleared deliberately: a case that is open again has not
                   -- been closed, and every closure metric reads these.
                   closed_at = NULL,
                   resolved_at = NULL,
                   updated_at = :now
             WHERE id = :id AND tenant_id = :tenant_id
            """
        ).bindparams(
            status=body.status,
            now=now,
            reason=body.reason,
            id=cid,
            tenant_id=user.tenant_id,
        )
    )
    await db.commit()

    try:
        await emit_audit(
            db=db,
            tenant_id=user.tenant_id,
            actor_id=user.user_id,
            actor_email=user.email,
            action="case.reopen",
            resource="case",
            resource_id=str(cid),
            changes={
                "from_status": existing.status,
                "to_status": body.status,
                "reason": body.reason,
                "reopen_count": (existing.reopen_count or 0) + 1,
            },
            # Which credential, not just which person. A key owned by an
            # analyst resolves to that analyst's email, so without this an
            # auditor cannot tell "Dana reopened this at her console" from "a
            # key Dana minted a year ago reopened it from a script" -- and
            # those call for different responses.
            api_key_prefix=getattr(user, "api_key_prefix", None),
        )
    except Exception:  # noqa: BLE001 - an audit failure must not undo the reopen
        # Roll the *failed audit attempt* back, not the reopen: that already
        # committed above. Without this the session stays in a failed
        # transaction and the read below raises, so an audit problem would
        # surface to the caller as the reopen itself failing -- when in fact
        # it succeeded and only the log entry did not. A live test caught
        # exactly that.
        await db.rollback()
        logger.exception("cases.reopen.audit_failed case=%s", cid)

    row = (
        await db.execute(
            text("SELECT * FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchone()
    return _row_to_case(row)


async def _enforce_resolution_contract(*, db: DBSession, user: Any, case_id: uuid.UUID, target_status: str) -> None:
    """The resolution-contract gate: `resolved` must satisfy the tenant's contract.

    One shared checker (`case_resolution.resolution_gaps`) — the war-room
    decision and the inbound ITSM mirror consult the same one, so there is
    no writer the contract does not govern. Off by default per tenant; the
    422 lists every unmet requirement, written for the analyst who reads it
    in the console toast.
    """
    if target_status != case_status.RESOLVED:
        return
    gaps = await case_resolution.resolution_gaps(db, user.tenant_id, case_id)
    if gaps:
        raise HTTPException(
            status_code=422,
            detail=(
                "This tenant's resolution contract is not satisfied: "
                + "; ".join(gaps)
                + ". Record the missing facts on the case's Resolution panel, "
                "or an admin can adjust the policy."
            ),
        )


@router.patch("/{case_id}", response_model=CaseResponse, summary="Update case")
async def update_case(
    case_id: str, body: UpdateCaseRequest, db: DBSession, user: Annotated[AuthUser, Depends(require_permission("cases:write"))]
) -> CaseResponse:
    import json as _json

    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    existing = (
        await db.execute(
            text("SELECT status FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchone()
    if not existing:
        raise HTTPException(status_code=404, detail="Case not found.")

    if body.status is not None:
        body.status = _normalize_status(body.status)
    if body.status and body.status != existing.status:
        if not _status_transition_ok(existing.status, body.status):
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Invalid status transition: {existing.status} → {body.status}. "
                    f"Allowed: {sorted(_TRANSITIONS.get(existing.status, set())) or 'none'}; "
                    "backwards moves require POST /cases/{id}/reopen."
                ),
            )
        # The ladder says the move is shaped right; the resolution
        # contract says `resolved` is earned. Same checker as the war-room
        # decision and the ITSM mirror.
        await _enforce_resolution_contract(db=db, user=user, case_id=cid, target_status=_normalize_status(body.status))

    now = datetime.now(UTC)
    sets = ["updated_at = :now"]
    params: dict[str, Any] = {
        "id": cid,
        "now": now,
        "tenant_id": user.tenant_id,
    }

    if body.title is not None:
        sets.append("title = :title")
        params["title"] = body.title
    if body.description is not None:
        sets.append("description = :description")
        params["description"] = body.description
    if body.severity is not None:
        sets.append("severity = :severity")
        params["severity"] = body.severity
    if "next_action_due_at" in body.model_fields_set:
        sets.append("next_action_due_at = :next_action_due_at")
        params["next_action_due_at"] = body.next_action_due_at
    if "owner_agent_run_id" in body.model_fields_set:
        sets.append("owner_agent_run_id = :owner_agent_run_id")
        params["owner_agent_run_id"] = str(body.owner_agent_run_id) if body.owner_agent_run_id else None
    if body.assignee is not None:
        sets.append("assignee = :assignee")
        params["assignee"] = body.assignee
    if body.sla_due_at is not None:
        sets.append("sla_due_at = :sla")
        params["sla"] = body.sla_due_at
    if body.mitre_techniques is not None:
        sets.append("mitre_techniques = CAST(:mitre AS JSONB)")
        params["mitre"] = _json.dumps(body.mitre_techniques)
    if body.compliance_frameworks is not None:
        sets.append("compliance_frameworks = CAST(:frameworks AS TEXT[])")
        params["frameworks"] = body.compliance_frameworks
    if body.tags is not None:
        sets.append("tags = CAST(:tags AS JSONB)")
        params["tags"] = _json.dumps(body.tags)
    if body.resolution is not None:
        sets.append("resolution = :resolution")
        params["resolution"] = body.resolution

    if body.status:
        sets.append("status = :status")
        params["status"] = body.status
        ts_col = {"triaged": "triaged_at", "resolved": "resolved_at", "closed": "closed_at"}.get(body.status)
        if ts_col:
            sets.append(f"{ts_col} = :now")

    q = text(f"UPDATE aisoc_cases SET {', '.join(sets)} WHERE id = :id AND tenant_id = :tenant_id RETURNING *").bindparams(**params)
    try:
        row = (await db.execute(q)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Case not found.")
        if body.status is not None:
            await _append_custody(
                db,
                case_id=cid,
                tenant_id=user.tenant_id,
                user=user,
                action="case_closed" if body.status == "closed" else "status_changed",
                item=body.status,
                detail={"to": body.status},
            )
        await db.commit()
    except Exception as exc:
        await db.rollback()
        logger.exception("Database error in cases endpoint")
        raise HTTPException(status_code=503, detail="Database error") from exc

    response = _row_to_case(row)

    # Depth 9.2. A closed case is the first of the three things parity 6.5
    # names as semantic memory, and nothing else writes `kind='case'` -- so
    # without this call that half of the store would be permanently empty on
    # every deployment where nobody ingests by hand, which is the half of the
    # "exists unwired" family that reachability analysis cannot see.
    #
    # After the commit and fail-soft on purpose: closing a case must not 503
    # because a vector store is down. The row is written in its own
    # transaction, and `/memory/status` reports how many rows are waiting to
    # be embedded so a degraded store is visible rather than silent.
    if body.status == "closed" and body.status != existing.status:
        try:
            await remember_closed_case(
                db,
                tenant_id=user.tenant_id,
                case_id=cid,
                title=response.title,
                summary=response.description or "",
                author=getattr(user, "email", "") or "",
            )
            await db.commit()
        except Exception:  # noqa: BLE001 - see above; never fails the close
            await db.rollback()
            logger.warning("semantic memory: could not record closed case %s", cid, exc_info=True)

    # Workstream 8 — if the operator changed status, project the
    # transition onto every connector this case is already linked to.
    # ``fanout_status_change`` no-ops when the case has no
    # ``case_external_refs`` rows yet, so the call is cheap for
    # AiSOC-only cases.
    if body.status and body.status != existing.status:
        try:
            results = await fanout_status_change(
                db,
                case_row=row,
                tenant_id=user.tenant_id,
                old_status=existing.status,
                new_status=body.status,
                pushed_by=getattr(user, "email", None),
            )
            if results:
                await db.commit()
                response.fanout_results = results
        except Exception:
            logger.exception("cases.update.fanout_persistence_failed case=%s", row.id)
            await db.rollback()
            response.fanout_results = []

        # WS-D2 — when a case enters its terminal lifecycle stages, drop a
        # system note pointing to the auto-summary artifact. The summary
        # itself is generated on-demand by GET /cases/{id}/summary, so this
        # is a cheap, idempotent breadcrumb rather than a heavy precompute.
        if body.status in {"resolved", "closed"}:
            try:
                await _emit_summary_breadcrumb(
                    db,
                    case_id=row.id,
                    tenant_id=user.tenant_id,
                    status=body.status,
                )
            except Exception:  # pragma: no cover — defensive: never block status change.
                logger.exception("cases.update.summary_breadcrumb_failed case=%s", row.id)
                await db.rollback()

    return response


# ─────────────────────────────────────────────────────────────────────────────
# Evidence custody
#
# `evidence_chain` had three readers and no writer, so the report an auditor
# exports from `GET /cases/{id}/evidence` was always `[]` under a heading
# saying "Evidence Chain" — which reads as "no evidence was handled" rather
# than "this product does not record custody".
#
# Appended in the same statement that performs the mutation being recorded,
# so a custody entry cannot exist for a change that did not commit, and a
# change cannot commit without its entry.
# ─────────────────────────────────────────────────────────────────────────────


async def _append_custody(
    db: Any,
    *,
    case_id: Any,
    tenant_id: Any,
    user: AuthUser,
    action: str,
    item: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    """Append one custody entry to this case's chain.

    Reads the current chain to link the hash, then writes the extended
    chain back. Best-effort by design: a custody write that failed must
    not roll back the case change an analyst just made, because losing
    the work is worse than losing one audit line. The failure is logged
    at `warning` so it is visible rather than silent.
    """
    try:
        current = await db.scalar(
            text("SELECT evidence_chain FROM aisoc_cases WHERE id = :id AND tenant_id = :t").bindparams(id=case_id, t=tenant_id)
        )
        chain = evidence_custody.append_entry(
            list(current or []),
            action=action,
            actor_id=getattr(user, "user_id", None),
            actor_email=getattr(user, "email", None),
            item=item,
            detail=detail,
        )
        await db.execute(
            text("UPDATE aisoc_cases SET evidence_chain = CAST(:c AS jsonb) WHERE id = :id AND tenant_id = :t").bindparams(
                c=json.dumps(chain), id=case_id, t=tenant_id
            )
        )
    except Exception as exc:  # noqa: BLE001 - never fail the caller's mutation
        logger.warning(
            "cases.custody_append_failed action=%s error=%s",
            str(action).replace("\r", "").replace("\n", " ")[:80],
            str(exc).replace("\r", "").replace("\n", " ")[:200],
        )


def case_queue_for(case_row: Any, queues: list[Any]) -> Any:
    """Which queue this case belongs in.

    Routed through `case_orchestration.resolve_queue` so precedence and
    the name tiebreak live in one place — without the tiebreak two
    equally-ranked queues resolve by row order and a case appears to
    move between them on each read.
    """
    return case_orchestration.resolve_queue(
        case_orchestration.CaseFacts(
            severity=str(getattr(case_row, "severity", "medium") or "medium"),
            case_type=getattr(case_row, "case_type", None),
            tags=tuple(getattr(case_row, "tags", None) or ()),
            opened_at=getattr(case_row, "opened_at", None),
        ),
        queues,
    )


@router.post("/{case_id}/alerts", response_model=CaseResponse, summary="Link alerts to a case")
async def add_alerts(
    case_id: str, body: AddAlertsRequest, db: DBSession, user: Annotated[AuthUser, Depends(require_permission("cases:write"))]
) -> CaseResponse:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    ids_str = [str(a) for a in body.alert_ids]
    q = text("""
        UPDATE aisoc_cases
        SET alert_ids = array(SELECT DISTINCT unnest(alert_ids || CAST(:new_ids AS UUID[]))),
            updated_at = now()
        WHERE id = :id AND tenant_id = :tenant_id
        RETURNING *
    """).bindparams(id=cid, new_ids=ids_str, tenant_id=user.tenant_id)
    try:
        row = (await db.execute(q)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Case not found.")
        await _append_custody(
            db,
            case_id=cid,
            tenant_id=user.tenant_id,
            user=user,
            action="alert_linked",
            item=",".join(ids_str[:20]),
            detail={"count": len(ids_str)},
        )
        await db.commit()
        refreshed = (
            await db.execute(text("SELECT * FROM aisoc_cases WHERE id = :id AND tenant_id = :t").bindparams(id=cid, t=user.tenant_id))
        ).fetchone()
        return _row_to_case(refreshed or row)
    except HTTPException:
        raise
    except Exception as exc:
        await db.rollback()
        logger.exception("Database error in cases endpoint")
        raise HTTPException(status_code=503, detail="Database error") from exc


@router.post("/{case_id}/observables", response_model=CaseResponse, summary="Update observable graph")
async def update_observables(
    case_id: str, body: UpdateObservablesRequest, db: DBSession, user: Annotated[AuthUser, Depends(require_permission("cases:write"))]
) -> CaseResponse:
    import json as _json

    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    existing = (
        await db.execute(
            text("SELECT observable_graph FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(
                id=cid, tenant_id=user.tenant_id
            )
        )
    ).fetchone()
    if not existing:
        raise HTTPException(status_code=404, detail="Case not found.")

    graph: dict[str, Any] = dict(existing.observable_graph or {})
    nodes = graph.get("nodes", [])
    edges = graph.get("edges", [])

    existing_ids = {n["id"] for n in nodes}
    for n in body.nodes:
        if n.id not in existing_ids:
            nodes.append(n.model_dump())
        else:
            nodes = [n.model_dump() if x["id"] == n.id else x for x in nodes]

    edge_keys = {(e["source"], e["target"]) for e in edges}
    for e in body.edges:
        if (e.source, e.target) not in edge_keys:
            edges.append(e.model_dump())

    graph = {"nodes": nodes, "edges": edges}
    q = text(
        "UPDATE aisoc_cases SET observable_graph = CAST(:g AS JSONB), updated_at = now() "
        "WHERE id = :id AND tenant_id = :tenant_id RETURNING *"
    ).bindparams(id=cid, g=_json.dumps(graph), tenant_id=user.tenant_id)
    try:
        row = (await db.execute(q)).fetchone()
        await db.commit()
        return _row_to_case(row)
    except Exception as exc:
        await db.rollback()
        logger.exception("Database error in cases endpoint")
        raise HTTPException(status_code=503, detail="Database error") from exc


@router.post("/{case_id}/comments", response_model=CommentResponse, status_code=201, summary="Add comment")
async def add_comment(
    case_id: str, body: AddCommentRequest, db: DBSession, user: Annotated[AuthUser, Depends(require_permission("cases:write"))]
) -> CommentResponse:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    exists = (
        await db.execute(
            text("SELECT 1 FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchone()
    if not exists:
        raise HTTPException(status_code=404, detail="Case not found.")

    comment_id = uuid.uuid4()
    now = datetime.now(UTC)
    # Stamp the row with tenant_id so the comment table is independently
    # tenant-scoped — see migration 044.
    q = text("""
        INSERT INTO aisoc_case_comments
            (id, case_id, tenant_id, author, body, is_system, created_at)
        VALUES
            (:id, :case_id, :tenant_id, :author, :body, :sys, :now)
        RETURNING *
    """).bindparams(
        id=comment_id,
        case_id=cid,
        tenant_id=user.tenant_id,
        author=getattr(user, "email", None) or "system",
        body=body.body,
        sys=False,
        now=now,
    )
    try:
        row = (await db.execute(q)).fetchone()
        if row is None:
            raise HTTPException(status_code=503, detail="Database error: INSERT returned no row")
        await db.commit()
        return CommentResponse(
            id=row.id,
            case_id=row.case_id,
            author=row.author,
            body=row.body,
            is_system=row.is_system,
            created_at=row.created_at,
        )
    except Exception as exc:
        await db.rollback()
        logger.exception("Database error in cases endpoint")
        raise HTTPException(status_code=503, detail="Database error") from exc


@router.get("/{case_id}/comments", response_model=list[CommentResponse], summary="List case comments")
async def list_comments(case_id: str, db: DBSession, user: CaseReader) -> list[CommentResponse]:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    rows = (
        await db.execute(
            text("SELECT * FROM aisoc_case_comments WHERE case_id = :id AND tenant_id = :tenant_id ORDER BY created_at").bindparams(
                id=cid, tenant_id=user.tenant_id
            )
        )
    ).fetchall()
    return [
        CommentResponse(id=r.id, case_id=r.case_id, author=r.author, body=r.body, is_system=r.is_system, created_at=r.created_at)
        for r in rows
    ]


# Alias `/notes` → `/comments` so the web console (which calls `/notes` for the
# "Add Note" affordance) hits the same backing store.  Keeping both routes
# avoids a behavior change for any existing integration that already speaks
# `/comments`.
@router.get("/{case_id}/notes", response_model=list[CommentResponse], summary="List case notes (alias of /comments)")
async def list_notes(case_id: str, db: DBSession, user: CaseReader) -> list[CommentResponse]:
    return await list_comments(case_id, db, user)


@router.post("/{case_id}/notes", response_model=CommentResponse, status_code=201, summary="Add case note (alias of /comments)")
async def add_note(
    case_id: str, body: AddCommentRequest, db: DBSession, user: Annotated[AuthUser, Depends(require_permission("cases:write"))]
) -> CommentResponse:
    return await add_comment(case_id, body, db, user)


@router.get("/{case_id}/evidence", response_model=EvidenceReport, summary="Export evidence chain report")
async def evidence_report(case_id: str, db: DBSession, user: CaseReader) -> EvidenceReport:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    row = (
        await db.execute(
            text("SELECT * FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Case not found.")
    return EvidenceReport(
        case_id=row.id,
        title=row.title,
        severity=row.severity,
        status=row.status,
        alert_count=len(row.alert_ids or []),
        mitre_techniques=_coerce_mitre(row.mitre_techniques),
        compliance_frameworks=list(row.compliance_frameworks or []),
        evidence_chain=list(row.evidence_chain or []),
        generated_at=datetime.now(UTC),
    )


# ─────────────────────────────────────────────────────────────────────────────
# Timeline
#
# A flattened activity stream that the case workspace renders on the right.
# We synthesize the timeline from the case's own state transitions, linked
# alerts, comments, and tasks so the front end gets one unified view without
# orchestrating four separate calls.
# ─────────────────────────────────────────────────────────────────────────────


class TimelineSystemEventRequest(BaseModel):
    # The event types are a closed set on purpose: this route exists so the
    # actions service can record a ChatOps verification prompt and its reply,
    # and a wider set would turn a narrow credential into a way to write
    # anything onto a case.
    event_type: Literal["chatops.verify.prompted", "chatops.verify.responded"]
    content: str = Field(..., min_length=1, max_length=2000)


@router.post(
    "/{case_id}/timeline",
    response_model=CommentResponse,
    status_code=201,
    summary="Append a system event to the case timeline",
)
async def append_timeline_event(
    case_id: str,
    body: TimelineSystemEventRequest,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:note"))],
) -> CommentResponse:
    """Record a ChatOps verification prompt or reply as a system note.

    Written as a system row in the comment store, which is what the timeline
    reads. A system row renders as an unattributed "System note" and the
    post-mortem leaves it out of the analyst record, so who may write one is
    the whole question (GHSA-9mc5-hqgh-j6wf was a client-settable flag that
    let any case writer author them). Only the actions service's own workload
    credential may: ``cases:note`` alone is not enough, because analysts hold
    it too.
    """
    if getattr(user, "workload_service", None) != "actions":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the actions service's workload credential may append timeline system events.",
        )
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    exists = (
        await db.execute(
            text("SELECT 1 FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchone()
    if not exists:
        raise HTTPException(status_code=404, detail="Case not found.")

    author = "service:actions"
    row = (
        await db.execute(
            text("""
                INSERT INTO aisoc_case_comments
                    (id, case_id, tenant_id, author, body, is_system, created_at)
                VALUES
                    (:id, :case_id, :tenant_id, :author, :body, TRUE, :now)
                RETURNING *
            """).bindparams(
                id=uuid.uuid4(),
                case_id=cid,
                tenant_id=user.tenant_id,
                author=author,
                body=f"[{body.event_type}] {body.content}",
                now=datetime.now(UTC),
            )
        )
    ).fetchone()
    if row is None:
        await db.rollback()
        raise HTTPException(status_code=503, detail="Database error: INSERT returned no row")
    await db.commit()
    return CommentResponse(
        id=row.id,
        case_id=row.case_id,
        author=row.author,
        body=row.body,
        is_system=row.is_system,
        created_at=row.created_at,
    )


@router.get("/{case_id}/timeline", response_model=TimelineResponse, summary="Case activity timeline")
async def case_timeline(case_id: str, db: DBSession, user: CaseReader) -> TimelineResponse:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    case_row = (
        await db.execute(
            text("SELECT * FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchone()
    if not case_row:
        raise HTTPException(status_code=404, detail="Case not found.")

    events: list[TimelineEvent] = []

    # Case creation event
    events.append(
        TimelineEvent(
            id=f"case-{case_row.id}-created",
            type="created",
            timestamp=case_row.created_at,
            title="Case opened",
            description=case_row.title,
            actor=case_row.assignee,
        )
    )

    # Status / severity reflection (we only surface the latest snapshot here;
    # full audit history is available via the audit log endpoints).
    if case_row.updated_at and case_row.updated_at != case_row.created_at:
        events.append(
            TimelineEvent(
                id=f"case-{case_row.id}-status",
                type="status_change",
                timestamp=case_row.updated_at,
                title=f"Status: {case_row.status}",
                description=f"Severity {case_row.severity}",
                actor=case_row.assignee,
            )
        )

    # Comments
    comment_rows = (
        await db.execute(
            text(
                "SELECT id, author, body, is_system, created_at "
                "FROM aisoc_case_comments "
                "WHERE case_id = :id AND tenant_id = :tenant_id "
                "ORDER BY created_at"
            ).bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchall()
    for c in comment_rows:
        events.append(
            TimelineEvent(
                id=f"comment-{c.id}",
                type="comment",
                timestamp=c.created_at,
                title="System note" if c.is_system else "Comment",
                description=(c.body or "")[:280],
                actor=c.author,
            )
        )

    # Linked alerts (best-effort — we tolerate a missing alerts table)
    for alert_id in list(case_row.alert_ids or [])[:25]:
        try:
            a = (
                # Tenant-scoped as defence in depth. Reaching this loop already
                # required a tenant-scoped case, but the predicate costs
                # nothing and a poisoned ``alert_ids`` array would otherwise
                # hydrate another tenant's alert title into this timeline.
                await db.execute(
                    text(
                        "SELECT id, title, severity, created_at FROM alerts WHERE id = :id AND tenant_id = CAST(:tenant_id AS uuid)"
                    ).bindparams(
                        id=alert_id,
                        tenant_id=str(user.tenant_id),
                    )
                )
            ).fetchone()
            if a:
                events.append(
                    TimelineEvent(
                        id=f"alert-{a.id}",
                        type="alert_linked",
                        timestamp=a.created_at or case_row.created_at,
                        title=f"Alert linked: {a.title}",
                        description=f"Severity {a.severity}",
                        actor=None,
                    )
                )
        except Exception:  # noqa: BLE001 — alerts table may not exist in some demos
            continue

    # Tasks
    try:
        task_rows = (
            await db.execute(
                text(
                    "SELECT id, title, status, assignee, created_at "
                    "FROM aisoc_case_tasks "
                    "WHERE case_id = :id AND tenant_id = :tenant_id "
                    "ORDER BY created_at"
                ).bindparams(id=cid, tenant_id=user.tenant_id)
            )
        ).fetchall()
        for t in task_rows:
            events.append(
                TimelineEvent(
                    id=f"task-{t.id}",
                    type="task",
                    timestamp=t.created_at,
                    title=f"Task ({t.status}): {t.title}",
                    description=None,
                    actor=t.assignee,
                )
            )
    except Exception:  # noqa: BLE001 — table created by migration 027; tolerate absence
        logger.exception("aisoc_case_tasks not available; skipping task events")

    events.sort(key=lambda e: e.timestamp)
    return TimelineResponse(events=events)


# ─────────────────────────────────────────────────────────────────────────────
# Incident timeline
#
# The route above is an *activity* stream: who changed what, and a marker per
# linked alert stamped at the time the alert row was created. This one is the
# incident itself — every linked alert at its own `event_time`, interleaved
# with the raw lake events that produced it, oldest first.
# ─────────────────────────────────────────────────────────────────────────────


@router.get(
    "/{case_id}/incident-timeline",
    summary="Chronology of a case: its alerts and the events behind them",
)
async def case_incident_timeline(case_id: str, db: DBSession, user: CaseReader) -> dict[str, Any]:
    """Return one chronological view of everything this case observed.

    Alerts come from the case's own `alert_ids`, read tenant-scoped, and are
    ordered by `event_time` — when the activity happened, not when the row
    was written. Each alert's `source_event_ids` are resolved against the
    ClickHouse lake through the same identity the lake writer stamps.

    The honest states matter more than the happy path here. A deployment on
    the core profile ships no ClickHouse at all, so `events_available` is
    false with a reason rather than an empty event list that would read as a
    quiet estate; and an alert sitting on the 200-id provenance ceiling sets
    `source_event_ids_truncated`, because the events shown are then known
    not to be all of them.
    """
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    case_row = (
        await db.execute(
            text("SELECT id, alert_ids FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(
                id=cid, tenant_id=user.tenant_id
            )
        )
    ).fetchone()
    if not case_row:
        raise HTTPException(status_code=404, detail="Case not found.")

    alert_ids = [str(a) for a in (case_row.alert_ids or []) if a]
    alerts: list[TimelineAlert] = []
    if alert_ids:
        rows = (
            await db.execute(
                text(
                    """
                    SELECT id, title, severity, event_time, created_at, status,
                           incident_id, chain_id, chain_position, chain_stage,
                           source_event_ids, connector_type, mitre_techniques
                      FROM alerts
                     WHERE tenant_id = CAST(:tenant_id AS uuid)
                       AND id = ANY(CAST(:ids AS uuid[]))
                     ORDER BY COALESCE(event_time, created_at)
                    """
                ).bindparams(tenant_id=str(user.tenant_id), ids=alert_ids)
            )
        ).fetchall()
        for row in rows:
            alerts.append(
                TimelineAlert(
                    id=row.id,
                    title=row.title or "(untitled alert)",
                    severity=str(row.severity or "info"),
                    # `event_time` is nullable on old rows; the creation time
                    # is the only other thing we actually know.
                    event_time=row.event_time or row.created_at,
                    status=str(row.status or "new"),
                    incident_id=row.incident_id,
                    chain_id=row.chain_id,
                    chain_position=row.chain_position,
                    chain_stage=row.chain_stage,
                    source_event_ids=[str(e) for e in (row.source_event_ids or [])],
                    connector_type=row.connector_type,
                    mitre_techniques=[str(t) for t in (row.mitre_techniques or [])],
                )
            )

    timeline = await build_incident_timeline(
        alerts=alerts,
        tenant_id=user.tenant_id,
        lake_query=execute_lake_query,
    )
    payload = timeline.to_dict()
    payload["case_id"] = str(cid)
    return payload


# ─────────────────────────────────────────────────────────────────────────────
# Tasks
# ─────────────────────────────────────────────────────────────────────────────


@router.get("/{case_id}/tasks", response_model=list[TaskResponse], summary="List case tasks")
async def list_tasks(case_id: str, db: DBSession, user: CaseReader) -> list[TaskResponse]:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    exists = (
        await db.execute(
            text("SELECT 1 FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchone()
    if not exists:
        raise HTTPException(status_code=404, detail="Case not found.")
    rows = (
        await db.execute(
            text(
                "SELECT id, title, status, assignee, due_at, created_at "
                "FROM aisoc_case_tasks "
                "WHERE case_id = :id AND tenant_id = :tenant_id "
                "ORDER BY created_at"
            ).bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchall()
    return [_row_to_task(r) for r in rows]


@router.post("/{case_id}/tasks", response_model=TaskResponse, status_code=201, summary="Create task")
async def create_task(
    case_id: str,
    body: CreateTaskRequest,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:write"))],
) -> TaskResponse:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    exists = (
        await db.execute(
            text("SELECT 1 FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchone()
    if not exists:
        raise HTTPException(status_code=404, detail="Case not found.")

    task_id = uuid.uuid4()
    now = datetime.now(UTC)
    try:
        row = (
            await db.execute(
                text(
                    """
                    INSERT INTO aisoc_case_tasks
                        (id, case_id, tenant_id, title, status, assignee, due_at, created_at, updated_at, created_by)
                    VALUES
                        (:id, :case_id, :tenant_id, :title, :status, :assignee, :due_at, :now, :now, :created_by)
                    RETURNING id, title, status, assignee, due_at, created_at
                    """
                ).bindparams(
                    id=task_id,
                    case_id=cid,
                    tenant_id=user.tenant_id,
                    title=body.title,
                    status=body.status,
                    assignee=body.assignee,
                    due_at=body.due_at,
                    now=now,
                    created_by=getattr(user, "email", None) or "system",
                )
            )
        ).fetchone()
        await db.commit()
        return _row_to_task(row)
    except Exception as exc:
        await db.rollback()
        logger.exception("Database error in cases endpoint")
        raise HTTPException(status_code=503, detail="Database error") from exc


@router.patch("/{case_id}/tasks/{task_id}", response_model=TaskResponse, summary="Update task")
async def update_task(
    case_id: str,
    task_id: uuid.UUID,
    body: UpdateTaskRequest,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:write"))],
) -> TaskResponse:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    sets: list[str] = []
    params: dict[str, Any] = {
        "id": task_id,
        "case_id": cid,
        "tenant_id": user.tenant_id,
        "now": datetime.now(UTC),
    }
    if body.title is not None:
        sets.append("title = :title")
        params["title"] = body.title
    if body.status is not None:
        sets.append("status = :status")
        params["status"] = body.status
    if body.assignee is not None:
        sets.append("assignee = :assignee")
        params["assignee"] = body.assignee
    if body.due_at is not None:
        sets.append("due_at = :due_at")
        params["due_at"] = body.due_at
    if not sets:
        raise HTTPException(status_code=400, detail="No fields to update.")
    sets.append("updated_at = :now")

    try:
        row = (
            await db.execute(
                text(
                    f"""
                    UPDATE aisoc_case_tasks
                    SET {", ".join(sets)}
                    WHERE id = :id AND case_id = :case_id AND tenant_id = :tenant_id
                    RETURNING id, title, status, assignee, due_at, created_at
                    """
                ).bindparams(**params)
            )
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Task not found.")
        await db.commit()
        return _row_to_task(row)
    except HTTPException:
        raise
    except Exception as exc:
        await db.rollback()
        logger.exception("Database error in cases endpoint")
        raise HTTPException(status_code=503, detail="Database error") from exc


# ─────────────────────────────────────────────────────────────────────────────
# Investigation proxy
#
# The investigation orchestrator lives in the agents service. The web console
# only knows about /api/v1/cases/{id}/..., so we proxy through and keep the
# external API surface stable.
# ─────────────────────────────────────────────────────────────────────────────


async def _agents_proxy(method: str, path: str, **kwargs: Any) -> httpx.Response:
    safe_path = _validate_agents_path(path)
    url = f"{_AGENTS_URL}{safe_path}"
    timeout = kwargs.pop("timeout", 30.0)
    headers = dict(kwargs.pop("headers", None) or {})
    if _AGENTS_SERVICE_TOKEN:
        headers.setdefault("Authorization", f"Bearer {_AGENTS_SERVICE_TOKEN}")
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            return await client.request(method, url, headers=headers, **kwargs)
    except httpx.HTTPError as exc:
        logger.exception(
            "agents_proxy.request_failed",
            extra={
                "method": safe_log_value(method),
                "path": safe_log_value(safe_path),
            },
        )
        raise HTTPException(
            status_code=503,
            detail=f"Agents service unavailable: {exc}",
        ) from exc


async def _investigation_evidence(db: Any, cid: Any, tenant_id: Any) -> tuple[str, dict[str, Any]]:
    """Assemble what the forensic agent should reason over, from the case's alerts.

    The console used to send the literal string `"Investigate alert: <title>"`
    and nothing else, so the agent reasoned over a one-line title while
    auto-triage -- the same agent, the other entry point -- correctly passed
    the whole `raw_event`. Two paths into one investigator, one of them
    starved.

    The evidence was never missing. `aisoc_cases.alert_ids` is written at case
    creation and read by nothing, and `InvestigationRequest` on the agents
    side has always declared `raw_alert`. This reads the first and fills the
    second.

    Returns `(summary, raw_alert)`. `raw_alert` stays `{}` when the case has
    no alerts, which is honest: a case opened by hand has no telemetry, and
    inventing a shape would hand the groundedness gate something to certify.
    """
    case_row = (
        await db.execute(
            text("SELECT title, description, severity, alert_ids FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(
                id=cid, tenant_id=tenant_id
            )
        )
    ).fetchone()
    if case_row is None:
        return "", {}

    alert_ids = [str(a) for a in (case_row.alert_ids or [])]
    if not alert_ids:
        summary = f"{case_row.title}"
        if case_row.description:
            summary = f"{summary}\n\n{case_row.description}"
        return summary, {}

    # Bounded. A correlated case can carry hundreds of alerts and the prompt
    # has a budget; the newest are the ones an analyst is looking at.
    rows = (
        await db.execute(
            text(
                """
                SELECT id, title, description, severity, confidence, status,
                       connector_type, external_id, mitre_techniques, entities,
                       raw_event, created_at
                  FROM alerts
                 WHERE tenant_id = :tenant_id AND id = ANY(CAST(:ids AS uuid[]))
                 ORDER BY created_at DESC
                 LIMIT 25
                """
            ).bindparams(tenant_id=tenant_id, ids=alert_ids)
        )
    ).fetchall()

    alerts = [
        {
            "id": str(r.id),
            "title": r.title,
            "description": r.description,
            "severity": r.severity,
            "confidence": r.confidence,
            "status": r.status,
            "source": r.connector_type,
            "vendor_id": r.external_id,
            "mitre_techniques": list(r.mitre_techniques or []),
            "entities": r.entities or {},
            # The payload the connector actually delivered. This is the whole
            # point: everything above is our summary of it.
            "raw_event": r.raw_event or {},
            "observed_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]

    lines = [case_row.title]
    if case_row.description:
        lines.append(case_row.description)
    lines.append(f"{len(alerts)} correlated alert(s) on this case:")
    lines += [f"  - [{a['severity']}] {a['title']} (source: {a['source'] or 'unknown'})" for a in alerts]

    raw_alert: dict[str, Any] = {
        "case": {
            "id": str(cid),
            "title": case_row.title,
            "severity": case_row.severity,
        },
        "alerts": alerts,
        # Stated rather than implied: the agent and the groundedness gate both
        # need to know whether they are seeing everything.
        "alert_count": len(alert_ids),
        "alerts_included": len(alerts),
        "truncated": len(alert_ids) > len(alerts),
    }
    return "\n".join(lines), raw_alert


@router.post("/{case_id}/investigate", summary="Launch investigation for case")
async def case_investigate(
    case_id: str,
    body: InvestigateRequest,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:write"))],
) -> dict[str, Any]:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    case_row = (
        await db.execute(
            text("SELECT alert_ids FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(id=cid, tenant_id=user.tenant_id)
        )
    ).fetchone()
    if not case_row:
        raise HTTPException(status_code=404, detail="Case not found.")
    case_alert_ids = [str(a) for a in (case_row.alert_ids or [])]

    # The evidence, assembled server-side from the case's own alerts rather
    # than taken from the caller. The console was sending the literal string
    # "Investigate alert: <title>", so the forensic agent reasoned over a
    # headline while auto-triage passed the whole raw event to the same code.
    #
    # Server-side because the browser does not hold the raw events and should
    # not be trusted with what the agent reasons over even if it did: an
    # attacker-influenced payload reaching a prompt is the injection surface
    # `PromptInjectionGuard` exists for, and narrowing it to data we loaded
    # ourselves is cheaper than guarding it.
    derived_summary, raw_alert = await _investigation_evidence(db, cid, user.tenant_id)
    # A caller-supplied summary is kept as a note rather than used in place of
    # the evidence, so an analyst can say why they are looking.
    summary = derived_summary
    if body.alert_summary:
        summary = f"{body.alert_summary}\n\n{derived_summary}" if derived_summary else body.alert_summary

    # Forward the authenticated tenant so the agents service attributes the run
    # to the real tenant instead of falling back to the "default" placeholder,
    # which the demo seed no longer maps to any tenant (issue #601). The ledger
    # is scoped by tenant_id, so without this the whole run is never persisted.
    # Service-token path requires the acting tenant on the header, not just
    # in the body: tenant_scope refuses a service token with no tenant.
    # The agents service stores raw_alert on the run and every downstream
    # agent reads it; forwarding {} meant the forensic/report models got an
    # empty payload and filled the gap with fabricated artefacts
    # (C:\\Windows\\Temp\\malware.exe and friends). Load the case's linked
    # alerts and pass their real content, truncated so the prompt stays
    # bounded and free of multi-MB raw blobs.
    raw_alert_payload: dict[str, Any] = {}
    try:
        if case_alert_ids:
            rows = (
                (
                    await db.execute(
                        text(
                            "SELECT id, title, description, severity, connector_type, "
                            "affected_ips, affected_hosts, affected_users, event_time, raw_event "
                            "FROM alerts WHERE id::text = ANY(:ids) AND tenant_id = :tenant_id "
                            "ORDER BY event_time DESC LIMIT 3"
                        ).bindparams(ids=case_alert_ids, tenant_id=user.tenant_id)
                    )
                )
                .mappings()
                .all()
            )
            alerts_out = []
            for r in rows:
                raw = r["raw_event"] if isinstance(r["raw_event"], dict) else {}
                full_log = raw.get("full_log") or ""
                alerts_out.append(
                    {
                        "id": str(r["id"]),
                        "title": r["title"],
                        "description": (r["description"] or "")[:1000],
                        "severity": r["severity"],
                        "source": r["connector_type"],
                        "affected_ips": list(r["affected_ips"] or [])[:20],
                        "affected_hosts": list(r["affected_hosts"] or [])[:20],
                        "affected_users": list(r["affected_users"] or [])[:20],
                        "event_time": r["event_time"].isoformat() if r["event_time"] else None,
                        "full_log": str(full_log)[:4000],
                    }
                )
            if alerts_out:
                raw_alert_payload = {"alerts": alerts_out}
    except Exception:  # noqa: BLE001 - never block launch on enrichment
        logger.warning("investigate.launch.raw_alert_enrichment_failed case_id=%s", cid, exc_info=True)

    # Launching an agent investigation IS an analyst action: advance
    # new/triaged cases to 'investigating' in the same request so the
    # board reflects reality without a separate PATCH. Forward-only, same
    # ladder rule — a contained/resolved case is never pulled backwards
    # by a re-run.
    try:
        st_row = (
            await db.execute(
                text("SELECT status FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id").bindparams(
                    id=cid, tenant_id=user.tenant_id
                )
            )
        ).fetchone()
        if st_row and _forward_to_investigating_ok(st_row.status):
            await db.execute(
                text(
                    "UPDATE aisoc_cases SET status = 'investigating', updated_at = :now WHERE id = :id AND tenant_id = :tenant_id"
                ).bindparams(id=cid, tenant_id=user.tenant_id, now=datetime.now(UTC))
            )
            await db.commit()
    except Exception:  # noqa: BLE001 — never block the launch on the status bump
        await db.rollback()
        logger.warning("investigate.launch.status_advance_failed case_id=%s", cid, exc_info=True)

    # The same honesty applies to the alerts themselves: an alert under
    # agent investigation is not "new" anymore. Advance the case's linked
    # alerts to 'investigating' in the same request — forward-only, so
    # resolved/false-positive/closed alerts are never dragged backwards,
    # and alerts already further along (in_progress) are left alone.
    if case_alert_ids:
        try:
            bump = await db.execute(
                text(
                    "UPDATE alerts SET status = 'investigating', updated_at = :now "
                    "WHERE id::text = ANY(:ids) AND tenant_id = :tenant_id "
                    "AND status IN ({})".format(", ".join(f"'{st}'" for st in _ALERT_OPEN_STATUSES))
                ).bindparams(
                    ids=[str(a) for a in case_alert_ids],
                    tenant_id=user.tenant_id,
                    now=datetime.now(UTC),
                )
            )
            await db.commit()
            if bump.rowcount:
                logger.info(
                    "investigate.launch.alerts_advance case_id=%s alert_count=%s",
                    cid,
                    bump.rowcount,
                )
        except Exception:  # noqa: BLE001 — never block the launch on the alert bump
            await db.rollback()
            logger.warning("investigate.launch.alerts_advance_failed case_id=%s", cid, exc_info=True)

    resp = await _agents_proxy(
        "POST",
        f"/api/v1/cases/{cid}/investigate",
        json={
            "alert_summary": summary,
            "raw_alert": raw_alert_payload,
            "tenant_id": str(user.tenant_id),
        },
        headers={"X-AiSOC-Tenant-ID": str(user.tenant_id)},
    )
    if resp.status_code >= 400:
        raise HTTPException(status_code=resp.status_code, detail=resp.text)
    launch = resp.json()

    # The run becomes the case's owner when nobody holds it — a case
    # under agent investigation has an accountable party, and the attention
    # feed stops listing it as unowned. Claim-if-unowned only: an agent
    # never steals a case a person already holds. Never blocks the launch.
    try:
        launched_run_id = uuid.UUID(str(launch.get("run_id", "")))
        await _claim_case_for_run(db, tenant_id=user.tenant_id, case_id=cid, run_id=launched_run_id)
        await db.commit()
    except (ValueError, TypeError):
        # The agents service answered without a parseable run id — there is
        # nothing to claim with, and the launch result is still the product.
        logger.debug("investigate.launch.no_run_id_to_claim case_id=%s", cid)
    except Exception:  # noqa: BLE001 — ownership is bookkeeping, the launch is the product
        await db.rollback()
        logger.warning("investigate.launch.claim_failed case_id=%s", cid, exc_info=True)
    return launch


@router.get("/{case_id}/investigations", summary="List investigation runs for a case")
async def list_case_investigations(
    case_id: str,
    db: DBSession,
    user: CaseReader,
) -> dict[str, Any]:
    """List all investigation runs for a case.

    The agents service is the source of truth.  When it's unreachable we return
    an empty list rather than 503 so the case detail page still renders.
    """
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    try:
        resp = await _agents_proxy("GET", f"/api/v1/cases/{cid}/investigations", headers={"X-AiSOC-Tenant-ID": str(user.tenant_id)})
        if resp.status_code < 400:
            return resp.json()
    except HTTPException:
        # Deliberate: the fallback below is the handling. The comment lives
        # inside the clause because an explanation sitting after the block
        # reads as commentary on the next statement, and `py/empty-except`
        # cannot see it there either.
        pass
    # Agents service has no list route (or is unreachable) — fall back to the
    # local ledger, which every run persists to anyway.
    rows = (
        (
            await db.execute(
                select(InvestigationRun)
                .where(InvestigationRun.tenant_id == user.tenant_id)
                .where(InvestigationRun.case_id.in_([str(cid), str(case_id)]))
                .order_by(InvestigationRun.created_at.desc())
                .limit(20)
            )
        )
        .scalars()
        .all()
    )
    return {
        "runs": [
            {
                "run_id": str(r.id),
                "case_id": r.case_id,
                "status": r.status,
                "model": r.model_used,
                "iterations": r.iterations,
                "total_tokens": r.total_tokens,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "completed_at": r.completed_at.isoformat() if r.completed_at else None,
                "error": r.error,
            }
            for r in rows
        ]
    }


async def _ledger_investigation_run(db, tenant_id: uuid.UUID, cid: Any, run_id: str) -> dict[str, Any] | None:
    """The investigation-run envelope from the Postgres ledger.

    Agents' `_runs` is process-local and empties on restart; every run is
    persisted to `investigation_runs` regardless, so this reconstructs the
    detail shape the case workspace expects when agents can no longer answer.
    Tenant-scoped and case-bound: a run id from another tenant, or one that
    belongs to a different case, returns None so the caller keeps its 404.
    """
    if not _looks_like_uuid(run_id):
        # The ledger keys runs by UUID id; a non-UUID run_id cannot match one.
        return None
    stmt = (
        select(InvestigationRun)
        .where(InvestigationRun.tenant_id == tenant_id)
        .where(InvestigationRun.id == uuid.UUID(run_id))
        .where(InvestigationRun.case_id.in_([str(cid), run_id]))
    )
    row = (await db.execute(stmt)).scalars().first()
    if row is None:
        return None
    recon, forensic, responder, audit_log = await _ledger_phase_blocks(db, tenant_id, uuid.UUID(run_id))
    return {
        "run_id": str(row.id),
        "case_id": row.case_id,
        "status": row.status,
        "model": row.model_used,
        "iterations": row.iterations,
        "total_tokens": row.total_tokens,
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        "error": row.error,
        # The recon/forensic/responder blocks + audit trail live only in
        # agents' volatile `_runs`; rebuild them from the append-only event
        # ledger so the case workspace's three phase tabs render after a
        # restart instead of showing bare headers with no explanation.
        "recon": recon,
        "forensic": forensic,
        "responder": responder,
        "audit_log": audit_log,
    }


def _parse_llm_json(payload: Any) -> dict[str, Any]:
    """The JSON an agent emitted in its `llm_response` event payload.

    Agents return a JSON string in `payload["response"]`; the API's jsonb
    column already deserialises the envelope, so we only parse the inner
    string. Anything that isn't a JSON object yields {} (tabs then show just
    the event summary rather than crashing on a malformed body).
    """
    if not isinstance(payload, dict):
        return {}
    raw = payload.get("response")
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        obj = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    return obj if isinstance(obj, dict) else {}


def _audit_from_events(events: list[Any]) -> list[dict[str, Any]]:
    """Map ledger rows to the workspace's audit-log step shape."""
    return [
        {
            "kind": ev.kind,
            "agent": ev.agent,
            "summary": ev.summary or "",
            "timestamp": ev.ts.isoformat() if getattr(ev, "ts", None) else None,
        }
        for ev in events
    ]


async def _ledger_phase_blocks(
    db, tenant_id: uuid.UUID, run_uuid: uuid.UUID
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Reconstruct recon / forensic / responder + audit_log from the ledger.

    The investigator pipeline persists every agent step to `investigation_events`
    (kind='llm_response' carries each agent's structured JSON output). The live
    detail blocks themselves are never persisted, so we reassemble them from
    those events: recon/forensic/responder come from the matching agent's
    llm_response body, with a fallback to the phase-event summary so the tab is
    never blank when *some* record exists.
    """
    rows = (
        (
            await db.execute(
                select(InvestigationEvent)
                .where(InvestigationEvent.tenant_id == tenant_id)
                .where(InvestigationEvent.run_id == run_uuid)
                .order_by(InvestigationEvent.seq.asc())
            )
        )
        .scalars()
        .all()
    )

    audit_log = _audit_from_events(rows)

    def phase(agent_prefix: str, fallback_kind: str) -> dict[str, Any]:
        # latest llm_response from the matching agent wins (agents may retry)
        body: dict[str, Any] = {}
        for ev in rows:
            if ev.kind == "llm_response" and ev.agent.lower().startswith(agent_prefix):
                body = _parse_llm_json(ev.payload)
        summary = next(
            (ev.summary for ev in reversed(rows) if ev.kind == fallback_kind and ev.summary),
            None,
        )
        block = dict(body)
        if not block.get("summary") and summary:
            block["summary"] = summary
        return block

    recon = phase("recon", "recon")
    forensic = phase("forensic", "forensic")
    responder = phase("responder", "responder")

    # Router-path runs (kafka auto-triage) persist no per-agent llm_response
    # events, so the blocks above carry only a triage_verdict summary and no
    # real IOC/MITRE/root-cause/action payload — the tabs render near-empty.
    # The router now persists its structured InvestigationState as a
    # `router_state` artifact at run close; fall back to it whenever the blocks
    # lack actual content. Investigator-path runs carry real payloads, so the
    # guard below never fires there and their event-derived blocks win.
    def _has_content(block: dict[str, Any], keys: tuple[str, ...]) -> bool:
        return any(block.get(k) not in (None, "", [], {}) for k in keys)

    needs_router = not any(
        (
            _has_content(recon, ("iocs", "mitre_techniques")),
            _has_content(forensic, ("root_cause_hypothesis", "artefacts")),
            _has_content(responder, ("recommended_actions",)),
        )
    )
    if needs_router:
        blocks = await _router_state_blocks(db, tenant_id, run_uuid)
        if blocks is not None:
            recon, forensic, responder, audit_log = blocks

    return recon, forensic, responder, audit_log


async def _router_state_blocks(
    db, tenant_id: uuid.UUID, run_uuid: uuid.UUID
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]]] | None:
    """Rebuild recon/forensic/responder + audit from a persisted router_state artifact.

    The router's flat InvestigationState has no per-agent phase blocks, so we
    map its fields onto the workspace's tab shape: findings/MITRE/threat-intel
    -> recon, verdict/confidence -> forensic, proposed_actions -> responder. The
    audit trail is synthesised from the same fields so the timeline tab is not
    blank. Returns None when no artifact exists (caller keeps its empty blocks).
    """
    row = (
        (
            await db.execute(
                select(InvestigationArtifact)
                .where(InvestigationArtifact.tenant_id == tenant_id)
                .where(InvestigationArtifact.run_id == run_uuid)
                .where(InvestigationArtifact.kind == "router_state")
                .order_by(InvestigationArtifact.created_at.desc())
                .limit(1)
            )
        )
        .scalars()
        .first()
    )
    if row is None or not row.content:
        return None
    try:
        st = json.loads(row.content)
    except (ValueError, TypeError):
        return None
    if not isinstance(st, dict):
        return None

    ts = row.created_at.isoformat() if getattr(row, "created_at", None) else None
    actions = [a.get("description") or a.get("action_type", "") for a in st.get("proposed_actions", []) if isinstance(a, dict)]
    recon = {
        "summary": st.get("alert_summary", ""),
        "iocs": list(st.get("ioc_enrichments", {}).keys()) if isinstance(st.get("ioc_enrichments"), dict) else [],
        "mitre_techniques": list(st.get("mitre_mappings", [])),
    }
    forensic = {
        "summary": st.get("verdict", "") or "",
        "root_cause_hypothesis": "; ".join(st.get("confidence_basis", [])) or st.get("verdict") or "",
        "confidence": st.get("confidence"),
    }
    responder = {
        "summary": "; ".join(actions) if actions else "",
        "recommended_actions": actions,
    }
    audit_log: list[dict[str, Any]] = []
    if st.get("verdict"):
        audit_log.append(
            {
                "kind": "verdict",
                "agent": "router",
                "summary": f"verdict={st.get('verdict')} confidence={st.get('confidence')}",
                "timestamp": ts,
            }
        )
    for f in st.get("findings", []):
        audit_log.append({"kind": "finding", "agent": "router", "summary": str(f), "timestamp": ts})
    for a in st.get("proposed_actions", []):
        if isinstance(a, dict):
            audit_log.append(
                {"kind": "action", "agent": "router", "summary": a.get("description") or a.get("action_type", ""), "timestamp": ts}
            )
    return recon, forensic, responder, audit_log


async def _ledger_report_md(db, tenant_id: uuid.UUID, cid: Any, run_id: str) -> str | None:
    """The persisted Markdown report body for a run, from investigation_artifacts.

    Bound to the case in the URL as well as the tenant. The warm path answers
    404 when the run names a different case, so without the join below the
    cold path would be the weaker of the two: a caller who knows any run id in
    their tenant could read its report through a case they are looking at.
    ``investigation_artifacts`` carries no case id of its own, so the binding
    goes through ``investigation_runs`` — the only table that has one, and
    whose ``case_id`` is TEXT.
    """
    if not _looks_like_uuid(run_id):
        return None
    row = (
        (
            await db.execute(
                select(InvestigationArtifact)
                .join(InvestigationRun, InvestigationRun.id == InvestigationArtifact.run_id)
                .where(InvestigationArtifact.tenant_id == tenant_id)
                .where(InvestigationRun.tenant_id == tenant_id)
                .where(InvestigationRun.case_id.in_([str(cid), run_id]))
                .where(InvestigationArtifact.run_id == uuid.UUID(run_id))
                .where(InvestigationArtifact.kind == "report_md")
                .order_by(InvestigationArtifact.created_at.desc())
                .limit(1)
            )
        )
        .scalars()
        .first()
    )
    return row.content if row and row.content else None


def _looks_like_uuid(value: str) -> bool:
    try:
        uuid.UUID(str(value))
        return True
    except (ValueError, AttributeError, TypeError):
        return False


@router.get("/{case_id}/investigations/{run_id}", summary="Get investigation run")
async def case_investigation_run(
    case_id: str,
    run_id: str,
    db: DBSession,
    user: CaseReader,
) -> dict[str, Any]:
    """One investigation run belonging to this case, in the caller's tenant."""
    # Scoping kept out of the docstring because FastAPI publishes that verbatim
    # in docs/openapi.yaml, and the rationale is for the next maintainer rather
    # than for API consumers.
    #
    # This handler took no database session and never read `user.tenant_id`:
    # `case_id` was declared and never used, and `run_id` alone was proxied to
    # the agents service, so any authenticated user could read any run by id
    # across tenants (GHSA-x2gf-3p79-wvgm). The sibling list route two
    # functions up already resolved the case against the caller's tenant.
    #
    # Both halves below are needed. Resolving the case proves the caller may
    # see *this case*; checking the run belongs to it proves the id in the path
    # is not somebody else's run smuggled under a case the caller does own.
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    # URL-encode the user-supplied run_id so it cannot inject `/`, `?`, `#`,
    # CR/LF, or other URL syntax into the proxied path.
    safe_run_id = quote(run_id, safe="")
    resp = await _agents_proxy("GET", f"/api/v1/investigations/{safe_run_id}", headers={"X-AiSOC-Tenant-ID": str(user.tenant_id)})
    if resp.status_code < 400:
        run = resp.json()
        # A run that names a different case is not this case's run. Compared as
        # strings because the agents service echoes whatever case id it was given.
        run_case_id = run.get("case_id")
        if run_case_id is not None and str(run_case_id) != str(cid):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation run not found for this case")
        return run

    # Agents keeps runs in a process-local dict (`_runs`, "swap for Redis in
    # production") — every run is persisted to the Postgres ledger anyway, so an
    # agents restart empties `_runs` and every historical run 404s here while the
    # sibling list route (which falls back to the ledger) still shows it. Mirror
    # that fallback so case detail — and the recon/forensic/responder tabs rebuilt
    # from the event ledger — survive an agents restart; the 404 only stands when
    # the run genuinely isn't this tenant's.
    ledger_run = await _ledger_investigation_run(db, user.tenant_id, cid, run_id)
    if ledger_run is None:
        raise HTTPException(status_code=resp.status_code, detail=resp.text)
    return ledger_run


@router.get(
    "/{case_id}/investigations/{run_id}/report.md",
    response_class=PlainTextResponse,
    summary="Markdown incident report for one investigation run",
)
async def case_investigation_report_md(
    case_id: str,
    run_id: str,
    db: DBSession,
    user: CaseReader,
) -> PlainTextResponse:
    """The Markdown report the case workspace renders."""
    # `CaseWorkspace.tsx` fetched this from two places and the route did not
    # exist, so the report pane was permanently empty. The agents service has
    # served `/api/v1/investigations/{run_id}/report.md` all along; nothing
    # proxied it.
    #
    # Scoped in the same two steps as the sibling route above, and for the
    # same reason: that one shipped without them and any authenticated user
    # could read any run by id across tenants (GHSA-x2gf-3p79-wvgm).
    # Resolving the case proves the caller may see this case; checking the
    # run belongs to it proves the id in the path is not somebody else's run
    # smuggled under a case the caller does own.
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    safe_run_id = quote(run_id, safe="")

    meta = await _agents_proxy("GET", f"/api/v1/investigations/{safe_run_id}", headers={"X-AiSOC-Tenant-ID": str(user.tenant_id)})
    if meta.status_code < 400:
        run_case_id = meta.json().get("case_id")
        if run_case_id is not None and str(run_case_id) != str(cid):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Investigation run not found for this case",
            )
        resp = await _agents_proxy(
            "GET", f"/api/v1/investigations/{safe_run_id}/report.md", headers={"X-AiSOC-Tenant-ID": str(user.tenant_id)}
        )
        if resp.status_code >= 400:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return PlainTextResponse(content=resp.text, media_type="text/markdown; charset=utf-8")

    # Agents cold (`_runs` empty after restart): serve the report body persisted
    # to investigation_artifacts at run close, scoped to this tenant + case.
    body = await _ledger_report_md(db, user.tenant_id, cid, run_id)
    if body is None:
        raise HTTPException(status_code=meta.status_code, detail=meta.text)
    return PlainTextResponse(content=body, media_type="text/markdown; charset=utf-8")


# Filename sanitiser for Content-Disposition: keep only safe ASCII so the
# header cannot be split with CR/LF and the value renders consistently.
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def _safe_filename_segment(value: str) -> str:
    """Reduce an identifier to a Content-Disposition-safe filename segment."""
    return _SAFE_FILENAME_RE.sub("_", value)[:64] or "unknown"


# ────────────────────────────────────────────────────────────────────────────
# WS-D2 — auto-summary artifact at investigation close.
# ────────────────────────────────────────────────────────────────────────────

# We keep the breadcrumb body in one place so the system note stays uniform
# across deployments — easier to grep, easier to redact in CI exports.
_SUMMARY_BREADCRUMB_BODY = (
    "Case auto-summary generated. Download from "
    "/api/v1/cases/{case_id}/summary?format=html "
    "(or ?format=json for the structured payload). "
    "For the blameless retrospective, fetch "
    "/api/v1/cases/{case_id}/postmortem?format=html. "
    "Print either page (Ctrl/Cmd-P → Save as PDF) for the runbook archive."
)


async def _emit_summary_breadcrumb(
    db: Any,
    *,
    case_id: uuid.UUID,
    tenant_id: uuid.UUID | str,
    status: str,
) -> None:
    """Drop a system comment pointing to the on-demand summary endpoint.

    Idempotent on repeated status changes — we re-emit only when transitioning
    *into* a terminal state, never on noop updates. The body intentionally
    avoids embedding tenant-specific URLs so the artifact link still works
    behind reverse proxies that rewrite the host.
    """
    body = _SUMMARY_BREADCRUMB_BODY.format(case_id=case_id) + f" (status={status})"
    await db.execute(
        text(
            """
            INSERT INTO aisoc_case_comments
                (id, case_id, tenant_id, author, body, is_system, created_at)
            VALUES (:id, :case_id, :tenant_id, :author, :body, true, :now)
            """
        ).bindparams(
            id=uuid.uuid4(),
            case_id=case_id,
            tenant_id=tenant_id,
            author="aisoc",
            body=body,
            now=datetime.now(UTC),
        )
    )
    await db.commit()


@router.get(
    "/{case_id}/summary",
    summary="Download the per-case auto-summary (JSON or HTML)",
    response_model=None,
)
async def case_auto_summary(
    case_id: str,
    db: DBSession,
    user: CaseReader,
    format: Literal["json", "html"] = Query(
        "json",
        description=(
            "Response format. ``json`` returns the structured CaseAutoSummary; "
            "``html`` returns a print-ready report (use the browser's "
            "Save-as-PDF affordance for archival)."
        ),
    ),
) -> Any:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    summary = await build_case_summary(db, cid, user.tenant_id)
    if summary is None:
        raise HTTPException(status_code=404, detail="Case not found.")

    if format == "html":
        # The logo is inlined because this document is saved as a PDF and
        # archived. A referenced asset makes the archived copy depend on the
        # deployment still serving that URL years later.
        branding = await resolve_branding(db, user.tenant_id, inline_logo=True)
        rendered = render_case_summary_html(summary, branding)
        case_label = summary.case.case_number or str(summary.case.case_id)[:8]
        filename = _safe_filename_segment(f"case-{case_label}-summary") + ".html"
        return HTMLResponse(
            content=rendered,
            headers={"Content-Disposition": f'inline; filename="{filename}"'},
        )

    return summary


# ---------------------------------------------------------------------------
# Resolution contract: facts, gaps, policy, summary
# ---------------------------------------------------------------------------


@router.get("/{case_id}/resolution", summary="The case's recorded resolution facts")
async def get_case_resolution(
    case_id: str,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
) -> dict[str, Any]:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    facts = await case_resolution.fetch_facts(db, user.tenant_id, cid)
    return {"case_id": str(cid), "facts": facts.model_dump() if facts else None}


@router.put("/{case_id}/resolution", summary="Record the case's resolution facts")
async def put_case_resolution(
    case_id: str,
    body: case_resolution.ResolutionFactsIn,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:write"))],
) -> dict[str, Any]:
    """Facts with their conditional requirements enforced at write:
    'verified' names its probe/action reference, 'not_required' names its
    reason, and a notification is channel-and-time together."""
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    try:
        case_resolution.validate_facts(body)
    except case_resolution.ResolutionValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await case_resolution.upsert_facts(db, tenant_id=user.tenant_id, case_id=cid, facts=body, updated_by=getattr(user, "email", None))
    await db.commit()
    return {"case_id": str(cid), "recorded": True}


@router.get(
    "/{case_id}/resolution/gaps",
    summary="What the resolution contract still requires (empty = may resolve)",
)
async def get_case_resolution_gaps(
    case_id: str,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
) -> dict[str, Any]:
    """The console's pre-flight for the Resolve button: the same checker the
    PATCH gate runs, so the answer cannot drift from the refusal."""
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    gaps = await case_resolution.resolution_gaps(db, user.tenant_id, cid)
    policy = await case_resolution.fetch_policy(db, user.tenant_id)
    return {
        "case_id": str(cid),
        "enforced": bool(policy and policy.enforce),
        "gaps": gaps,
    }


@router.get(
    "/{case_id}/resolution-summary",
    summary="The customer-facing resolution summary (markdown, from records only)",
    response_class=PlainTextResponse,
)
async def get_case_resolution_summary(
    case_id: str,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
) -> str:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    row = (
        await db.execute(
            text("SELECT title FROM aisoc_cases WHERE id = :cid AND tenant_id = :tenant_id"),
            {"cid": str(cid), "tenant_id": str(user.tenant_id)},
        )
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Case not found")
    facts = await case_resolution.fetch_facts(db, user.tenant_id, cid)
    root_cause = await case_root_cause.fetch_record(db, tenant_id=user.tenant_id, case_id=cid)
    return case_resolution.build_resolution_summary(case_title=str(row.title), facts=facts, root_cause=root_cause)


# ---------------------------------------------------------------------------
# Root cause: the evidence-backed record, not a prose field
# ---------------------------------------------------------------------------


@router.get(
    "/{case_id}/root-cause",
    summary="The case's root-cause record (determined / hypothesis / undetermined)",
)
async def get_case_root_cause(
    case_id: str,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
) -> dict[str, Any]:
    """The record with its ledger citations, or an honest absence.

    ``record: null`` means no root-cause record exists for this case — it is
    never synthesized from the forensic agent's free-prose hypothesis, which
    stays what it is until someone promotes it into a record.
    """
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    record = await case_root_cause.fetch_record(db, tenant_id=user.tenant_id, case_id=cid)
    return {"case_id": str(cid), "record": record}


@router.put(
    "/{case_id}/root-cause",
    summary="Create or replace the case's root-cause record",
)
async def put_case_root_cause(
    case_id: str | uuid.UUID,
    body: case_root_cause.RootCauseRecordIn,
    db: DBSession,
    user: Annotated[AuthUser, Depends(require_permission("cases:write"))],
) -> dict[str, Any]:
    """One record per case, held to the contract.

    * ``determined`` requires at least one cited event, and **every citation
      must resolve to an Investigation Ledger entry** by ``(run_id, seq)`` —
      a citation that resolves to nothing is decoration, and the refusal
      names how many resolved.
    * ``undetermined`` must name the missing telemetry.

    Refusals are 422 with the rule in ``detail``, which the console surfaces
    verbatim in its toast — written for the analyst reading it.
    """
    existing = (
        await db.execute(
            text("SELECT id, status FROM aisoc_cases WHERE id = :cid AND tenant_id = :tenant_id"),
            {"cid": str(case_id), "tenant_id": str(user.tenant_id)},
        )
    ).fetchone()
    if existing is None:
        raise HTTPException(status_code=404, detail="Case not found")

    try:
        case_root_cause.validate_record(body)
    except case_root_cause.RootCauseValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if body.citations:
        resolved = await case_root_cause.count_resolving_ledger_entries(db, user.tenant_id, body.citations)
        wanted = len({(str(c.run_id), int(c.seq)) for c in body.citations})
        if resolved < wanted:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"{resolved} of {wanted} citations resolve to Investigation Ledger "
                    "entries; every citation must name an existing (run_id, seq). "
                    "A citation that resolves to nothing is decoration, not evidence."
                ),
            )

    record_id = await case_root_cause.upsert_record(
        db,
        tenant_id=user.tenant_id,
        case_id=existing.id if isinstance(existing.id, uuid.UUID) else uuid.UUID(str(existing.id)),
        record=body,
        created_by=getattr(user, "email", None),
    )
    await db.commit()
    return {
        "case_id": str(existing.id),
        "record_id": str(record_id),
        "status": body.status,
        "citations": len(body.citations),
    }


@router.get(
    "/{case_id}/postmortem",
    summary="Download the per-case blameless post-mortem (JSON or HTML)",
    response_model=None,
)
async def case_auto_postmortem(
    case_id: str,
    db: DBSession,
    user: CaseReader,
    format: Literal["json", "html"] = Query(
        "json",
        description=(
            "Response format. ``json`` returns the structured CasePostmortem; "
            "``html`` returns a print-ready blameless retrospective (use the "
            "browser's Save-as-PDF affordance for the runbook archive)."
        ),
    ),
) -> Any:
    """Generate a deterministic blameless post-mortem for one case.

    Distinct from ``/summary``: the summary is a snapshot of *what the case
    looks like right now*; the post-mortem is a retrospective oriented around
    *what happened, when did we find out, what did we do, and what should we
    change*. Both are deterministic — same case state in, same artefact out.
    """
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    postmortem = await build_case_postmortem(db, cid, user.tenant_id)
    if postmortem is None:
        raise HTTPException(status_code=404, detail="Case not found.")

    if format == "html":
        rendered = render_case_postmortem_html(postmortem)
        case_label = postmortem.case.case_number or str(postmortem.case.case_id)[:8]
        filename = _safe_filename_segment(f"case-{case_label}-postmortem") + ".html"
        return HTMLResponse(
            content=rendered,
            headers={"Content-Disposition": f'inline; filename="{filename}"'},
        )

    return postmortem


def _pdf_agents_error(response: httpx.Response) -> HTTPException:
    """Forward one readable message without embedding an upstream payload."""
    try:
        payload = response.json()
    except ValueError:
        payload = None
    detail = payload.get("detail") if isinstance(payload, dict) else None
    if isinstance(detail, list):
        detail = "; ".join(item["msg"] for item in detail if isinstance(item, dict) and isinstance(item.get("msg"), str))
    if not isinstance(detail, str) or not detail.strip():
        detail = f"PDF request failed ({response.status_code})"
    return HTTPException(status_code=response.status_code, detail=detail)


@router.get(
    "/{case_id}/investigations/{run_id}/report.pdf",
    summary="Download investigation PDF report",
)
async def case_investigation_pdf(
    case_id: str,
    run_id: str,
    db: DBSession,
    user: CaseReader,
) -> Response:
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    # UUID resolution alone does not establish that the case exists or is
    # owned by this tenant. Only the actual row can supply an accepted alias.
    case = (
        await db.execute(
            text("SELECT case_number FROM aisoc_cases WHERE id = :id AND tenant_id = :tenant_id"),
            {"id": cid, "tenant_id": user.tenant_id},
        )
    ).first()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    case_ids = {str(cid), case.case_number}
    filename = f"case-{_safe_filename_segment(case_id)}-{_safe_filename_segment(run_id)}.pdf"

    render_failed = False
    ledger_run = None
    if _looks_like_uuid(run_id):
        ledger_run = (
            await db.execute(
                select(InvestigationRun).where(
                    InvestigationRun.tenant_id == user.tenant_id,
                    InvestigationRun.id == uuid.UUID(run_id),
                )
            )
        ).scalar_one_or_none()
    if ledger_run is not None:
        if ledger_run.case_id not in case_ids:
            raise HTTPException(status_code=404, detail="Run not found")
        if ledger_run.status in {"completed", "closed"}:
            report = (
                await db.execute(
                    select(InvestigationArtifact.content)
                    .where(
                        InvestigationArtifact.tenant_id == user.tenant_id,
                        InvestigationArtifact.run_id == ledger_run.id,
                        InvestigationArtifact.kind == "report_md",
                    )
                    .order_by(InvestigationArtifact.created_at.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
            if report and report.strip():
                try:
                    pdf = await run_in_threadpool(render_investigation_pdf, report, case_id=str(cid))
                except InvestigationPdfUnavailable:
                    render_failed = True
                else:
                    return Response(
                        content=pdf,
                        media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
                    )

    # Stateful runs are replica-local. The Agents replica that reads the run
    # must verify both tenant and case in the same request that renders it.
    # Even without a persisted Markdown attempt, prefer a warm PDF when
    # available so an unhealthy API renderer cannot hide a valid export.
    params = {"case_id": str(cid), "try_pdf": "true"}
    if case.case_number:
        params["case_number"] = case.case_number
    try:
        resp = await _agents_proxy(
            "GET",
            f"/api/v1/investigations/{quote(run_id, safe='')}/case-report-export",
            headers={"X-AiSOC-Tenant-ID": str(user.tenant_id)},
            params=params,
        )
    except HTTPException:
        if render_failed:
            raise HTTPException(status_code=503, detail=PDF_UNAVAILABLE_DETAIL) from None
        raise
    if resp.status_code != 200:
        if resp.status_code == 404 and resp.headers.get("X-AiSOC-Report-Rejected") == "case-mismatch":
            raise HTTPException(status_code=404, detail="Run not found")
        if render_failed:
            raise HTTPException(status_code=503, detail=PDF_UNAVAILABLE_DETAIL)
        if resp.status_code == 404 and ledger_run is not None:
            if ledger_run.status not in {"completed", "closed"}:
                raise HTTPException(status_code=409, detail="Report not yet available: investigation is not complete")
            raise HTTPException(status_code=404, detail="Report not found")
        if resp.status_code >= 400:
            raise _pdf_agents_error(resp)
        raise HTTPException(status_code=502, detail="Invalid investigation PDF from agents")
    content_type = resp.headers.get("content-type", "").split(";")[0]
    rendered = resp.content
    if content_type == "application/json":
        try:
            payload = resp.json()
        except ValueError:
            payload = None
        document = payload.get("report_html") if isinstance(payload, dict) else None
        if not isinstance(document, str) or not document.strip():
            raise HTTPException(status_code=502, detail="Invalid investigation report from agents")
        try:
            rendered = await run_in_threadpool(render_investigation_html_pdf, document)
        except InvestigationPdfUnavailable as exc:
            raise HTTPException(status_code=503, detail=PDF_UNAVAILABLE_DETAIL) from exc
    if (
        content_type not in {"application/pdf", "application/json"}
        or not rendered.startswith(b"%PDF-")
        or not rendered.rstrip().endswith(b"%%EOF")
    ):
        if render_failed:
            raise HTTPException(status_code=503, detail=PDF_UNAVAILABLE_DETAIL)
        raise HTTPException(status_code=502, detail="Invalid investigation PDF from agents")
    return Response(
        content=rendered,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{case_id}/related", response_model=RelatedCasesResponse, summary="List related cases (by alert/observable overlap)")
async def list_related_cases(
    case_id: str,
    db: DBSession,
    user: CaseReader,
) -> RelatedCasesResponse:
    """Show shared evidence for this tenant's related cases without merging them."""
    cid = await _resolve_case_id(case_id, db, user.tenant_id)
    result = await find_related_cases(db, tenant_id=user.tenant_id, case_id=cid)
    if result is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return result
