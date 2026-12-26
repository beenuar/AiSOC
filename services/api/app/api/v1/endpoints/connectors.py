"""Connector management endpoints.

This module is the **operator-facing** half of the click-and-connect
connector platform. It speaks to two parties:

* The frontend AddConnector wizard, which needs the catalog of available
  connectors, their configuration schemas, full CRUD over connector
  instances scoped to the current tenant, and a way to "Test connection"
  before saving.
* The stateless ``services/connectors`` microservice, which owns the
  catalog, schemas, and the actual ``test_connection()`` runtimes for
  every concrete connector class.

Why this lives in the API service rather than connectors microservice:

* The API service owns Postgres and tenant scoping. Storing connector
  instance rows next to other tenant resources is the obvious place.
* The API service owns the credential vault. Cleartext credentials must
  *never* leave this service except inbound to the connectors microservice
  for an active "test connection" call, and only over the internal
  Docker / VPC network.
* The connectors microservice should stay stateless so it can scale
  horizontally and be redeployed without touching the database.

Tenant scoping invariants enforced here:

* Every read query filters on ``Connector.tenant_id == current_user.tenant_id``.
* Every write goes through ``require_permission("connectors:write")``.
* The catalog endpoint is tenant-agnostic — it advertises the build's
  capabilities, not any specific tenant's instances — so it lives behind
  ``connectors:read`` so unauthenticated discovery is impossible.
"""

from __future__ import annotations

import json
import logging
import re
import socket
import uuid
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.services.audit import emit_audit

# Connector type IDs are restricted to alphanumeric, hyphens, and underscores.
# This prevents path-traversal / partial-SSRF via user-supplied connector_type.
_CONNECTOR_TYPE_RE = re.compile(r"^[a-zA-Z0-9_\-]{1,100}$")

# Strip ASCII control characters (incl. newlines) before writing to log
# records — prevents log-injection when values originate from user input.
_LOG_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

# Inverse of _CONNECTOR_TYPE_RE — remove any character NOT in the safe set.
# Reconstructing the value this way breaks CodeQL's taint trace so the sanitised
# string is provably free of control characters and path-separator sequences.
_CONNECTOR_TYPE_UNSAFE_CHARS_RE = re.compile(r"[^a-zA-Z0-9_\-]")


def _safe_log_val(value: str) -> str:
    """Return *value* with ASCII control characters removed, safe for logging."""
    return _LOG_CTRL_RE.sub("", value)


def _safe_connector_type(value: str) -> str:
    """Reconstruct connector_type keeping only allowed chars; breaks taint trace."""
    return _CONNECTOR_TYPE_UNSAFE_CHARS_RE.sub("", value)[:100]


import httpx  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402
from sqlalchemy import Text, bindparam, case, func, literal_column, select, update  # noqa: E402
from sqlalchemy.dialects.postgresql import ARRAY, JSONB  # noqa: E402

from app._vendor.ssrf_guard import SSRFError, validate_outbound_url  # noqa: E402
from app.api.v1.deps import AuthUser, DBSession, require_permission  # noqa: E402
from app.api.v1.limits import refuse_if_over_limit  # noqa: E402
from app.core import connectors_auth  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.models.connector import Connector  # noqa: E402
from app.security.credential_vault import CredentialVaultError, get_vault  # noqa: E402
from app.services.connector_freshness import compute_freshness  # noqa: E402

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/connectors", tags=["connectors"])


# --------------------------------------------------------------- Pydantic schemas


class FreshnessSLOResponse(BaseModel):
    """Freshness verdict surfaced on every ``ConnectorResponse``.

    Driven by ``app.services.connector_freshness.compute_freshness``.
    The UI uses ``status`` to color the badge and ``seconds_since_last_event``
    + ``expected_cadence_seconds`` to render the tooltip ("expected within
    5 min, last event 12 min ago"). ``category`` is echoed back for
    client-side grouping without re-deriving it.
    """

    status: str  # unknown | green | yellow | red
    expected_cadence_seconds: int
    seconds_since_last_event: int | None
    category: str


class ConnectorResponse(BaseModel):
    """Public projection of a ``Connector`` row.

    ``auth_config`` is intentionally **omitted**. Even decrypted credentials
    should never round-trip back to the wizard — the user typed them once
    and they belong inside the vault from then on. Wizard-driven re-edit
    flows reset specific secret fields rather than reading the existing
    ones.

    ``connector_config`` *is* included because it holds non-secret runtime
    knobs (poll interval, region, log filters) that the wizard surfaces
    so an operator can tweak them without re-pasting credentials.
    """

    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    connector_type: str
    category: str
    is_enabled: bool
    connector_config: dict[str, Any]
    health_status: str
    last_health_check: datetime | None
    last_sync: datetime | None
    events_ingested: int
    events_dropped: int = 0
    error_count: int
    # Schema-drift sentinel state surfaced to the wizard so the
    # connector card can show "schema changed at <ts>" without a
    # second round-trip. Both fields are nullable for connectors
    # that haven't drifted (the steady-state expectation).
    schema_fingerprint: str | None = None
    last_schema_drift_at: datetime | None = None
    last_drift_details: dict[str, Any] | None = None
    # Workstream 1: timestamp of last *actual* event ingested. Distinct
    # from `last_sync` because empty polls advance `last_sync` but not
    # this. `last_event_kind` lets the UI label the preview row.
    last_event_at: datetime | None = None
    last_event_kind: str | None = None
    # Workstream 2: True when this row was created via the hosted OAuth
    # one-click flow rather than by pasting an API token. Drives the
    # "Reconnect" action in the UI (re-runs OAuth instead of asking for
    # the credential again).
    oauth_provisioned: bool = False
    # Workstream 4: per-instance capability downscoping. ``None`` means
    # "use everything the class declares"; an explicit list narrows the
    # agent's verbs for *this instance only*.
    allowed_capabilities: list[str] | None = None
    # What the stored credential is for: ``telemetry`` (read-only verbs) or
    # ``response`` (every verb the executor implements). See migration 204.
    credential_role: Literal["telemetry", "response"] = "response"
    # Workstream 5: freshness SLO badge driven by per-class cadence
    # (5 min EDR, 60 min vuln, etc). Computed on read against
    # ``last_event_at``; never persisted, so the verdict is always
    # current as of the request.
    freshness: FreshnessSLOResponse | None = None
    tags: list
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


def _build_connector_response(connector: Connector) -> ConnectorResponse:
    """Hydrate a ``ConnectorResponse`` and attach the live freshness SLO.

    Centralised so list/get/create/update/PUT-capabilities all return the
    same shape. Pure projection — no DB round-trips, ``compute_freshness``
    runs against the row's own ``last_event_at`` and ``category`` columns.
    Honors a per-instance cadence override at
    ``connector_config.expected_cadence_seconds`` so an operator can
    declare "this Splunk instance polls hourly, don't paint yellow"
    without changing the global table.
    """
    response = ConnectorResponse.model_validate(connector)
    override = None
    cfg = connector.connector_config or {}
    raw_override = cfg.get("expected_cadence_seconds") if isinstance(cfg, dict) else None
    if isinstance(raw_override, int | float):
        override = int(raw_override)
    verdict = compute_freshness(
        category=connector.category,
        last_event_at=connector.last_event_at,
        override_seconds=override,
    )
    response.freshness = FreshnessSLOResponse(**verdict.to_dict())
    return response


class LastEventResponse(BaseModel):
    """Lightweight payload for the verify-data-flowing screen.

    The onboarding flow polls this every few seconds while waiting for
    the first event to land. Keeping the shape minimal avoids paying
    the full ``ConnectorResponse`` cost on every poll tick.
    """

    connector_id: uuid.UUID
    last_event_at: datetime | None
    last_event_kind: str | None
    events_ingested: int
    last_sync: datetime | None
    health_status: str
    # Convenience: a server-side computed answer to "has data started
    # flowing yet?" so the client doesn't have to know the rule.
    data_flowing: bool


class TroubleshootRequest(BaseModel):
    """AI-troubleshooter input from the wizard's failure UX."""

    connector_type: str = Field(min_length=1, max_length=100)
    error: str = Field(min_length=1, max_length=4000)
    auth_config_keys: list[str] = Field(
        default_factory=list,
        description=(
            "Names of fields the operator filled in. Values are intentionally "
            "*not* sent — the troubleshooter doesn't need plaintext credentials "
            "to diagnose '401 Unauthorized'."
        ),
    )


class TroubleshootResponse(BaseModel):
    """Structured guidance the wizard renders next to a failed test."""

    likely_cause: str
    fix_steps: list[str]
    doc_link: str | None = None


class ConnectorHealthSummary(BaseModel):
    """Tenant-wide rollup of connector health for the dashboard.

    The web console shows a small "Connector Health" tile at the top
    of the Connectors page; this endpoint feeds that tile so the UI
    can render it without iterating the full list client-side.
    """

    total: int
    healthy: int
    unhealthy: int
    unknown: int
    drifted: int
    drifted_recently: int  # last 24 h
    last_drift_at: datetime | None
    total_events_ingested: int
    total_events_dropped: int


class CreateConnectorRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    connector_type: str = Field(min_length=1, max_length=100)
    category: str | None = Field(
        default=None,
        max_length=50,
        description="Optional override; defaults to the catalog entry's category.",
    )
    auth_config: dict[str, Any] = Field(default_factory=dict)
    connector_config: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    credential_role: Literal["telemetry", "response"] = Field(
        default="response",
        description=(
            "telemetry: the credential may perform read-only verbs only, and response verbs are refused "
            "with a diagnostic. response: every verb the connector's executor implements."
        ),
    )


class UpdateConnectorRequest(BaseModel):
    """Partial update of a saved connector.

    ``auth_config`` and ``connector_config`` are merged into what is stored,
    one top-level key at a time: a key the caller supplies replaces the stored
    value, a key supplied as ``null`` is removed, and a key the caller omits
    is left alone. That is what lets the console's edit dialog rotate one
    secret without re-typing the others, and change a poll knob without
    clearing the ``checkpoint`` and ``filter_rules`` the connectors service
    keeps in the same column.
    """

    name: str | None = Field(default=None, min_length=1, max_length=255)
    is_enabled: bool | None = None
    auth_config: dict[str, Any] | None = None
    connector_config: dict[str, Any] | None = None
    tags: list[str] | None = None
    credential_role: Literal["telemetry", "response"] | None = None


class TestConnectionRequest(BaseModel):
    """Inline credential-test payload used by the wizard *before* saving.

    The wizard collects credentials in-browser, calls this endpoint, and
    only persists the connector if the test succeeds. We intentionally
    do *not* let the wizard test against an existing instance — that's
    a separate path (:func:`test_existing_connector`) that decrypts the
    stored creds first.
    """

    connector_type: str = Field(min_length=1, max_length=100)
    auth_config: dict[str, Any] = Field(default_factory=dict)
    connector_config: dict[str, Any] = Field(default_factory=dict)


class UpdateCapabilitiesRequest(BaseModel):
    """Per-instance capability downscoping payload (Workstream 4).

    ``None`` removes the downscope ("agent may use every capability the
    connector class declares"). An explicit list — possibly empty —
    becomes the canonical allow-list. Validation against the connector
    class's declared capabilities happens server-side so a tampered
    request can't widen the agent's reach beyond what the connector
    code actually implements.
    """

    allowed_capabilities: list[str] | None = Field(
        default=None,
        description=(
            "Capability strings (e.g. ['pull_alerts','query_logs']) the agent "
            "is permitted to invoke against this instance. None = no downscope."
        ),
    )


# ------------------------------------------------------------- internal helpers


_CATALOG_TIMEOUT = httpx.Timeout(
    settings.CONNECTORS_SERVICE_TIMEOUT_SECONDS,
    connect=min(5.0, settings.CONNECTORS_SERVICE_TIMEOUT_SECONDS),
)


def _connectors_service_url(path: str) -> str:
    """Build a URL into the stateless connectors microservice."""
    base = settings.CONNECTORS_SERVICE_URL.rstrip("/")
    suffix = path if path.startswith("/") else f"/{path}"
    return f"{base}/api/v1{suffix}"


def _service_token() -> str:
    """The shared secret this service presents to the connectors service."""
    return connectors_auth.service_token()


def _catalog_headers(tenant_id: uuid.UUID | str | None) -> dict[str, str]:
    """Credential + tenant assertion for a proxied connectors-service call.

    Delegates to :mod:`app.core.connectors_auth`, which is now the single
    implementation. This route had the only correct one for a while, and two
    later callers in ``federated.py`` and ``case_fanout.py`` were written
    without it and were answered 401 on every deployment. Keeping a second
    copy here is how that happens again.
    """
    return connectors_auth.connectors_headers(tenant_id)


#: Where a catalog came from. The distinction is load-bearing: see
#: :class:`CatalogResult`.
CATALOG_LIVE = "live"
CATALOG_BUNDLED = "bundled"


@dataclass(frozen=True)
class CatalogResult:
    """A connector catalog and an honest account of where it came from.

    The bundled catalog exists for exactly one situation: **the connectors
    service is not deployed, or is not answering, and the console still has
    to render the AddConnector wizard.** That is worth having. What is not
    worth having is a fallback that cannot be told apart from the live
    registry, because then a wrong catalog is served with the same confidence
    as a right one — and this one was wrong, by 58 connectors, for as long as
    nobody happened to compare the two by hand.

    So provenance travels with the payload:

    ``source``
        ``live`` when the connectors service answered, ``bundled`` when the
        catalog came out of the image.
    ``degraded``
        True only when we *wanted* live and could not get it. A deployment
        with no connectors service at all is ``bundled`` but not degraded —
        the bundle is that deployment's source of truth, and flagging it
        would train operators to ignore the flag.
    ``reason``
        Why, in one token, for the log line and the API response.

    ``degraded`` is what stops :func:`_validate_connector_type` from claiming
    a connector type is unknown when it simply could not look it up.
    """

    entries: list[dict[str, Any]]
    source: str
    degraded: bool = False
    reason: str = ""


# Catalog bundled into the API image, generated from the connectors registry
# by `scripts/generate_connector_catalog_fallback.py` and kept in sync by
# `--check` in CI. Generated rather than hand-refreshed because a hand-refresh
# is a step someone has to remember: this file sat 58 connectors behind the
# registry it is a copy of, and nothing failed.
_FALLBACK_CATALOG_PATH = Path(__file__).resolve().parents[3] / "data" / "connector_catalog_fallback.json"


def _load_fallback_catalog() -> list[dict[str, Any]]:
    """Return the bundled connector catalog, or an empty list if missing."""
    try:
        with _FALLBACK_CATALOG_PATH.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        logger.warning(
            "connectors_service.catalog.fallback_unavailable path=%s error=%s",
            _FALLBACK_CATALOG_PATH,
            type(exc).__name__,
        )
        return []
    return data if isinstance(data, list) else []


async def _fetch_catalog(tenant_id: uuid.UUID | str | None) -> CatalogResult:
    """Pull the connector catalog from the connectors service, with fallback.

    ``tenant_id`` is the tenant this call is being made on behalf of, and is
    required rather than defaulted: the connectors service will refuse a
    service token that does not declare one, and a parameter that defaults to
    ``None`` is a parameter call sites forget. Pass ``None`` explicitly for
    the few callers that genuinely act outside a tenant.

    Resolution order:
      1. ``CONNECTORS_SERVICE_URL`` set and answering — the live registry, so
         a newly added connector works without an API redeploy.
      2. The catalog bundled in the image, tagged with why it was used.
    """
    base_url = (getattr(settings, "CONNECTORS_SERVICE_URL", "") or "").strip()
    if not base_url:
        # Not degraded: no connectors service is deployed, so the bundle is
        # this deployment's source of truth rather than a stand-in for one.
        logger.info("connectors_service.catalog.using_bundled reason=no_url_configured")
        return CatalogResult(entries=_load_fallback_catalog(), source=CATALOG_BUNDLED, reason="no_url_configured")

    url = _connectors_service_url("/connectors/schemas")
    try:
        async with httpx.AsyncClient(timeout=_CATALOG_TIMEOUT) as client:
            resp = await client.get(url, headers=_catalog_headers(tenant_id))
            resp.raise_for_status()
    except httpx.HTTPError as exc:
        # Logged at warning with the status when there was one: a 401 here
        # means this proxy's credential is wrong, which is a configuration
        # fault that previously presented as "the service is down".
        upstream_status = getattr(getattr(exc, "response", None), "status_code", None)
        logger.warning(
            "connectors_service.catalog.unreachable url=%s error_type=%s status=%s falling_back=true",
            _safe_log_val(url),
            type(exc).__name__,
            upstream_status,
        )
        fallback = _load_fallback_catalog()
        if fallback:
            return CatalogResult(
                entries=fallback,
                source=CATALOG_BUNDLED,
                degraded=True,
                reason=f"connectors_service_unreachable:{type(exc).__name__}",
            )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="connectors service is unavailable; cannot list connector catalog",
        ) from exc

    body = resp.json()
    schemas = body.get("schemas") or []
    if not isinstance(schemas, list):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="connectors service returned a malformed catalog",
        )
    return CatalogResult(entries=schemas, source=CATALOG_LIVE)


async def _validate_connector_type(connector_type: str, tenant_id: uuid.UUID | str | None) -> dict[str, Any]:
    """Return the catalog entry for ``connector_type``, or refuse.

    Two different refusals, because "this connector does not exist" and "I
    could not find out whether it exists" are different facts:

    422
        The catalog we consulted is authoritative for this deployment and
        does not list the type.
    503
        The connectors service was configured but unreachable, so the bundled
        catalog stood in. It is generated from the registry at image-build
        time, so it is not stale — but a connectors service rolled forward
        ahead of this image legitimately knows types this image does not, and
        telling an operator their brand-new connector is "unknown" sends them
        to debug the wrong thing. This is the failure mode the stale bundle
        used to produce on every single request.
    """
    catalog = await _fetch_catalog(tenant_id)
    for entry in catalog.entries:
        if entry.get("connector_id") == connector_type:
            return entry
    if catalog.degraded:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                f"cannot validate connector_type '{_safe_connector_type(connector_type)}': the connectors "
                f"service is unreachable ({catalog.reason}) and the bundled catalog may lag it"
            ),
        )
    known = sorted(e.get("connector_id", "?") for e in catalog.entries)
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail=f"unknown connector_type '{connector_type}'. Known types: {', '.join(known) or '(none)'}",
    )


#: The remedy for a vault that will not encrypt. `.env.example` used to ship
#: ``AISOC_CREDENTIAL_KEY=replace-me-…``, which is non-empty and not a valid
#: Fernet key, so the documented ``cp .env.example .env`` produced this 500 on
#: every connector save while *not* copying the template produced a working
#: vault. The template now ships the key empty and `make env` generates a real
#: one; naming the command here means an operator who still hits this has the
#: fix in the message rather than in a changelog.
_VAULT_HINT = "Run `make env` to generate a valid AISOC_CREDENTIAL_KEY, then restart the API."

#: What an operator is told when the connectors service refuses this proxy's
#: credential. It names the status and the service because the alternative —
#: what the wizard showed for as long as this was broken — is the bare string
#: "Connection test failed", which points at the customer's Splunk instead of
#: at the deployment's own configuration.
_SERVICE_AUTH_HINT = (
    "AiSOC's API could not authenticate to its own connectors service, so your credentials were "
    "never sent upstream. Set AISOC_SERVICE_TOKEN to the same value in .env for both services "
    "(`make env` generates one) and restart, or check SECRET_KEY matches across them."
)


async def _proxy_test_connection(
    connector_type: str,
    auth_config: dict[str, Any],
    connector_config: dict[str, Any],
    tenant_id: uuid.UUID | str | None,
) -> dict[str, Any]:
    """POST plaintext credentials at the stateless test endpoint.

    The credentials cross the trust boundary between the API service and
    the connectors microservice **only here**. We expect that boundary to
    be a Docker / k8s internal network; if you're putting the connectors
    service on the public internet, terminate TLS in front of it and
    add a shared-secret header (mirroring how the realtime push proxy in
    this codebase does it).

    ``tenant_id`` is required, not defaulted, for the same reason as in
    :func:`_fetch_catalog`: every route on the connectors service sits behind
    ``require_console_or_service_auth``, which refuses a service token that
    does not declare the tenant it acts for. This call used to send no
    ``headers=`` at all — the catalog call beside it was fixed and this one was
    not — so it was answered 401 on every single invocation, and 401 was the
    one status the ladder below did not branch on. The function then fell
    through to ``resp.json()`` and returned a body with no ``success`` key,
    which the wizard renders as "Connection test failed" while its own help
    text promises "Credentials are tested against the upstream API". The
    upstream API was never reached.
    """
    if not _CONNECTOR_TYPE_RE.match(connector_type):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="connector_type contains invalid characters",
        )
    url = _connectors_service_url(f"/connectors/{connector_type}/test")
    payload = {
        "auth_config": auth_config,
        "connector_config": connector_config,
    }
    try:
        async with httpx.AsyncClient(timeout=_CATALOG_TIMEOUT) as client:
            resp = await client.post(url, json=payload, headers=_catalog_headers(tenant_id))
    except httpx.HTTPError as exc:
        logger.warning(
            "connectors_service.test.unreachable err=%s",
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "AiSOC's connectors service is not reachable, so your credentials were never sent "
                "upstream. It ships in the `full` profile: start it with `make up-full`, or "
                "`docker compose up -d connectors` to add just this one."
            ),
        ) from exc

    # 404 from the microservice = unknown connector_type. We've already
    # validated against the catalog by the time we get here, so a 404 now
    # means a race (someone redeployed the connectors service mid-request);
    # surface it as a 503 since it's transient.
    if resp.status_code == status.HTTP_404_NOT_FOUND:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"connector '{connector_type}' is no longer available in the connectors service",
        )
    # 401/403 is this deployment's own service-to-service auth, never the
    # vendor's. Saying so is the difference between an operator checking
    # AISOC_SERVICE_TOKEN and an operator re-issuing a perfectly good Splunk
    # token because the product told them their credentials failed.
    if resp.status_code in (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN):
        logger.error(
            "connectors_service.test.service_auth_rejected status=%s connector_type=%s",
            resp.status_code,
            # Sanitised inline rather than through `_safe_connector_type`.
            # CodeQL's taint tracker does not follow the helper across the
            # function boundary but does recognise this replace chain, so the
            # helper form raises py/log-injection (#924) on a value that was
            # already `_CONNECTOR_TYPE_RE`-validated at the top of this
            # function. Inline keeps the property visible to the scanner and
            # to the next reader.
            str(connector_type).replace("\r", "").replace("\n", " ")[:100],
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"connectors service returned HTTP {resp.status_code} to this API's service credential. {_SERVICE_AUTH_HINT}",
        )
    if resp.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY:
        # Forward the schema-mismatch detail so the wizard can highlight
        # the offending field.
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=resp.json().get("detail", "connector config does not match schema"),
        )
    if resp.status_code >= 500:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"connectors service failed while testing connection (HTTP {resp.status_code})",
        )
    # Anything else in the 4xx range is still not a verdict about the vendor.
    # The ladder above used to end at >=500, so every unhandled status fell
    # through to the JSON decode below and returned whatever shape the body
    # happened to have — which for an error body is one with no `success` key.
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=(
                f"connectors service returned an unexpected HTTP {resp.status_code} while testing "
                f"this connector; your credentials were not sent upstream"
            ),
        )

    body: dict[str, Any]
    try:
        body = resp.json()
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="connectors service returned a non-JSON response",
        ) from exc
    if not isinstance(body, dict):
        body = {"success": False, "error": "malformed response"}
    if "success" not in body:
        # A 2xx with no verdict is not a pass. The wizard branches on
        # `result.success`, so an absent key reads as failure with no message —
        # exactly the dead end this function used to produce on a 401.
        body = {
            **body,
            "success": False,
            "error": body.get("detail") or "connectors service returned a response with no success verdict",
        }
    return body


# ---------------------------------------------------------------------- catalog


@router.get("/catalog")
async def list_catalog(
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:read"))],
) -> dict[str, Any]:
    """Return the catalog of available connectors with their schemas.

    The wizard calls this once on open to populate the connector picker
    and to render the schema-driven configuration form. It is tenant-agnostic
    — every tenant in this build sees the same catalog — but still gated
    behind authentication.
    """
    catalog = await _fetch_catalog(current_user.tenant_id)
    return {
        "connectors": catalog.entries,
        # Provenance ships with the list so the wizard can say "this may lag
        # the live registry" instead of presenting a stand-in as the real one.
        "source": catalog.source,
        "degraded": catalog.degraded,
        "reason": catalog.reason,
    }


# ------------------------------------------------------------------ health summary


@router.get("/health", response_model=ConnectorHealthSummary)
async def connector_health_summary(
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:read"))],
    db: DBSession,
) -> ConnectorHealthSummary:
    """Aggregate per-tenant connector health for the dashboard tile.

    Single SELECT scan; we deliberately do *not* group in SQL because
    Postgres' filter expressions over a few hundred rows are negligible
    compared to the round-trip, and the resulting Python is a lot easier
    to read than five COUNT(*) FILTER clauses.
    """
    result = await db.execute(select(Connector).where(Connector.tenant_id == current_user.tenant_id))
    connectors = list(result.scalars().all())

    now = datetime.now(UTC)
    twenty_four_hours_ago_seconds = 24 * 60 * 60

    total = len(connectors)
    healthy = 0
    unhealthy = 0
    unknown = 0
    drifted = 0
    drifted_recently = 0
    last_drift_at: datetime | None = None
    total_events_ingested = 0
    total_events_dropped = 0

    for c in connectors:
        if c.health_status == "healthy":
            healthy += 1
        elif c.health_status == "unhealthy":
            unhealthy += 1
        else:
            unknown += 1

        total_events_ingested += int(c.events_ingested or 0)
        total_events_dropped += int(getattr(c, "events_dropped", 0) or 0)

        drift_at = getattr(c, "last_schema_drift_at", None)
        if drift_at is not None:
            drifted += 1
            if last_drift_at is None or drift_at > last_drift_at:
                last_drift_at = drift_at
            # Compare in seconds so we don't depend on timedelta arithmetic
            # being available on every datetime variant Postgres can return.
            if (now - drift_at).total_seconds() <= twenty_four_hours_ago_seconds:
                drifted_recently += 1

    return ConnectorHealthSummary(
        total=total,
        healthy=healthy,
        unhealthy=unhealthy,
        unknown=unknown,
        drifted=drifted,
        drifted_recently=drifted_recently,
        last_drift_at=last_drift_at,
        total_events_ingested=total_events_ingested,
        total_events_dropped=total_events_dropped,
    )


# ------------------------------------------------------------------ pre-save test


@router.post("/test")
async def test_connection(
    request: TestConnectionRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:write"))],
) -> dict[str, Any]:
    """Wizard-side "Test connection" before saving.

    The wizard sends plaintext credentials directly here. We validate the
    connector type against the catalog, then forward the payload to the
    connectors microservice's stateless test endpoint. **Nothing is
    persisted** — these credentials never touch Postgres or the vault.
    """
    await _validate_connector_type(request.connector_type, current_user.tenant_id)
    return await _proxy_test_connection(
        request.connector_type,
        request.auth_config,
        request.connector_config,
        current_user.tenant_id,
    )


# ------------------------------------------------------------------ instance CRUD


@router.get("", response_model=list[ConnectorResponse])
async def list_connectors(
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:read"))],
    db: DBSession,
) -> list[ConnectorResponse]:
    """List all connector instances for the caller's tenant."""
    result = await db.execute(select(Connector).where(Connector.tenant_id == current_user.tenant_id).order_by(Connector.created_at))
    connectors = result.scalars().all()
    return [_build_connector_response(c) for c in connectors]


def merge_config_patch(stored: Any, patch: dict[str, Any]) -> dict[str, Any]:
    """Merge one PATCH body into a stored config blob, a top-level key at a time.

    A supplied key replaces the stored value, a key supplied as ``None`` is
    removed, and every key the patch does not name survives. This is RFC 7396
    applied at depth one: nested values (a pasted service-account JSON, a
    ``filter_rules`` list) are replaced as a unit, never merged into.

    A stored value that is not a mapping is treated as empty. The connectors
    service heals the legacy array shape on its own writes, and a row still in
    that shape cannot be listed through :class:`ConnectorResponse` anyway.
    """
    merged: dict[str, Any] = dict(stored) if isinstance(stored, dict) else {}
    for key, value in patch.items():
        if value is None:
            merged.pop(key, None)
        else:
            merged[key] = value
    return merged


def _refuse_internal_destinations(*configs: dict[str, Any] | None) -> None:
    """Refuse connector config whose URL-shaped values point inside the deployment.

    Registration-time feedback for GHSA-cq4g-g6wp-4m2w. The connectors
    service enforces the same rule at every construction site (test, resource
    reads, scheduled polls), so this is the early 422 in the wizard rather
    than the security boundary — but a destination that can never be polled
    should be refused before it is vault-encrypted and stored. Matches on the
    value's shape, not the key name, for the same reason the connectors-side
    helper does: ``base_url`` is one of a dozen spellings. A hostname that
    merely fails to resolve passes through — the connector's own "DNS lookup
    failed" is the right wizard message — while metadata, loopback and
    private ranges (without ``AISOC_SSRF_ALLOW_PRIVATE``) are refused.
    """
    for config in configs:
        for field_name, value in (config or {}).items():
            items = value if isinstance(value, list) else [value]
            for item in items:
                if not isinstance(item, str) or not item.startswith(("http://", "https://")):
                    continue
                try:
                    validate_outbound_url(item)
                except SSRFError as exc:
                    if isinstance(exc.__cause__, socket.gaierror):
                        continue
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail=f"{field_name}: destination refused: {exc}",
                    ) from exc


async def _audit_connector(
    db: DBSession,
    user: AuthUser,
    request: Request,
    connector_id: uuid.UUID,
    action: str,
    changes: dict[str, Any] | None = None,
) -> None:
    """Record the operation without serializing the connector or its configuration."""
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        # Service principals have no corresponding users row.
        actor_id=None if user.role == "api_service" else user.user_id,
        actor_email=user.email,
        api_key_prefix=user.api_key_prefix,
        request=request,
        action=action,
        resource="connector",
        resource_id=str(connector_id),
        changes=changes,
    )


@router.post("", response_model=ConnectorResponse, status_code=status.HTTP_201_CREATED)
async def create_connector(
    request: CreateConnectorRequest,
    http_request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:write"))],
    db: DBSession,
) -> ConnectorResponse:
    """Create a new connector instance.

    ``connector_type`` is validated against the live catalog. ``category``
    defaults to the catalog entry's category if the caller doesn't override
    it — that's the common case and keeps the wizard payload small.
    ``auth_config`` is encrypted with the credential vault before it
    touches Postgres.
    """
    # Before anything is encrypted or written. A ceiling checked after the
    # row exists is not a ceiling, and the vault call below is the expensive
    # part of this handler.
    await refuse_if_over_limit(db, current_user.tenant_id, "connectors")

    # Before encryption and storage: a destination inside the deployment can
    # never be polled (the connectors service refuses it at every
    # construction site), so saving it would only manufacture a permanently
    # unhealthy instance (GHSA-cq4g-g6wp-4m2w).
    _refuse_internal_destinations(request.auth_config, request.connector_config)

    catalog_entry = await _validate_connector_type(request.connector_type, current_user.tenant_id)
    category = request.category or catalog_entry.get("category") or "uncategorized"

    try:
        encrypted_auth = get_vault().encrypt_dict(request.auth_config or {})
    except CredentialVaultError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"credential vault unavailable: {exc}. {_VAULT_HINT}",
        ) from exc

    connector = Connector(
        tenant_id=current_user.tenant_id,
        name=request.name,
        connector_type=request.connector_type,
        category=category,
        auth_config=encrypted_auth,
        connector_config=request.connector_config,
        tags=request.tags,
        credential_role=request.credential_role,
    )
    db.add(connector)
    await db.flush()
    await _audit_connector(db, current_user, http_request, connector.id, "connectors:create", {"is_enabled": connector.is_enabled})
    await db.commit()
    await db.refresh(connector)
    return _build_connector_response(connector)


@router.get("/{connector_id}", response_model=ConnectorResponse)
async def get_connector(
    connector_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:read"))],
    db: DBSession,
) -> ConnectorResponse:
    """Get a connector instance by ID, scoped to the caller's tenant."""
    result = await db.execute(
        select(Connector).where(
            Connector.id == connector_id,
            Connector.tenant_id == current_user.tenant_id,
        )
    )
    connector = result.scalar_one_or_none()
    if connector is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    return _build_connector_response(connector)


@router.patch("/{connector_id}", response_model=ConnectorResponse)
async def update_connector(
    connector_id: uuid.UUID,
    request: UpdateConnectorRequest,
    http_request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:write"))],
    db: DBSession,
) -> ConnectorResponse:
    """Update a connector's configuration or state.

    Only fields the caller supplies are touched, and the two config blobs
    are merged key by key rather than replaced (see
    :class:`UpdateConnectorRequest`). Replacing them wholesale meant an edit
    that re-typed one secret erased every other one, and an edit to one poll
    knob erased the checkpoint, so the next poll re-read its whole lookback.
    """
    # Lock the row for the read-merge-write below. The scheduler advances
    # ``connector_config.checkpoint`` and the OAuth refresh worker rewrites
    # ``auth_config`` on their own schedules; without the lock a write of
    # theirs landing between this read and the update would be overwritten
    # with the stale copy merged here.
    result = await db.execute(
        select(Connector)
        .where(
            Connector.id == connector_id,
            Connector.tenant_id == current_user.tenant_id,
        )
        .with_for_update()
    )
    connector = result.scalar_one_or_none()
    if connector is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")

    # Same rule as create: a saved destination edited to point inside the
    # deployment is the update-model half of GHSA-cq4g-g6wp-4m2w.
    _refuse_internal_destinations(request.auth_config, request.connector_config)

    updates: dict[str, Any] = {}
    for field in ("name", "is_enabled", "auth_config", "connector_config", "tags", "credential_role"):
        val = getattr(request, field, None)
        if val is None:
            continue
        if field in ("auth_config", "connector_config"):
            val = merge_config_patch(getattr(connector, field), val)
        if field == "auth_config":
            # Stored leaves are already vault tokens, which ``encrypt``
            # passes through unchanged, so this encrypts only the values
            # the caller supplied in cleartext.
            try:
                val = get_vault().encrypt_dict(val)
            except CredentialVaultError as exc:
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail=f"credential vault unavailable: {exc}. {_VAULT_HINT}",
                ) from exc
        updates[field] = val

    if updates:
        # Keep only the fixed field names above and the resulting enabled flag.
        changes: dict[str, Any] = {"fields": sorted(updates)}
        if request.is_enabled is not None:
            changes["is_enabled"] = request.is_enabled
        updates["updated_at"] = datetime.now(UTC)
        await db.execute(
            update(Connector).where(Connector.id == connector_id, Connector.tenant_id == current_user.tenant_id).values(**updates)
        )
        await _audit_connector(db, current_user, http_request, connector_id, "connectors:update", changes)
        await db.commit()
        await db.refresh(connector)

    return _build_connector_response(connector)


@router.put("/{connector_id}/capabilities", response_model=ConnectorResponse)
async def update_connector_capabilities(
    connector_id: uuid.UUID,
    request: UpdateCapabilitiesRequest,
    http_request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:write"))],
    db: DBSession,
) -> ConnectorResponse:
    """Downscope which capabilities the agent may invoke against this instance.

    The contract:

    * ``allowed_capabilities = None`` clears the downscope. The agent reverts
      to the connector class's full ``capabilities()`` declaration.
    * ``allowed_capabilities = []`` is a *legitimate* operator action: it
      pins the agent to zero capabilities for this instance. Polling and
      data ingestion are unaffected — only agent-initiated actions are
      gated by this column.
    * Any string in the list MUST appear in the connector class's declared
      capabilities. We validate against the live catalog so a tampered
      request can't widen the agent's reach beyond what the connector code
      actually implements.

    The narrowing happens at the read path
    (``BaseConnector.effective_capabilities()``), not here, so the column
    is purely a per-instance allow-list — flipping it back to ``None``
    instantly restores the class default with no migration.
    """
    result = await db.execute(
        select(Connector).where(
            Connector.id == connector_id,
            Connector.tenant_id == current_user.tenant_id,
        )
    )
    connector = result.scalar_one_or_none()
    if connector is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Connector not found",
        )

    # None restores the class defaults. Zero explicitly disables all capabilities.
    allowed_count = None
    if request.allowed_capabilities is not None:
        # Validate every requested capability against the connector class's
        # declared set. We pull from the live catalog (rather than a hard-coded
        # enum on the API side) so newly-added capabilities are usable as soon
        # as the connectors microservice rolls them out, with no API redeploy.
        catalog_entry = await _validate_connector_type(connector.connector_type, current_user.tenant_id)
        declared_caps_raw = catalog_entry.get("capabilities") or []
        declared_caps = {str(c) for c in declared_caps_raw}
        requested_caps = {str(c) for c in request.allowed_capabilities}
        allowed_count = len(requested_caps)
        unknown = sorted(requested_caps - declared_caps)
        if unknown:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"Capabilities not declared by connector "
                    f"'{_safe_log_val(connector.connector_type)}': "
                    f"{', '.join(unknown)}. "
                    f"Declared: {', '.join(sorted(declared_caps)) or '(none)'}"
                ),
            )

    # Catalog validation above can overlap a removal. Record only a saved update.
    saved = await db.execute(
        update(Connector)
        .where(Connector.id == connector_id, Connector.tenant_id == current_user.tenant_id)
        .values(
            allowed_capabilities=request.allowed_capabilities,
            updated_at=datetime.now(UTC),
        )
        .returning(Connector.id)
    )
    if saved.scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    await _audit_connector(db, current_user, http_request, connector_id, "connectors:update_capabilities", {"allowed_count": allowed_count})
    await db.commit()
    await db.refresh(connector)

    # Audit log: only emit fields with provably bounded shape.
    # ``request.allowed_capabilities`` is a list of caller-supplied strings
    # and would otherwise carry taint into the log record (CodeQL
    # py/log-injection). The capability *count* is sufficient for ops
    # forensics — the full set is already persisted on the row above and
    # can be recovered from the DB, which is the source of truth anyway.
    logger.info(
        "connector.capabilities.updated",
        extra={
            "tenant_id": current_user.tenant_id,
            "connector_id": str(connector_id),
            "connector_type": _safe_connector_type(connector.connector_type),
            "allowed_count": len(request.allowed_capabilities or []),
        },
    )

    return _build_connector_response(connector)


@router.delete("/{connector_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_connector(
    connector_id: uuid.UUID,
    http_request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:delete"))],
    db: DBSession,
) -> None:
    """Delete a connector instance."""
    result = await db.execute(
        select(Connector)
        .where(
            Connector.id == connector_id,
            Connector.tenant_id == current_user.tenant_id,
        )
        .with_for_update()
    )
    connector = result.scalar_one_or_none()
    if connector is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    await db.delete(connector)
    await _audit_connector(db, current_user, http_request, connector_id, "connectors:delete", {"is_enabled": connector.is_enabled})
    await db.commit()


# ----------------------------------------------------------- existing-instance test

# Written during ordinary background ingestion, not saved connection settings.
# Strip these same keys from both the probe payload and the comparison. Other
# operator settings deliberately count as changes, even if a connector ignores
# them; background cursors need not make a healthy connection test fail.
_SAVED_TEST_CURSOR_KEYS = ("checkpoint", "phishing_report_watermark")


def _normalize_test_config(column: Any) -> Any:
    # Both SQL NULL and JSON null were sent to the probe as {}.
    return func.coalesce(
        func.nullif(column, literal_column("'null'::jsonb", JSONB)),
        literal_column("'{}'::jsonb", JSONB),
    )


def _without_test_cursors(column: Any) -> Any:
    config = _normalize_test_config(column)
    return case(
        (
            func.jsonb_typeof(config) == "object",
            config.op("-")(bindparam("test_cursor_keys", list(_SAVED_TEST_CURSOR_KEYS), type_=ARRAY(Text))),
        ),
        # Do not subtract keys from a legacy scalar or malformed array.
        else_=config,
    )


@router.post(
    "/{connector_id}/test",
    status_code=status.HTTP_200_OK,
    responses={409: {"description": "The connector's settings changed or it was removed during the test."}},
)
async def test_existing_connector(
    connector_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:write"))],
    db: DBSession,
) -> dict[str, Any]:
    """Run a live ``test_connection`` against a saved connector instance.

    Flow:

    1. Fetch the row, scoped to the caller's tenant.
    2. Decrypt ``auth_config`` via the vault.
    3. Forward to the connectors microservice with both the decrypted
       credentials and the non-secret ``connector_config``.
    4. Update the row's ``health_status`` / ``last_health_check`` based on
       the verdict, only if the saved settings still match the probe.
    """
    result = await db.execute(
        select(Connector).where(
            Connector.id == connector_id,
            Connector.tenant_id == current_user.tenant_id,
        )
    )
    connector = result.scalar_one_or_none()
    if connector is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")

    connector_type = connector.connector_type
    saved_auth = deepcopy(connector.auth_config)
    saved_config = deepcopy(connector.connector_config)
    probe_config = deepcopy(saved_config or {})
    if isinstance(probe_config, dict):
        for key in _SAVED_TEST_CURSOR_KEYS:
            probe_config.pop(key, None)

    try:
        decrypted_auth = get_vault().decrypt_dict(deepcopy(saved_auth or {}))
    except CredentialVaultError as exc:
        # A vault failure on *decryption* almost always means the stored
        # ciphertext was written under a key that's no longer in the keyring
        # (key rotation gone wrong). Surface it as 500 rather than pretending
        # the connector is unhealthy.
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"could not decrypt stored credentials: {exc}",
        ) from exc

    verdict = await _proxy_test_connection(
        connector_type,
        decrypted_auth,
        probe_config,
        current_user.tenant_id,
    )

    # Do not hold a row lock while the connector service is working or
    # recheck in a separate SELECT. The UPDATE must compare against the
    # same inputs as the probe, and apply to this tenant and ID atomically.
    health_status = "healthy" if verdict.get("success") else "unhealthy"
    saved = await db.execute(
        update(Connector)
        .where(
            Connector.id == connector_id,
            Connector.tenant_id == current_user.tenant_id,
            Connector.connector_type == connector_type,
            _normalize_test_config(Connector.auth_config)
            == _normalize_test_config(bindparam("tested_auth_config", saved_auth, type_=JSONB)),
            _without_test_cursors(Connector.connector_config)
            == _without_test_cursors(bindparam("tested_connector_config", saved_config, type_=JSONB)),
        )
        .values(
            last_health_check=datetime.now(UTC),
            health_status=health_status,
        )
        .returning(Connector.id)
        .execution_options(synchronize_session=False)
    )
    if saved.scalar_one_or_none() is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The connector changed or was removed during the test. Refresh and test the current settings.",
        )
    await db.commit()
    return verdict


# ----------------------------------------------------------- verify-data-flowing


# Anything fresher than this counts as "data flowing" for the onboarding
# verify screen. Plenty wide to allow for batch poll cadences (the
# connectors service polls every 5 min by default) without flapping
# the green check.
_DATA_FLOWING_WINDOW_SECONDS = 30 * 60


@router.get("/{connector_id}/last_event_at", response_model=LastEventResponse)
async def get_last_event_at(
    connector_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:read"))],
    db: DBSession,
) -> LastEventResponse:
    """Return event-arrival watermark for the onboarding verify screen.

    Polled by the wizard's "verify data flowing" panel every few seconds
    after a connector is saved. Returns 200 with ``data_flowing=false``
    rather than a 404 so the polling loop has stable shape until the
    first event lands. The ``data_flowing`` boolean is computed server
    side from a fixed window (see ``_DATA_FLOWING_WINDOW_SECONDS``) so
    every client agrees on the rule.
    """
    result = await db.execute(
        select(Connector).where(
            Connector.id == connector_id,
            Connector.tenant_id == current_user.tenant_id,
        )
    )
    connector = result.scalar_one_or_none()
    if connector is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")

    last_event_at = connector.last_event_at
    data_flowing = False
    if last_event_at is not None:
        # `last_event_at` is timezone-aware (DateTime(timezone=True)),
        # but be defensive against drivers that strip tzinfo.
        ts = last_event_at if last_event_at.tzinfo else last_event_at.replace(tzinfo=UTC)
        data_flowing = (datetime.now(UTC) - ts).total_seconds() <= _DATA_FLOWING_WINDOW_SECONDS

    return LastEventResponse(
        connector_id=connector.id,
        last_event_at=last_event_at,
        last_event_kind=connector.last_event_kind,
        events_ingested=int(connector.events_ingested or 0),
        last_sync=connector.last_sync,
        health_status=connector.health_status or "unknown",
        data_flowing=data_flowing,
    )


# ----------------------------------------------------------- AI troubleshooter


# Hand-rolled rules for the most common credential-test failures. We
# keep this deterministic for two reasons:
#
# * The plan calls for an LLM-backed sidekick, but in single-tenant /
#   air-gapped deployments there's no LLM endpoint to hit. A static
#   rule table covers the 80% case (auth headers, scope, network)
#   without requiring any external dependency.
# * Even when an LLM is wired in, the wizard has to render *something*
#   if the model is slow/unavailable. These rules are the fallback.
#
# Order matters — first regex match wins. Patterns are case-insensitive.
_TROUBLESHOOT_RULES: list[tuple[re.Pattern[str], str, list[str], str | None]] = [
    (
        re.compile(r"401|unauthor", re.IGNORECASE),
        "The credentials were rejected by the upstream API.",
        [
            "Verify the API key, client ID, or service-account password is correct.",
            "Check whether the credential has expired or was revoked in the source system.",
            "If you're using an OAuth client secret, regenerate it and retry.",
            "Confirm the account hasn't been disabled by an admin.",
        ],
        "/docs/connectors/auth-troubleshooting",
    ),
    (
        re.compile(r"403|forbidden|insufficient.*scope|missing.*permission", re.IGNORECASE),
        "Authentication succeeded but the credential is missing required scopes / permissions.",
        [
            "Open the upstream system and check the required role/scope listed in the connector docs.",
            "If using an OAuth scope list, re-authorize and tick all required scopes.",
            "For service accounts, grant the minimum read/audit role described in the connector reference.",
        ],
        "/docs/connectors/scopes",
    ),
    (
        re.compile(r"429|rate.?limit|too many requests", re.IGNORECASE),
        "The upstream API is rate-limiting the test request.",
        [
            "Wait 1-2 minutes and re-test — first-call rate limits are usually narrow.",
            "If you're using a shared API key, check whether another integration is hammering it.",
            "Configure a longer poll interval in the connector advanced settings if this persists.",
        ],
        None,
    ),
    (
        re.compile(r"timeout|timed out|context deadline", re.IGNORECASE),
        "The connector couldn't reach the upstream API in time.",
        [
            "Check that the API endpoint URL is correct and matches your tenant region.",
            "If the upstream is internal, confirm AiSOC has network connectivity / VPN routing.",
            "Try lowering the test payload size in connector_config (when applicable).",
        ],
        None,
    ),
    (
        re.compile(r"dns|name resolution|no such host|getaddrinfo", re.IGNORECASE),
        "DNS resolution for the configured endpoint failed.",
        [
            "Double-check the hostname for typos.",
            "If this is a private endpoint, confirm a private resolver / DNS forwarder is configured.",
        ],
        None,
    ),
    (
        re.compile(r"x509|certificate|tls|ssl", re.IGNORECASE),
        "TLS/certificate validation failed against the upstream endpoint.",
        [
            "Confirm the endpoint URL uses the correct hostname (cert SANs must match).",
            "If you're behind a proxy with custom CA, install the CA bundle on the connectors service.",
            "For self-signed certs, switch to a properly issued cert before going to production.",
        ],
        None,
    ),
    (
        re.compile(r"missing|required|invalid.*config|schema", re.IGNORECASE),
        "One or more required configuration fields are missing or invalid.",
        [
            "Re-check the wizard's required fields (marked with *).",
            "If you pasted a key, ensure no surrounding whitespace or quote characters were captured.",
            "Some fields require a specific format (e.g. region 'us-east-1' not 'US East'); see the connector docs.",
        ],
        None,
    ),
    (
        re.compile(r"5\d{2}|server error|bad gateway", re.IGNORECASE),
        "The upstream API returned a server-side error during the test.",
        [
            "Wait a minute and retry — most 5xx are transient.",
            "Check the upstream service's status page.",
            "If this persists, file a support ticket with the upstream vendor and include the error string.",
        ],
        None,
    ),
]

# Per-connector documentation links so the troubleshooter can offer a
# canonical "read the setup guide" link as a last resort.
_CONNECTOR_DOC_LINKS: dict[str, str] = {
    "okta": "/docs/connectors/okta",
    "azure_entra": "/docs/connectors/azure-entra",
    "google_workspace": "/docs/connectors/google-workspace",
    "github_audit": "/docs/connectors/github-audit",
    "atlassian_audit": "/docs/connectors/atlassian-audit",
    "slack_audit": "/docs/connectors/slack-audit",
    "microsoft_365": "/docs/connectors/microsoft-365",
    "crowdstrike": "/docs/connectors/crowdstrike",
    "sentinelone": "/docs/connectors/sentinelone",
    "carbon_black": "/docs/connectors/carbon-black",
    "trellix": "/docs/connectors/trellix",
    "trend_vision_one": "/docs/connectors/trend-vision-one",
    "cortex_xsiam": "/docs/connectors/cortex-xsiam",
    "rapid7_insightidr": "/docs/connectors/rapid7-insightidr",
    "sumo_logic": "/docs/connectors/sumo-logic",
    "chronicle": "/docs/connectors/chronicle",
    "datadog_cloud_siem": "/docs/connectors/datadog-cloud-siem",
    "lacework": "/docs/connectors/lacework",
    "tenable": "/docs/connectors/tenable",
    "mimecast": "/docs/connectors/mimecast",
    "salesforce": "/docs/connectors/salesforce",
    "auth0": "/docs/connectors/auth0",
    "cisco_umbrella": "/docs/connectors/cisco-umbrella",
}


def _troubleshoot(error: str, connector_type: str) -> TroubleshootResponse:
    """Map an error string + connector to a structured fix suggestion.

    Pure function (no I/O) so it's trivially unit-testable. Behaviour
    is intentionally deterministic; this is a *fallback* for when the
    LLM-backed troubleshooter is offline or not configured.
    """
    for pattern, cause, steps, doc in _TROUBLESHOOT_RULES:
        if pattern.search(error):
            return TroubleshootResponse(
                likely_cause=cause,
                fix_steps=list(steps),
                doc_link=doc or _CONNECTOR_DOC_LINKS.get(connector_type),
            )
    return TroubleshootResponse(
        likely_cause=(
            "We couldn't classify this error automatically. The most common "
            "causes are mistyped credentials, missing scopes, or a regional "
            "endpoint mismatch."
        ),
        fix_steps=[
            "Re-read the error string carefully — many vendor APIs include the actual problem in the body.",
            "Check the connector setup guide for the exact required permissions.",
            "Re-test with a fresh API key / re-authorized OAuth grant.",
        ],
        doc_link=_CONNECTOR_DOC_LINKS.get(connector_type),
    )


@router.post("/troubleshoot", response_model=TroubleshootResponse)
async def troubleshoot_connection(
    request: TroubleshootRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:write"))],
) -> TroubleshootResponse:
    """Return structured fix suggestions for a failed connector test.

    The wizard calls this when ``test_connection`` returns ``success=false``.
    Auth-config keys (not values) are forwarded so future LLM-backed
    versions can hint about which field to revisit, while keeping the
    request safe to log.
    """
    if not _CONNECTOR_TYPE_RE.match(request.connector_type):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="connector_type contains invalid characters",
        )
    safe_type = _safe_connector_type(request.connector_type)
    # Diagnostics log: caller-supplied ``request.auth_config_keys`` is a
    # list of arbitrary strings and would carry taint into the log
    # record (CodeQL py/log-injection). For triage we only need the
    # *count* — the actual key names on a misconfigured connector are
    # available via the schema endpoint and don't add forensic value
    # here. ``safe_type`` is already reconstructed via
    # ``_safe_connector_type`` (whitelist regex) so it's a recognised
    # taint break. ``err_len`` is an int, not a string.
    logger.info(
        "connectors.troubleshoot",
        extra={
            "type": safe_type,
            "keys_count": len(request.auth_config_keys),
            "err_len": len(request.error),
        },
    )
    return _troubleshoot(request.error, safe_type)


# ----------------------------------------------------------------- push tokens


def _generate_ingest_token() -> str:
    """Generate an opaque, URL-safe token for the /v1/inbox/{token} push path.

    32 bytes of entropy = ~256 bits, which gives us collision resistance
    well past anything we'd ever see at tenant scale.
    """
    import secrets

    return f"ait_{secrets.token_urlsafe(32)}"


class IngestTokenResponse(BaseModel):
    """Push-token response. ``inbox_url`` is the absolute endpoint."""

    connector_id: uuid.UUID
    ingest_token: str
    inbox_url: str


@router.post("/{connector_id}/push/refresh", response_model=IngestTokenResponse)
async def refresh_ingest_token(
    connector_id: uuid.UUID,
    http_request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("connectors:write"))],
    db: DBSession,
) -> IngestTokenResponse:
    """Generate (or rotate) the per-connector push-ingest token.

    Operators click "Reveal push URL" in the wizard, which calls this and
    renders the resulting curl example. Re-calling rotates the token and
    invalidates the old one — the typical use case is "I think this URL
    leaked into a Slack message, give me a new one".
    """
    new_token = _generate_ingest_token()
    saved = await db.execute(
        update(Connector)
        .where(Connector.id == connector_id, Connector.tenant_id == current_user.tenant_id)
        .values(ingest_token=new_token, updated_at=datetime.now(UTC))
        .returning(Connector.id)
    )
    if saved.scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    await _audit_connector(db, current_user, http_request, connector_id, "connectors:refresh_ingest_token")
    await db.commit()

    base = (getattr(settings, "INGEST_PUBLIC_URL", "") or "").rstrip("/")
    inbox_url = f"{base}/v1/inbox/{new_token}" if base else f"/v1/inbox/{new_token}"
    return IngestTokenResponse(
        connector_id=connector_id,
        ingest_token=new_token,
        inbox_url=inbox_url,
    )
