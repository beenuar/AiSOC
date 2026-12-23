"""The API service's client for ``services/actions``.

``services/actions`` owns execution: the executor registry, the vendor
clients and the blast-radius gate all live there, and it is the only service
that can actually isolate a host. Everything else — the console, the
responder app, the email link, the agents worker — has to reach it over HTTP.

Until now exactly one endpoint did, with the base URL read inline from
``os.environ``, and the default it fell back to was wrong: ``aisoc-actions``
is the compose ``container_name``, while the DNS name on the network is the
service name, ``actions``. Nothing caught it because the only code path that
used the default was itself a fallback nobody exercised.

One client, one contract, one place to fix the next thing.
"""

from __future__ import annotations

import re
from typing import Any
from uuid import UUID

import httpx
import structlog

from app.core.config import settings

logger = structlog.get_logger(__name__)

#: Generous relative to an internal hop, because an approved action runs the
#: real vendor call inline: the actions service executes on approve rather
#: than queueing, so this timeout covers a CrowdStrike or Okta round trip.
_TIMEOUT_SECONDS = 30.0


class ActionsServiceError(RuntimeError):
    """The actions service refused or could not be reached.

    Carries the upstream status when there was one, so a caller can map a
    refusal (403, 409) differently from an outage (None, 502).

    ``upstream_detail`` is the only field safe to show a user. The exception
    message can include a transport error, which carries internal hostnames
    and occasionally a stack frame; the detail is the actions service's own
    operator-facing string, which it deliberately builds as an error *type*
    rather than a raw exception. Rendering the wrong one into an HTML page is
    how an unauthenticated email-approval link starts leaking topology.

    ``indeterminate`` is the difference between "it was refused" and "we never
    heard back". A refusal is a fact about the decision; a transport error on
    a POST that may already have been processed is not, and reporting the
    second as the first told an operator their action had not run when it may
    well have. The actions service answers the question properly — it claims
    the execution durably before contacting a vendor, so the outcome is
    readable afterwards — but this client must not assert what it cannot see.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        upstream_detail: str | None = None,
        indeterminate: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.upstream_detail = upstream_detail or "The action service refused the decision."
        self.indeterminate = indeterminate


def base_url() -> str:
    return settings.AISOC_ACTIONS_BASE_URL.rstrip("/")


def service_headers() -> dict[str, str]:
    """Headers for a service-to-service call to the actions service.

    The bearer token is added here and only here, so it cannot leak into a
    browser-facing response: routes that proxy on a user's behalf call this
    rather than forwarding whatever the client sent.
    """
    headers = {"Accept": "application/json"}
    token = settings.AISOC_ACTIONS_SERVICE_TOKEN.strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def _post(path: str, payload: dict[str, Any] | None, extra_headers: dict[str, str] | None = None) -> dict[str, Any]:
    url = f"{base_url()}{path}"
    headers = {**service_headers(), **(extra_headers or {})}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS) as client:
            response = await client.post(url, headers=headers, json=payload)
    except httpx.ConnectError as exc:
        # Nothing was written to a socket, so nothing was processed.
        raise ActionsServiceError(f"actions service unreachable: {exc}") from exc
    except httpx.HTTPError as exc:
        # A timeout or a dropped connection on a POST: the request may have
        # been received and acted on. Say so rather than calling it a refusal.
        raise ActionsServiceError(f"actions service unreachable: {exc}", indeterminate=True) from exc

    if response.status_code >= 400:
        detail = _detail(response)
        raise ActionsServiceError(detail, status_code=response.status_code, upstream_detail=detail)

    try:
        body = response.json()
    except ValueError as exc:
        raise ActionsServiceError("actions service returned a non-JSON body") from exc
    if not isinstance(body, dict):
        raise ActionsServiceError("actions service returned an unexpected body shape")
    return body


async def _get(path: str, extra_headers: dict[str, str] | None = None) -> Any:
    url = f"{base_url()}{path}"
    headers = {**service_headers(), **(extra_headers or {})}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS) as client:
            response = await client.get(url, headers=headers)
    except httpx.HTTPError as exc:
        raise ActionsServiceError(f"actions service unreachable: {exc}") from exc
    if response.status_code >= 400:
        detail = _detail(response)
        raise ActionsServiceError(detail, status_code=response.status_code, upstream_detail=detail)
    try:
        return response.json()
    except ValueError as exc:
        raise ActionsServiceError("actions service returned a non-JSON body") from exc


def _action_id_segment(action_id: str) -> str:
    """An action id safe to interpolate into the upstream path.

    Action ids are UUIDs minted by this platform. Parsing rather than
    pattern-matching refuses anything else before it can steer a request
    carrying the service token somewhere it was not aimed — the same guard
    the capability identifier gets.
    """
    try:
        return str(UUID(str(action_id)))
    except ValueError as exc:
        raise ActionsServiceError(f"{action_id!r} is not an action id") from exc


#: Capability verbs are short identifiers from a closed vocabulary. This one
#: is interpolated into an upstream path that carries the service token, so
#: it is checked here rather than trusted — the same guard the browser-facing
#: proxy applies, for the same reason.
_IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9_]{0,63}$")


async def vendors_for_capability(capability: str) -> list[str]:
    """Vendor ids with a registered executor for ``capability``.

    Asked of the actions service rather than mirrored here. A second copy of
    the registry in this process would be a list that goes stale the first
    time somebody ships a vendor, and the failure would look like "this
    tenant has no integration" rather than "the list is old".
    """
    if not _IDENTIFIER.match(capability):
        raise ActionsServiceError(f"{capability!r} is not a capability identifier")
    body = await _get(f"/api/v1/live-actions/by-capability/{capability}")
    if not isinstance(body, list):
        raise ActionsServiceError("actions service returned an unexpected body shape")
    return [str(v) for v in body]


async def read_only_capabilities() -> frozenset[str]:
    """Capability verbs the action registry declares ``read_only``.

    Asked of the registry rather than mirrored in this service, and that is
    the whole point. The alternative was a second copy of the impact
    classification here, and a mirrored safety classification is one that
    eventually disagrees with the original, with the *generous* copy being
    whichever one the caller happens to consult.

    Fails closed by raising. A caller that treats an unreachable registry as
    "nothing is read-only" refuses a read it should have allowed, which is
    inconvenient; one that treats it as "everything is read-only" would let a
    containment through the investigation door. Only the first is acceptable,
    so this raises and the caller declines.

    The empty string is **not** read-only. A capability with no contract
    entry publishes ``impact: ""``, and folding that into the read set would
    make an unclassified plugin verb agent-reachable by omission.
    """
    body = await _get("/api/v1/live-actions")
    if not isinstance(body, dict):
        raise ActionsServiceError("actions service returned an unexpected body shape")
    executors = body.get("executors")
    if not isinstance(executors, list):
        raise ActionsServiceError("actions service discovery carried no executors list")
    return frozenset(
        str(entry.get("capability"))
        for entry in executors
        if isinstance(entry, dict) and entry.get("impact") == "read_only" and entry.get("capability")
    )


def _detail(response: httpx.Response) -> str:
    try:
        payload = response.json()
    except ValueError:
        return f"actions service returned {response.status_code}"
    if isinstance(payload, dict):
        detail = payload.get("detail")
        if isinstance(detail, str) and detail.strip():
            return detail
    return f"actions service returned {response.status_code}"


async def submit_action(
    *,
    action_id: str,
    action_type: str,
    target: str,
    tenant_id: str,
    incident_id: str,
    rationale: str,
    parameters: dict[str, Any] | None = None,
    principal: dict[str, Any] | None = None,
    requester: dict[str, Any] | None = None,
    requested_by: str = "aisoc-api",
) -> dict[str, Any]:
    """Submit an action. The gate decides whether it executes or waits.

    ``principal`` is the *invoking* identity, whose permissions the actions
    service checks. ``requester`` is who originally asked, when that is
    somebody else — an agent that proposed a containment a human is about to
    approve. They are separate fields because collapsing them broke
    separation of duties: this client sent the approving console user as
    ``principal``, the actions service recorded it as the requester, and the
    approval that followed was refused for being its own request.
    """
    payload: dict[str, Any] = {
        "id": action_id,
        "action_type": action_type,
        "target": target,
        "tenant_id": tenant_id,
        "incident_id": incident_id,
        "rationale": rationale,
        "requested_by": requested_by,
        "parameters": parameters or {},
    }
    if principal is not None:
        payload["principal"] = principal
    if requester is not None:
        payload["requester"] = requester
    return await _post("/api/v1/actions", payload)


async def decide_action(
    *,
    action_id: str,
    approve: bool,
    approver: dict[str, Any] | None = None,
    chatops_approver: dict[str, Any] | None = None,
    credentials: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Approve or reject a pending action, carrying the deciding identity.

    An approval with no resolvable identity is refused upstream by default,
    because separation of duties cannot be evaluated against nobody.

    ``credentials`` is ``{"vendor_id", "auth_config"}`` for the tenant's
    integration, resolved at decision time; the actions service translates
    it for this one execution and stores none of it. Sent only on approve.
    """
    verb = "approve" if approve else "reject"
    body: dict[str, Any] = {}
    if approver is not None:
        body["approver"] = approver
    if chatops_approver is not None:
        body["chatops_approver"] = chatops_approver
    if approve and credentials is not None:
        body["credentials"] = credentials
    return await _post(f"/api/v1/actions/{action_id}/{verb}", body or None)


async def reconcile_action(
    *,
    action_id: str,
    tenant_id: str,
    parameters: dict[str, Any] | None = None,
    credentials: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Ask the actions service to read back an action that is still running.

    The probe never re-executes; it reads the vendor and moves the record to
    completed, failed, or leaves it for a human. ``parameters`` names the
    vendor's own job (a Velociraptor flow id), which lives in the action's
    output rather than its stored parameters.
    """
    safe_id = _action_id_segment(action_id)
    body: dict[str, Any] = {"parameters": parameters or {}}
    if credentials is not None:
        body["credentials"] = credentials
    return await _post(f"/api/v1/actions/{safe_id}/reconcile", body, extra_headers={"X-Tenant-ID": tenant_id})


async def get_action(*, action_id: str, tenant_id: str) -> dict[str, Any]:
    """Read one action record, tenant-narrowed.

    The tenant travels on the header the actions service reads for its
    scoped read; a caller that owns the record gets it whole — including
    ``rollback_data`` and the vendor it executed against — and one that does
    not gets the same 404 as for a record that never existed.
    """
    safe_id = _action_id_segment(action_id)
    body = await _get(f"/api/v1/actions/{safe_id}", extra_headers={"X-Tenant-ID": tenant_id})
    if not isinstance(body, dict):
        raise ActionsServiceError("actions service returned an unexpected body shape")
    return body


async def undo_action(
    *,
    action_id: str,
    tenant_id: str,
    auth_config: dict[str, Any] | None = None,
    principal: dict[str, Any] | None = None,
    approver: dict[str, Any] | None = None,
    requester: dict[str, Any] | None = None,
    confidence: float | None = None,
    requested_by: str = "aisoc-api",
) -> dict[str, Any]:
    """Ask the actions service to reverse one completed action.

    ``auth_config`` carries the tenant's decrypted connector credentials in
    connector-schema field names, exactly as :func:`dispatch_live_action`
    sends them for a forward execution; the actions service translates them
    at its boundary and they are never persisted anywhere. ``approver`` is
    sent only when a queued undo has been decided — the actions service
    grades the reverse capability itself and binds the approver under
    separation of duties against ``requester``.
    """
    safe_id = _action_id_segment(action_id)
    payload: dict[str, Any] = {"requested_by": requested_by}
    if auth_config:
        payload["auth_config"] = auth_config
    if principal is not None:
        payload["principal"] = principal
    if approver is not None:
        payload["approver"] = approver
    if requester is not None:
        payload["requester"] = requester
    if confidence is not None:
        payload["confidence"] = confidence
    return await _post(f"/api/v1/actions/{safe_id}/rollback", payload, extra_headers={"X-Tenant-ID": tenant_id})


async def dispatch_live_action(
    *,
    capability: str,
    vendor_id: str,
    target: str,
    tenant_id: str,
    params: dict[str, Any] | None = None,
    auth_config: dict[str, Any] | None = None,
    dry_run: bool = True,
    requested_by: str = "aisoc-api",
    case_id: str | None = None,
    confidence: float | None = None,
    playbook_run_id: str | None = None,
    playbook_step_id: str | None = None,
) -> dict[str, Any]:
    """Dispatch a ``(vendor_id, capability)`` pair to the live-action registry.

    ``dry_run`` defaults to True. Every caller that wants a vendor touched has
    to say so, which is the opposite of the usual default and deliberate: the
    live-action layer is the one place in the platform that changes somebody
    else's estate, and a forgotten keyword argument should cost a preview
    rather than an unintended containment.

    ``auth_config`` carries decrypted connector credentials in *connector
    schema* field names; the actions service translates them into the
    executor's vendor-prefixed parameters at the dispatch boundary. They are
    passed per call and never persisted here.

    ``confidence`` is how good the reason for acting is, and it is a real
    input: the approval matrix grades impact against it, and omitting it is
    the lowest band rather than no opinion.
    """
    payload: dict[str, Any] = {
        "capability": capability,
        "vendor_id": vendor_id,
        "target": target,
        "tenant_id": tenant_id,
        "params": params or {},
        "dry_run": dry_run,
        "requested_by": requested_by,
    }
    if auth_config:
        payload["auth_config"] = auth_config
    if case_id:
        payload["case_id"] = case_id
    if confidence is not None:
        payload["confidence"] = confidence
    if playbook_run_id:
        payload["playbook_run_id"] = playbook_run_id
    if playbook_step_id:
        payload["playbook_step_id"] = playbook_step_id
    # `/dry-run` forces dry_run server-side regardless of the body, so a
    # preview cannot become a live call through a serialisation mistake.
    path = "/api/v1/live-actions/dispatch" if not dry_run else "/api/v1/live-actions/dry-run"
    return await _post(path, payload)
