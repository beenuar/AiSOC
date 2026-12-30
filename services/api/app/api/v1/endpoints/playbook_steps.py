"""The route a playbook step reaches governed dispatch through.

The playbook engine runs in ``services/agents``, which holds no credential
vault and no tenant database session. It therefore cannot dispatch a response
action, and until now it did not try: ``block_ip`` and ``isolate_host``
returned ``{"simulated": true}`` from inside the engine and twelve further
step types had no handler at all.

This route is the hop between them. It authenticates the same two ways
``alerts/{id}/source-writeback`` does — a session for a person, a shared
service token for the agents worker — and delegates every question about
whether the action may run to ``services/actions``, which owns the contract.

One step, one request, one grading. A playbook is not approved as a unit:
each step arrives here on its own and is graded on its own capability, so
authorising a playbook cannot authorise whatever its steps happen to contain.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

import structlog
from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import CurrentUser
from app.api.v1.endpoints.alert_writeback import optional_user, service_token_valid
from app.db.database import get_db
from app.db.rls import set_rls_context
from app.services import agentic_containment, execution_switches, playbook_change_history, playbook_references
from app.services import responsibility as responsibility_svc
from app.services.playbook_step_dispatch import dispatch_step

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/playbook-steps", tags=["playbooks"])


class StepDispatchRequest(BaseModel):
    """One playbook step, expressed as the verb it names."""

    capability: str = Field(description="Response verb, e.g. 'isolate_host'. Must be a registered capability.")
    target: str = Field(default="", max_length=512, description="Host, user, address or id the verb acts on.")
    params: dict[str, Any] = Field(default_factory=dict)
    vendor_id: str = Field(default="", max_length=64, description="Pin a vendor. Honoured only if the tenant has it configured.")
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    #: Defaults to a preview. Every caller that wants a vendor touched has to
    #: say so — a forgotten field should cost a preview, not a containment.
    dry_run: bool = True
    playbook_run_id: str = Field(default="", max_length=64)
    playbook_step_id: str = Field(default="", max_length=64)
    #: Required from a service caller, which has no session to read it from.
    #: Ignored for a session caller, whose tenant comes from the session.
    tenant_id: uuid.UUID | None = None


def _resolve_caller(
    body_tenant_id: uuid.UUID | None,
    user: CurrentUser | None,
    service_token: str | None,
) -> tuple[uuid.UUID, str]:
    """``(tenant_id, requested_by)`` for an authorised caller, or 401/403.

    A session's tenant comes from the session. Taking the client's copy would
    let any authenticated user drive a containment against another tenant's
    estate through a playbook step.
    """
    if user is not None:
        user.require_permission("actions:execute")
        return user.tenant_id, f"user:{user.email}"

    if service_token_valid(service_token):
        if body_tenant_id is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="a service caller must name the tenant it is acting for",
            )
        return body_tenant_id, "aisoc-playbook"

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


@router.post("/dispatch", summary="Run one playbook step through governed action dispatch")
async def dispatch_playbook_step(
    body: StepDispatchRequest,
    user: Annotated[CurrentUser | None, Depends(optional_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
    x_aisoc_service_token: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Dispatch one step and report what actually happened.

    Never raises for an action-level outcome. A blocked action, an approval
    queue, a missing integration and a vendor failure are all 200 with
    ``executed: false`` and a status naming which one it was, so the engine
    has a single shape to read. ``HTTPException`` is reserved for callers
    this route will not serve at all.
    """
    tenant_id, requested_by = _resolve_caller(body.tenant_id, user, x_aisoc_service_token)

    # the co-managed responsibility matrix, narrow-only. Applies to
    # a PERSON pressing the button; the engine's own dispatch rides a
    # playbook whose approval was already matrix-checked at decide time.
    # The check runs after the ordinary permission check (the dependency)
    # and can only refuse an act the role allowed, never grant one.
    if user is not None:
        party = await responsibility_svc.party_for(db, caller_home_tenant=user.tenant_id, target_tenant=tenant_id)
        decision = await responsibility_svc.check(
            db,
            tenant_id=tenant_id,
            activity="action",
            party=party,
            verb=body.capability,
        )
        if not decision.allowed:
            raise HTTPException(status_code=403, detail=decision.refusal_detail)

    dry_run = body.dry_run
    if user is None and not dry_run:
        # The playbook engine asked to execute. The deployment variable it
        # read is a mode, not the answer: this tenant's own switch decides
        # (app.services.execution_switches), and it can only narrow. A person
        # pressing the button is governed by their permissions and approvals,
        # not by the engine's switch.
        dry_run = not await execution_switches.execution_permitted(db, tenant_id, "playbook_actions_execute")

    report = await dispatch_step(
        db,
        tenant_id=tenant_id,
        capability=body.capability,
        target=body.target,
        params=body.params,
        vendor_id=body.vendor_id,
        confidence=body.confidence,
        dry_run=dry_run,
        requested_by=requested_by,
        playbook_run_id=body.playbook_run_id,
        playbook_step_id=body.playbook_step_id,
    )
    return report.as_dict()


class ReferenceLookupRequest(BaseModel):
    """The ``${NAME}`` tokens one ``http`` step needs resolved."""

    names: list[str] = Field(default_factory=list, max_length=32)
    #: Required from a service caller, which has no session to read it from.
    tenant_id: uuid.UUID | None = None


def _resolve_reference_caller(
    body_tenant_id: uuid.UUID | None,
    user: CurrentUser | None,
    service_token: str | None,
) -> uuid.UUID:
    """``tenant_id`` for the one caller this route may answer, or 401/403.

    Deliberately *not* :func:`_resolve_caller`. That resolver admits two
    classes of caller because dispatch has two: a person pressing a button
    and the engine running a step. This route has one. What it returns for
    four of the five reference kinds is the decrypted secret itself — the
    bearer header value, the webhook URL with its embedded token, the
    PagerDuty routing key, the whole SMTP configuration — so admitting a
    session here turns the API into a read-back channel for the plaintext
    the vault exists to keep (GHSA-c5qq-vhf5-wjqc). ``actions:execute`` is
    held by ``soc_analyst``, so that was every analyst on the platform.

    Refused by *class of caller*, not by demanding a higher permission. A
    tenant admin reading SMTP passwords back out of an API that was never
    meant to emit them is the same disclosure with a longer path, and
    nothing in the console reads this route: the only caller in the tree is
    ``services/agents/app/playbook/references.py``, over the service token.

    403 rather than 404 because there is nothing here to enumerate — the
    refusal lands before any name is looked at, so the answer is identical
    whatever was asked for, and an operator who gets it should be told why.
    """
    if service_token_valid(service_token):
        if body_tenant_id is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="a service caller must name the tenant it is acting for",
            )
        return body_tenant_id

    if user is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "this route resolves decrypted integration secrets for the playbook engine and "
                "is reachable only by an internal service peer; a session is never served here"
            ),
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


@router.post("/references", summary="Resolve the named integrations a playbook http step addresses")
async def resolve_playbook_references(
    body: ReferenceLookupRequest,
    user: Annotated[CurrentUser | None, Depends(optional_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
    x_aisoc_service_token: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Return the enabled references this tenant has for the names asked for.

    A name that is absent or disabled is simply not in the response. The
    engine reports which ones it needed and did not get; answering with an
    empty string instead would substitute nothing into
    ``${IDP_BASE_URL}/sessions`` and hand httpx a scheme-relative path.

    Secret halves (bearer headers, webhook URLs) are returned to the agents
    service, which is an authenticated internal peer holding the service
    token, and are used for exactly one request. The engine records header
    *names* in the run result, never values — the run record is readable by
    anyone with access to the case. A session is never served here, whatever
    permissions it holds.
    """
    # That last sentence is enforced by `_resolve_reference_caller` rather
    # than merely asserted here. It used to read `_resolve_caller`, which
    # also admits a session holding `actions:execute` — so the paragraph
    # above was false for every `soc_analyst` on the platform
    # (GHSA-c5qq-vhf5-wjqc). The reasoning lives on that function; this
    # docstring is published as the operation's description in
    # `docs/openapi.yaml`, so it stays about what the route does.
    tenant_id = _resolve_reference_caller(body.tenant_id, user, x_aisoc_service_token)
    try:
        references = await playbook_references.resolve(db, tenant_id=tenant_id, names=list(body.names))
    except playbook_references.ReferenceError as exc:
        # A reference that exists and will not decrypt is reported, not
        # treated as absent: "you have not configured this" would send an
        # operator to add a row that is already there.
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    return {"references": references}


class ContainmentActionReport(BaseModel):
    capability: str = Field(..., max_length=40)
    executed: bool = False
    status: str = Field(default="", max_length=40)
    vendor_id: str = Field(default="", max_length=64)
    #: The vendor's handle for the change, as its executor captured it.
    rollback_data: dict[str, str | int | None] = Field(default_factory=dict, max_length=12)


class ContainmentRunReport(BaseModel):
    """What one live agentic containment run did, sent when the run ends."""

    tenant_id: uuid.UUID | None = None
    alert_id: uuid.UUID
    scenario: str = Field(..., max_length=64)
    run_id: str = Field(..., min_length=1, max_length=64)
    status: Literal["completed", "failed", "cancelled"]
    actions: list[ContainmentActionReport] = Field(default_factory=list, max_length=16)
    finished_at: datetime


@router.post(
    "/containment-records",
    status_code=status.HTTP_201_CREATED,
    summary="Record what a live agentic containment run did (the playbook engine only)",
)
async def record_containment_run(
    body: ContainmentRunReport,
    user: Annotated[CurrentUser | None, Depends(optional_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
    x_aisoc_service_token: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Written by the playbook engine when a live containment run ends.

    Only the engine's service peer may write one; a session is refused
    whatever it holds, because a record is a claim that containment ran, and
    a person could otherwise post one for containment that never happened.
    The row is written under the tenant's RLS context and is read back by
    `GET /api/v1/agentic/containment/tempo`.
    """
    tenant_id = _resolve_reference_caller(body.tenant_id, user, x_aisoc_service_token)
    await set_rls_context(db, tenant_id)
    try:
        record_id = await agentic_containment.record_run(
            db,
            tenant_id,
            alert_id=str(body.alert_id),
            scenario=body.scenario,
            run_id=body.run_id,
            status=body.status,
            actions=[a.model_dump() for a in body.actions],
            finished_at=body.finished_at,
        )
    except agentic_containment.PolicyError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    await db.commit()
    return {"id": record_id}


class PlaybookChangeEntry(BaseModel):
    """One confirmed playbook change, as the agents service journalled it (#2705)."""

    model_config = ConfigDict(extra="forbid")

    entry_id: uuid.UUID
    tenant_id: uuid.UUID
    #: The verified console user who made the change, or ``None`` for a
    #: service-key caller.
    actor_id: uuid.UUID | None = None
    playbook_id: str = Field(..., min_length=1, max_length=200)
    operation: Literal["create", "update", "delete"]
    revision: int = Field(..., ge=1)
    request_id: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    occurred_at: datetime


@router.post(
    "/change-history",
    summary="Record a confirmed playbook change in the tenant's audit history (the agents service only)",
)
async def record_playbook_change(
    body: PlaybookChangeEntry,
    user: Annotated[CurrentUser | None, Depends(optional_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
    x_aisoc_service_token: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Written by the agents service after it saves a playbook.

    Both routes that change a playbook end in the agents service's store, so
    that is where a confirmed change is known. This records it as one audit
    event in the tenant's history, naming the playbook, the operation, a
    revision number and the request, never the definition.

    Only the agents service peer may write one; a session is refused whatever
    it holds, because an entry is a claim that a change was saved. Delivering
    the same entry again is acknowledged without a second event.
    """
    tenant_id = _resolve_reference_caller(body.tenant_id, user, x_aisoc_service_token)
    await set_rls_context(db, tenant_id)
    recorded = await playbook_change_history.record_change(
        db,
        tenant_id,
        entry_id=body.entry_id,
        actor_id=body.actor_id,
        playbook_id=body.playbook_id,
        operation=body.operation,
        revision=body.revision,
        request_id=body.request_id,
        occurred_at=body.occurred_at,
    )
    await db.commit()
    return {"entry_id": str(body.entry_id), "recorded": recorded}
