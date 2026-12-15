"""Per-tenant response execution switches.

``GET`` shows, for each switch, the deployment mode, this tenant's own
setting and the effective answer. ``PUT`` changes this tenant's setting,
takes effect on the next dispatch without a restart, and is audited. See
:mod:`app.services.execution_switches` for how the two combine.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel

from app.api.v1.deps import CurrentUser, require_permission
from app.db.rls import TenantDBSession
from app.services import execution_switches as svc
from app.services.audit import emit_audit

router = APIRouter(prefix="/execution-switches", tags=["execution-switches"])


class SwitchState(BaseModel):
    #: ``off`` (kill switch), ``on`` (tenants opt out) or ``per-tenant`` (tenants opt in).
    deployment_mode: str
    #: The deployment variable that sets the mode.
    deployment_variable: str
    #: This tenant's setting; ``None`` inherits the deployment mode.
    tenant_value: bool | None
    effective: bool


class ExecutionSwitchesResponse(BaseModel):
    playbook_actions_execute: SwitchState
    siem_writeback_execute: SwitchState


class ExecutionSwitchesUpdate(BaseModel):
    """Only the fields present are changed. ``null`` clears the tenant setting."""

    model_config = {"extra": "forbid"}

    playbook_actions_execute: bool | None = None
    siem_writeback_execute: bool | None = None


def _state(switch: svc.Switch, value: bool | None) -> SwitchState:
    mode = svc.deployment_mode(switch)
    return SwitchState(
        deployment_mode=mode,
        deployment_variable=svc.SWITCH_ENV[switch],
        tenant_value=value,
        effective=svc.resolve(mode, value),
    )


def _response(switches: svc.TenantSwitches) -> ExecutionSwitchesResponse:
    return ExecutionSwitchesResponse(
        playbook_actions_execute=_state("playbook_actions_execute", switches.playbook_actions_execute),
        siem_writeback_execute=_state("siem_writeback_execute", switches.siem_writeback_execute),
    )


@router.get("", response_model=ExecutionSwitchesResponse)
async def get_execution_switches(
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:read"))],
    db: TenantDBSession,
) -> ExecutionSwitchesResponse:
    return _response(await svc.load(db, current_user.tenant_id))


@router.put("", response_model=ExecutionSwitchesResponse)
async def put_execution_switches(
    body: ExecutionSwitchesUpdate,
    request: Request,
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
    db: TenantDBSession,
) -> ExecutionSwitchesResponse:
    values = body.model_dump(exclude_unset=True)
    if not values:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="name at least one switch to change")
    before = await svc.load(db, current_user.tenant_id)
    after = await svc.store(db, current_user.tenant_id, updated_by=current_user.user_id, values=values)
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="execution_switches.update",
        resource="execution_switches",
        resource_id=str(current_user.tenant_id),
        changes={name: {"before": getattr(before, name), "after": getattr(after, name)} for name in values},
        request=request,
        api_key_prefix=getattr(current_user, "api_key_prefix", None),
    )
    await db.commit()
    return _response(after)
