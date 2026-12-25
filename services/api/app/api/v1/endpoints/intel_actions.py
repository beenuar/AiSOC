"""Threat intelligence turned into action. Logic: :mod:`app.services.intel_actions`.

``GET``/``PUT /api/v1/intel-actions/settings`` read and switch the two
responses for the tenant (``settings:write`` to change). ``GET
/api/v1/intel-actions`` lists what each signal led to (``alerts:read``).
``POST /api/v1/intel-actions/evaluate/{alert_id}`` acts on one alert now
rather than at the next sweep (``alerts:write``).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy import text

from app.api.v1.deps import CurrentUser, require_permission
from app.db.rls import TenantDBSession
from app.services import intel_actions
from app.services.audit import emit_audit

router = APIRouter(prefix="/intel-actions", tags=["threat-intel"])


class SettingsIn(BaseModel):
    leakedCredentials: bool
    brandImpersonation: bool


@router.get("/settings", summary="Which intel-driven responses are on for this tenant")
async def get_settings(
    db: TenantDBSession, current_user: Annotated[CurrentUser, Depends(require_permission("alerts:read"))]
) -> dict[str, Any]:
    out = await intel_actions.settings_for(db, current_user.tenant_id)
    await db.commit()
    return out


@router.put("/settings", summary="Switch the intel-driven responses")
async def put_settings(
    body: SettingsIn,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    await intel_actions.settings_for(db, current_user.tenant_id)
    await db.execute(
        text(
            "UPDATE aisoc_intel_action_settings SET leaked_credentials = :l, brand_impersonation = :b, updated_by = :u, updated_at = :now "
            "WHERE tenant_id = :t"
        ),
        {
            "l": body.leakedCredentials,
            "b": body.brandImpersonation,
            "u": current_user.user_id,
            "now": datetime.now(UTC),
            "t": current_user.tenant_id,
        },
    )
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="intel_actions.settings.update",
        resource="intel_action_settings",
        resource_id=str(current_user.tenant_id),
        changes=body.model_dump(),
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    out = await intel_actions.settings_for(db, current_user.tenant_id)
    await db.commit()
    return out


@router.get("", summary="What threat intelligence led to")
async def list_actions(
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("alerts:read"))],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> dict[str, Any]:
    rows = (
        await db.execute(
            text(
                "SELECT i.id, i.alert_id, i.kind, i.subject, i.source, i.outcome, i.approval_id, i.case_id, i.evidence, i.created_at, "
                "ap.status AS approval_status, c.status AS case_status FROM aisoc_intel_actions i "
                "LEFT JOIN agent_approvals ap ON ap.id = i.approval_id AND ap.tenant_id = i.tenant_id "
                "LEFT JOIN aisoc_cases c ON c.id = i.case_id AND c.tenant_id = i.tenant_id "
                "WHERE i.tenant_id = :t ORDER BY i.created_at DESC LIMIT :n"
            ),
            {"t": current_user.tenant_id, "n": limit},
        )
    ).all()
    return {
        "items": [
            {
                "id": str(r.id),
                "alertId": str(r.alert_id),
                "kind": r.kind,
                "subject": r.subject,
                "source": r.source,
                "outcome": r.outcome,
                "approvalId": str(r.approval_id) if r.approval_id else None,
                "approvalStatus": r.approval_status,
                "caseId": str(r.case_id) if r.case_id else None,
                "caseStatus": r.case_status,
                "evidence": r.evidence or {},
                "createdAt": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/evaluate/{alert_id}", summary="Act on one alert's intelligence now")
async def evaluate(
    alert_id: uuid.UUID,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("alerts:write"))],
) -> dict[str, Any]:
    done = await intel_actions.evaluate_alert(db, current_user.tenant_id, alert_id)
    if done is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="intel_actions.evaluate",
        resource="alert",
        resource_id=str(alert_id),
        changes={"actions": [{k: str(v) if v is not None else None for k, v in d.items()} for d in done]},
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return {"alertId": str(alert_id), "actions": [{k: (str(v) if isinstance(v, uuid.UUID) else v) for k, v in d.items()} for d in done]}
