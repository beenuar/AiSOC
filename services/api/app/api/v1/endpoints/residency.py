"""Per-tenant data residency. Logic: :mod:`app.services.residency`.

``GET /api/v1/governance/residency`` shows the tenant's region, whether it is
enforced, and where each destination the tenant's data can go sits against it
(``settings:read``). ``PUT`` sets the region and switches enforcement
(``settings:write``); turning enforcement on is refused when this
deployment's own storage is outside the region, because the setting would
then promise what the deployment cannot keep. ``GET .../violations`` lists the
refusals, each recorded even when the request that caused it failed.
"""

from __future__ import annotations

import re
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import text

from app.api.v1.deps import CurrentUser, require_permission
from app.db.rls import TenantDBSession
from app.models.lake_archive import LakeArchivePolicy
from app.models.llm_credential import TenantLlmCredential
from app.services import residency
from app.services.audit import emit_audit
from app.services.governance import residency_decision
from app.services.llm_resolver import _env_baseline
from app.services.llm_tenant_routing import tenant_route
from app.services.residency_regions import GEOGRAPHIES, normalise

router = APIRouter(prefix="/governance/residency", tags=["governance"])

_REGION_RE = re.compile(r"^[a-z]{2,}(-[a-z0-9]+)*$")


class ResidencyIn(BaseModel):
    dataRegion: str = Field(default="", max_length=40)
    enforced: bool = False


def _row(destination: str, region: str | None, tenant_region: str | None) -> dict[str, Any]:
    decision = residency_decision(tenant_region=tenant_region, target_region=region, enforced=True, operation=destination)
    return {"destination": destination, "region": region, "inRegion": decision.allowed, "reason": decision.reason}


async def _posture(db: Any, current_user: CurrentUser) -> dict[str, Any]:
    tenant_id = current_user.tenant_id
    policy = await residency.tenant_policy(db, tenant_id)
    rows = [_row("data storage (this deployment)", residency.deployment_data_region(), policy.data_region)]
    cred = await db.get(TenantLlmCredential, tenant_id)
    if cred is not None and cred.enabled:
        base, _m, _b, _mm, _i = tenant_route(provider=cred.provider, base_url=cred.base_url, model=cred.model, env_base="", env_model="")
        region = residency.model_endpoint_region(from_tenant=True, provider=cred.provider, base_url=base, cred_settings=cred.settings or {})
        rows.append(_row(f"model calls (your {cred.provider} credential)", region, policy.data_region))
    env_base, _env_model, _key = _env_baseline()
    rows.append(
        _row(
            "model calls (this deployment's model)",
            residency.model_endpoint_region(from_tenant=False, provider=None, base_url=env_base, cred_settings=None),
            policy.data_region,
        )
    )
    archive = await db.get(LakeArchivePolicy, tenant_id)
    if archive is not None and archive.enabled:
        rows.append(_row(f"archive bucket {archive.s3_bucket}", normalise(archive.s3_region) or None, policy.data_region))
    return {
        "dataRegion": policy.data_region,
        "enforced": policy.enforced,
        "deployment": {"dataRegion": residency.deployment_data_region(), "llmRegion": residency.deployment_llm_region()},
        "destinations": rows,
    }


@router.get("", summary="This tenant's data region and where its data can go")
async def get_residency(
    db: TenantDBSession, current_user: Annotated[CurrentUser, Depends(require_permission("settings:read"))]
) -> dict[str, Any]:
    return await _posture(db, current_user)


@router.put("", summary="Set this tenant's data region and switch enforcement")
async def put_residency(
    body: ResidencyIn,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:write"))],
) -> dict[str, Any]:
    region = normalise(body.dataRegion)
    if region and region not in GEOGRAPHIES and not _REGION_RE.match(region):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"dataRegion must be a cloud region such as eu-west-1, or a geography ({', '.join(sorted(GEOGRAPHIES))})",
        )
    if body.enforced:
        if not region:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="enforcing residency needs a dataRegion")
        storage = residency_decision(
            tenant_region=region, target_region=residency.deployment_data_region(), enforced=True, operation="this deployment's storage"
        )
        if not storage.allowed:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"{storage.reason}. The operator declares where it runs with AISOC_DATA_REGION.",
            )
    await db.execute(
        text("UPDATE tenants SET data_region = :r, residency_enforced = :e WHERE id = :t"),
        {"r": region or None, "e": body.enforced, "t": current_user.tenant_id},
    )
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="governance.residency.update",
        resource="tenant_residency",
        resource_id=str(current_user.tenant_id),
        changes={"data_region": region or None, "residency_enforced": body.enforced},
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return await _posture(db, current_user)


@router.get("/violations", summary="Refusals made to keep this tenant's data in region")
async def list_violations(
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:read"))],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> dict[str, Any]:
    rows = (
        await db.execute(
            text(
                "SELECT id, expected_region, actual_region, operation, detail, at FROM residency_violations "
                "WHERE tenant_id = :t ORDER BY at DESC LIMIT :n"
            ),
            {"t": current_user.tenant_id, "n": limit},
        )
    ).all()
    return {
        "items": [
            {
                "id": str(r.id),
                "expectedRegion": r.expected_region,
                "actualRegion": r.actual_region,
                "operation": r.operation,
                "detail": r.detail,
                "at": r.at.isoformat(),
            }
            for r in rows
        ]
    }
