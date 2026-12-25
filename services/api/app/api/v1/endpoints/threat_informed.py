"""Threat profile and the coverage gaps ranked by who targets this tenant.

``app/services/threat_informed_coverage.py`` holds the ranking and its
caveats; these routes store the tenant's profile and serve the ranking.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.api.v1.deps import AuthUser, DBSession, require_permission
from app.services import threat_informed_coverage as tic
from app.services.audit import emit_audit

router = APIRouter(tags=["threat-informed-coverage"])


class ThreatProfileBody(BaseModel):
    model_config = {"extra": "forbid"}

    sectors: list[str] = Field(default_factory=list, max_length=20)
    countries: list[str] = Field(default_factory=list, max_length=60)


@router.get("/threat-profile", summary="This tenant's sectors and countries, and the vocabulary")
async def get_threat_profile(
    current_user: Annotated[AuthUser, Depends(require_permission("rules:read"))],
    db: DBSession,
) -> dict[str, Any]:
    return {"profile": await tic.load_profile(db, current_user.tenant_id), "vocabulary": tic.vocabulary()}


@router.put("/threat-profile", summary="Set this tenant's sectors and countries")
async def put_threat_profile(
    body: ThreatProfileBody,
    current_user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
    db: DBSession,
) -> dict[str, Any]:
    try:
        profile = tic.validate_profile(body.sectors, body.countries)
    except tic.ProfileError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        api_key_prefix=getattr(current_user, "api_key_prefix", None),
        action="threat_profile.updated",
        resource="tenant",
        resource_id=str(current_user.tenant_id),
        changes=profile,
    )
    stored = await tic.save_profile(db, current_user.tenant_id, profile, current_user.email or str(current_user.user_id))
    return {"profile": stored, "vocabulary": tic.vocabulary()}


@router.get("/detection/coverage/threat-informed", summary="Coverage gaps ranked by the groups that target this tenant")
async def threat_informed_gaps(
    current_user: Annotated[AuthUser, Depends(require_permission("rules:read"))],
    db: DBSession,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    include_covered: bool = False,
) -> dict[str, Any]:
    profile = await tic.load_profile(db, current_user.tenant_id)
    return tic.rank(profile, limit=limit, include_covered=include_covered)
