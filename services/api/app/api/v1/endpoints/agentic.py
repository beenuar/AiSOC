"""Agentic actors: sources running an AI attack agent's loop, read whole.

See `app.services.agentic_actors`.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.v1.deps import AuthUser, require_permission
from app.db.rls import TenantDBSession
from app.services.agentic_actors import actor_alerts, coverage, list_actors, list_behaviours, promote_to_indicators
from app.services.audit import emit_audit
from app.services.decoy_coverage import decoy_coverage

router = APIRouter(prefix="/agentic", tags=["agentic"])


@router.get("/actors", summary="Sources whose requests show an AI attack agent's tempo, agentic first")
async def get_agentic_actors(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
    mode: Annotated[Literal["agentic", "automated", "unknown"] | None, Query()] = None,
) -> dict[str, Any]:
    overview = await list_actors(db, user.tenant_id, hours=hours, mode=mode)
    return overview.as_dict()


@router.get("/actors/{actor_key}/alerts", summary="Every alert in the window from one actor, newest first")
async def get_agentic_actor_alerts(
    actor_key: str,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
) -> dict[str, Any]:
    alerts = await actor_alerts(db, user.tenant_id, actor_key, hours=hours)
    if not alerts:
        raise HTTPException(status_code=404, detail="No alert in this tenant names that actor inside the window.")
    return {"actor_key": actor_key, "window_hours": hours, "alerts": alerts}


@router.get(
    "/behaviours", summary="What agents did once in: web shell chains, tooling installs, callbacks, model API calls, credential bursts"
)
async def get_agentic_behaviours(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
) -> dict[str, Any]:
    return await list_behaviours(db, user.tenant_id, hours=hours)


@router.get("/coverage", summary="Which of each agentic framework's ATT&CK techniques a loaded rule or fusion detection names")
async def get_agentic_coverage(
    user: Annotated[AuthUser, Depends(require_permission("rules:read"))],
) -> dict[str, Any]:
    return coverage()


@router.post("/actors/{actor_key}/indicators", summary="Record an actor's addresses as indicators, tagged agentic-offensive-framework")
async def post_agentic_actor_indicators(
    actor_key: str,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("threat_intel:write"))],
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
) -> dict[str, Any]:
    result = await promote_to_indicators(db, user.tenant_id, actor_key, hours=hours)
    if result is None:
        raise HTTPException(status_code=404, detail="No alert in this tenant names that actor inside the window.")
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action="agentic:promote_indicators",
        resource="agentic_actor",
        resource_id=actor_key,
        changes={"indicators": [i["value"] for i in result["indicators"]], "confidence": result["confidence"]},
    )
    await db.commit()
    return result


@router.get("/decoys", summary="Important assets with and without a decoy beside them, and each decoy's touches")
async def get_decoy_coverage(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> dict[str, Any]:
    return await decoy_coverage(db, user.tenant_id, days=days)
