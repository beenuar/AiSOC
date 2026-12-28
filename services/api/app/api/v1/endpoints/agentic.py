"""Agentic actors: sources running an AI attack agent's loop, read whole.

See `app.services.agentic_actors`.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.v1.deps import AuthUser, require_permission
from app.db.rls import TenantDBSession
from app.services.agentic_actors import actor_alerts, list_actors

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
