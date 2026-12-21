"""Campaigns: the attack stories fusion links alerts into, read whole.

See `app.services.campaigns`.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.v1.deps import AuthUser, require_permission
from app.db.rls import TenantDBSession
from app.services.campaigns import get_campaign, list_campaigns

router = APIRouter(prefix="/campaigns", tags=["campaigns"])


@router.get("", summary="Attack stories with two or more alerts, newest activity first")
async def get_campaigns(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> dict[str, Any]:
    campaigns = await list_campaigns(db, user.tenant_id, days=days)
    return {"window_days": days, "campaigns": [c.as_dict() for c in campaigns]}


@router.get("/{chain_id}", summary="One attack story: alerts in order, stages reached, cases and a narrative")
async def get_one_campaign(
    chain_id: str,
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
) -> dict[str, Any]:
    campaign = await get_campaign(db, user.tenant_id, chain_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail="No alerts in this tenant belong to that attack story.")
    return campaign.as_dict()
