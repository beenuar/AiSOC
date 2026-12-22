"""The techniques a purple-team drill should exercise first, from this tenant's evidence."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query

from app.api.v1.deps import AuthUser, DBSession, require_permission
from app.services import drill_targets

router = APIRouter(tags=["purple-team"])


@router.get("/exposure/drill-targets", summary="ATT&CK techniques ranked by this tenant's incidents, alerts and exposure")
async def get_drill_targets(
    current_user: Annotated[AuthUser, Depends(require_permission("cases:read"))],
    db: DBSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> dict[str, Any]:
    """Read-only. ``app/services/drill_targets.py`` holds the sources and weights."""
    return await drill_targets.rank(db, current_user.tenant_id, limit=limit)
