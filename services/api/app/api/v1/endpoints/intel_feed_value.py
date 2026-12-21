"""`GET /threat-intel/feed-value`: what each intelligence feed returns here.

See `app.services.intel_feed_value` for how a feed is scored and why a
suggestion appears only with evidence behind it.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from app.api.v1.deps import AuthUser, require_permission
from app.db.rls import TenantDBSession
from app.services.intel_feed_value import MIN_DECIDED, feed_value_report

router = APIRouter(prefix="/threat-intel", tags=["threat-intel"])


class FeedValueOut(BaseModel):
    source: str
    subscribed: bool
    indicators: int
    indicators_marked_false_positive: int
    alerts_matched: int
    alerts_decided: int
    alerts_confirmed: int
    alerts_noise: int
    precision: float | None
    precision_note: str
    suggestion: str
    reason: str


class FeedValueReport(BaseModel):
    window_days: int
    min_decided_for_precision: int
    attribution_note: str
    feeds: list[FeedValueOut]


@router.get("/feed-value", response_model=FeedValueReport, summary="Hits, false positives and a suggestion per intel feed")
async def get_feed_value(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("threat_intel:read"))],
    days: Annotated[int, Query(ge=1, le=365, description="Window of alerts to score, in days.")] = 30,
) -> FeedValueReport:
    feeds = await feed_value_report(db, user.tenant_id, days=days)
    return FeedValueReport(
        window_days=days,
        min_decided_for_precision=MIN_DECIDED,
        attribution_note=(
            "Matches are attributed from the tenant indicator store, which records each indicator's feed. "
            "External enrichment hits carry no feed and are not counted."
        ),
        feeds=[FeedValueOut(**f.as_dict()) for f in feeds],
    )
