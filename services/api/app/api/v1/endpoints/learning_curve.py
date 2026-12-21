"""`GET /feedback/learning-curve`: is analyst feedback changing the agent's verdicts.

See `app.services.learning_curve` for what is counted and why the replaced
share is an upper bound on the agent's error rate.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from app.api.v1.deps import AuthUser, require_permission
from app.db.rls import TenantDBSession
from app.services.learning_curve import MIN_TRIAGED, NOTE, learning_curve

router = APIRouter(prefix="/feedback", tags=["feedback"])


class MonthPointOut(BaseModel):
    month: str
    ai_triaged: int
    analyst_replaced: int
    replaced_share: float | None
    context_statements_written: int
    overrides_remembered: int


class LearningCurveOut(BaseModel):
    months: list[MonthPointOut]
    min_triaged_for_share: int
    note: str


@router.get("/learning-curve", response_model=LearningCurveOut, summary="Analyst-replaced verdicts and memory written, per month")
async def get_learning_curve(
    db: TenantDBSession,
    user: Annotated[AuthUser, Depends(require_permission("alerts:read"))],
    months: Annotated[int, Query(ge=2, le=24, description="Calendar months to show, the current one included.")] = 6,
) -> LearningCurveOut:
    points = await learning_curve(db, user.tenant_id, months=months)
    return LearningCurveOut(
        months=[MonthPointOut(**p.as_dict()) for p in points],
        min_triaged_for_share=MIN_TRIAGED,
        note=NOTE,
    )
