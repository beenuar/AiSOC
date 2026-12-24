"""Training mode routes. Logic and the answer-key rules: :mod:`app.services.training`.

Any analyst who can read cases can train (``cases:read``); an attempt is the
analyst's own and only they can submit it. ``?scope=team`` on the attempt list
needs ``reports:read``, for a lead watching how the team is doing. Training
never writes to the case it replays.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.v1.deps import CurrentUser, require_permission
from app.db.rls import TenantDBSession
from app.models.training_attempt import TrainingAttempt
from app.services import training
from app.services.audit import emit_audit

router = APIRouter(prefix="/training", tags=["training"])


class AttemptIn(BaseModel):
    caseId: uuid.UUID


class AnswersIn(BaseModel):
    verdict: Literal["true_positive", "false_positive"]
    severity: Literal["info", "low", "medium", "high", "critical"]
    techniques: list[str] = Field(default_factory=list, max_length=50)
    actions: list[str] = Field(default_factory=list, max_length=50)
    notes: str | None = Field(None, max_length=5000)


def _attempt_out(row: TrainingAttempt) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "caseId": str(row.case_id),
        "userEmail": row.user_email,
        "startedAt": row.started_at.isoformat(),
        "submittedAt": row.submitted_at.isoformat() if row.submitted_at else None,
        "score": row.score,
        "answers": row.answers if row.submitted_at else None,
        "breakdown": row.breakdown if row.submitted_at else None,
    }


async def _own(db: TenantDBSession, user: CurrentUser, attempt_id: uuid.UUID) -> TrainingAttempt:
    row = (
        await db.execute(
            select(TrainingAttempt).where(
                TrainingAttempt.id == attempt_id, TrainingAttempt.tenant_id == user.tenant_id, TrainingAttempt.user_id == user.user_id
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such attempt of yours.")
    return row


@router.get("/scenarios", summary="Closed incidents with a recorded outcome, to train on")
async def list_scenarios(
    db: TenantDBSession, current_user: Annotated[CurrentUser, Depends(require_permission("cases:read"))]
) -> dict[str, Any]:
    items = await training.scenarios(db, current_user.tenant_id)
    mine = (
        (
            await db.execute(
                select(TrainingAttempt).where(
                    TrainingAttempt.tenant_id == current_user.tenant_id, TrainingAttempt.user_id == current_user.user_id
                )
            )
        )
        .scalars()
        .all()
    )
    best: dict[str, int] = {}
    for a in mine:
        if a.score is not None:
            best[str(a.case_id)] = max(best.get(str(a.case_id), 0), a.score)
    for item in items:
        item["myBestScore"] = best.get(item["caseId"])
    return {"items": items}


@router.post("/attempts", status_code=status.HTTP_201_CREATED, summary="Start a blind re-run of a closed incident")
async def start_attempt(
    body: AttemptIn,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("cases:read"))],
) -> dict[str, Any]:
    key = await training.answer_key(db, current_user.tenant_id, body.caseId)
    if key is None or not key.usable:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="That case is not a training scenario: it must be resolved or closed with a decided disposition on an alert.",
        )
    row = TrainingAttempt(
        tenant_id=current_user.tenant_id, user_id=current_user.user_id, user_email=current_user.email, case_id=body.caseId
    )
    db.add(row)
    await db.flush()
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="training.attempt.start",
        resource="training_attempt",
        resource_id=str(row.id),
        changes={"case_id": str(body.caseId)},
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return {**_attempt_out(row), "scenario": await training.scenario(db, current_user.tenant_id, body.caseId)}


@router.get("/attempts", summary="Training attempts: yours, or the team's")
async def list_attempts(
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("cases:read"))],
    scope: Annotated[Literal["mine", "team"], Query()] = "mine",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> dict[str, Any]:
    stmt = select(TrainingAttempt).where(TrainingAttempt.tenant_id == current_user.tenant_id)
    if scope == "team":
        current_user.require_permission("reports:read")
    else:
        stmt = stmt.where(TrainingAttempt.user_id == current_user.user_id)
    rows = (await db.execute(stmt.order_by(TrainingAttempt.started_at.desc()).limit(limit))).scalars().all()
    return {"items": [_attempt_out(r) for r in rows]}


@router.get("/attempts/{attempt_id}", summary="One of your attempts, with its scenario")
async def get_attempt(
    attempt_id: uuid.UUID, db: TenantDBSession, current_user: Annotated[CurrentUser, Depends(require_permission("cases:read"))]
) -> dict[str, Any]:
    row = await _own(db, current_user, attempt_id)
    out = {**_attempt_out(row), "scenario": await training.scenario(db, current_user.tenant_id, row.case_id)}
    if row.submitted_at:
        out["answerKey"] = (row.breakdown or {}).get("answerKey")
    return out


@router.post("/attempts/{attempt_id}/submit", summary="Submit your answers and see how they compare")
async def submit_attempt(
    attempt_id: uuid.UUID,
    body: AnswersIn,
    request: Request,
    db: TenantDBSession,
    current_user: Annotated[CurrentUser, Depends(require_permission("cases:read"))],
) -> dict[str, Any]:
    row = await _own(db, current_user, attempt_id)
    if row.submitted_at is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="This attempt was already submitted. Start a new one to try again."
        )
    key = await training.answer_key(db, current_user.tenant_id, row.case_id)
    if key is None or not key.usable:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="The case no longer has a recorded outcome to score against.")
    answers = body.model_dump()
    total, breakdown = training.score(answers, key)
    row.answers = answers
    row.score = total
    row.breakdown = {**breakdown, "answerKey": key.as_dict()}
    row.submitted_at = datetime.now(UTC)
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        action="training.attempt.submit",
        resource="training_attempt",
        resource_id=str(row.id),
        changes={"case_id": str(row.case_id), "score": total},
        request=request,
        api_key_prefix=current_user.api_key_prefix,
    )
    await db.commit()
    return {**_attempt_out(row), "answerKey": key.as_dict()}
