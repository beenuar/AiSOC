"""Regulatory reporting clocks on a case.

``app.services.regulatory_clocks`` holds the rules and their sources. These
routes start the clocks an analyst says apply, list them with what is left,
record a filing (or that the report was not required, with the reason), and
return a draft built only from what the case holds.

The tenant comes from the credential and every statement carries it.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.api.v1.deps import AuthUser, require_permission
from app.db.rls import TenantDBSession
from app.services import regulatory_clocks as clocks
from app.services.audit import emit_audit

router = APIRouter(tags=["regulatory_clocks"])

CaseReader = Annotated[AuthUser, Depends(require_permission("cases:read"))]
CaseWriter = Annotated[AuthUser, Depends(require_permission("cases:write"))]


class ClockOut(BaseModel):
    id: uuid.UUID
    regime: str
    label: str
    authority: str | None
    starts_from: str | None
    rule_note: str
    started_at: datetime
    due_at: datetime
    status: str
    state: Literal["open", "overdue", "filed_on_time", "filed_late", "not_required"]
    seconds_remaining: int | None
    filed_at: datetime | None
    filed_by: uuid.UUID | None
    reference: str | None
    note: str | None


class StartClocksRequest(BaseModel):
    regimes: list[str] = Field(..., min_length=1, description=f"Any of: {', '.join(clocks.RULES)}")
    started_at: datetime = Field(
        ...,
        description=(
            "When the clock starts: awareness of the incident, or for SEC Item 1.05 the materiality determination. Must carry a timezone."
        ),
    )


class CloseClockRequest(BaseModel):
    status: Literal["filed", "not_required"]
    reference: str | None = Field(None, max_length=500, description="The authority's reference or submission id, when filed.")
    note: str | None = Field(None, max_length=4000, description="Why the report was not required, or anything the filing needs to carry.")
    filed_at: datetime | None = None


class DraftOut(BaseModel):
    regime: str
    text: str


class RegimeOut(BaseModel):
    key: str
    label: str
    authority: str
    starts_from: str
    note: str


@router.get("/regulatory-regimes", response_model=list[RegimeOut])
async def list_regimes(user: CaseReader) -> list[RegimeOut]:
    """The regimes a clock can be started for, with what starts each one."""
    return [
        RegimeOut(key=r.key, label=r.label, authority=r.authority, starts_from=r.starts_from, note=r.note) for r in clocks.RULES.values()
    ]


@router.get("/cases/{case_id}/regulatory-clocks", response_model=list[ClockOut])
async def get_clocks(case_id: uuid.UUID, user: CaseReader, db: TenantDBSession) -> list[dict[str, Any]]:
    return await clocks.list_clocks(db, tenant_id=user.tenant_id, case_id=case_id)


@router.post("/cases/{case_id}/regulatory-clocks", response_model=list[ClockOut], status_code=status.HTTP_201_CREATED)
async def start(
    case_id: uuid.UUID, body: StartClocksRequest, user: CaseWriter, db: TenantDBSession, request: Request
) -> list[dict[str, Any]]:
    if body.started_at.tzinfo is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "started_at must carry a timezone; a deadline from an ambiguous time is wrong somewhere"
        )
    if body.started_at > datetime.now(UTC):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "started_at is in the future; a clock starts when awareness happened, not later"
        )
    try:
        started = await clocks.start_clocks(
            db, tenant_id=user.tenant_id, case_id=case_id, regimes=body.regimes, started_at=body.started_at, user_id=user.user_id
        )
    except clocks.UnknownRegime as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    except clocks.CaseNotFound as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "case not found") from exc
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=user.api_key_prefix,
        action="case.regulatory_clock.start" if started else "case.regulatory_clock.unchanged",
        resource="case",
        resource_id=str(case_id),
        changes={"started": started},
        request=request,
    )
    return await clocks.list_clocks(db, tenant_id=user.tenant_id, case_id=case_id)


@router.post("/cases/{case_id}/regulatory-clocks/{clock_id}/close", response_model=list[ClockOut])
async def close(
    case_id: uuid.UUID, clock_id: uuid.UUID, body: CloseClockRequest, user: CaseWriter, db: TenantDBSession, request: Request
) -> list[dict[str, Any]]:
    if body.status == "not_required" and not (body.note or "").strip():
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "say why the report was not required; that reason is what an auditor will ask for"
        )
    changed = await clocks.close_clock(
        db,
        tenant_id=user.tenant_id,
        case_id=case_id,
        clock_id=clock_id,
        status=body.status,
        user_id=user.user_id,
        reference=body.reference,
        note=body.note,
        filed_at=body.filed_at,
    )
    if not changed:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "clock not found on this case")
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=user.api_key_prefix,
        action="case.regulatory_clock.close",
        resource="case",
        resource_id=str(case_id),
        changes={"clock_id": str(clock_id), "status": body.status},
        request=request,
    )
    return await clocks.list_clocks(db, tenant_id=user.tenant_id, case_id=case_id)


@router.get("/cases/{case_id}/regulatory-clocks/{regime}/draft", response_model=DraftOut)
async def get_draft(case_id: uuid.UUID, regime: str, user: CaseReader, db: TenantDBSession) -> DraftOut:
    try:
        return DraftOut(regime=regime, text=await clocks.draft(db, tenant_id=user.tenant_id, case_id=case_id, regime=regime))
    except clocks.UnknownRegime as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown regime {regime!r}") from exc
    except clocks.CaseNotFound as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "case not found") from exc
