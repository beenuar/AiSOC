"""Self-service data lifecycle: retention policies + custom parsers (Wave 5)."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.api.v1.deps import AuthUser, DBSession, require_permission
from app.core.config import settings
from app.models.data_lifecycle import CustomParserRow, RetentionPolicyRow
from app.services.audit import emit_audit
from app.services.pipeline_transforms import TransformError, apply_transforms, validate_transforms
from app.services.retention import resolve_policy

router = APIRouter(prefix="/data-lifecycle", tags=["data_lifecycle"])


# ── Retention (W5.1) ───────────────────────────────────────────────────────


class RetentionOut(BaseModel):
    raw_events_days: int
    alerts_days: int
    audit_days: int

    #: Whether anything on this deployment actually deletes on these windows.
    #:
    #: `RETENTION_WORKER_ENABLED` defaults to false and the worker additionally
    #: has a dry-run mode, so a console that rendered the three numbers alone
    #: would tell an operator their data is deleted after N days when, on a
    #: default deployment, nothing deletes at all. The windows are also read by
    #: compliance evidence, so they are not meaningless when the worker is
    #: off — they are a stated policy rather than an enforced one, and the
    #: console has to be able to say which.
    purge_worker_enabled: bool = False
    purge_worker_dry_run: bool = True


class RetentionUpdate(BaseModel):
    raw_events_days: int | None = Field(None, ge=1, le=3650)
    alerts_days: int | None = Field(None, ge=1, le=3650)
    audit_days: int | None = Field(None, ge=1, le=3650)


def _worker_state() -> dict[str, bool]:
    """Whether this deployment deletes on the configured windows.

    Read from settings rather than stored per tenant: it is a property of
    the pod the operator is talking to, and reporting a tenant-level value
    would be a second number that can disagree with the one that runs.
    """
    return {
        "purge_worker_enabled": bool(settings.RETENTION_WORKER_ENABLED),
        "purge_worker_dry_run": bool(settings.RETENTION_WORKER_DRY_RUN),
    }


def _effective_windows(row: RetentionPolicyRow | None) -> dict[str, int]:
    cfg = {} if row is None else {"raw_events_days": row.raw_events_days, "alerts_days": row.alerts_days, "audit_days": row.audit_days}
    return resolve_policy(cfg).as_dict()


@router.get("/retention", response_model=RetentionOut)
async def get_retention(
    current_user: Annotated[AuthUser, Depends(require_permission("settings:read"))],
    db: DBSession,
) -> RetentionOut:
    row = (await db.execute(select(RetentionPolicyRow).where(RetentionPolicyRow.tenant_id == current_user.tenant_id))).scalar_one_or_none()
    return RetentionOut(**_effective_windows(row), **_worker_state())


@router.put("/retention", response_model=RetentionOut)
async def put_retention(
    body: RetentionUpdate,
    request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
    db: DBSession,
) -> RetentionOut:
    # Make the defaults lockable even on the first save. Concurrent edits
    # must merge and report their prior windows from the same committed row.
    await db.execute(
        insert(RetentionPolicyRow)
        .values(tenant_id=current_user.tenant_id, **_effective_windows(None))
        .on_conflict_do_nothing(index_elements=["tenant_id"])
    )
    stmt = select(RetentionPolicyRow).where(RetentionPolicyRow.tenant_id == current_user.tenant_id).with_for_update()
    row = (await db.execute(stmt)).scalar_one()
    before = _effective_windows(row)
    merged = resolve_policy({**before, **body.model_dump(exclude_none=True)})
    row.raw_events_days = merged.raw_events_days
    row.alerts_days = merged.alerts_days
    row.audit_days = merged.audit_days
    row.updated_by = current_user.user_id
    after = merged.as_dict()
    await emit_audit(
        db=db,
        tenant_id=current_user.tenant_id,
        actor_id=current_user.user_id,
        actor_email=current_user.email,
        api_key_prefix=current_user.api_key_prefix,
        request=request,
        action="retention_policy.update",
        resource="retention_policy",
        resource_id=str(row.tenant_id),
        changes={"before": before, "after": after},
    )
    await db.commit()
    return RetentionOut(**after, **_worker_state())


# ── Custom parsers (W5.2, built on the W5.3 DSL) ───────────────────────────


class ParserIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    source: str = "generic"
    transforms: list[dict[str, Any]] = Field(default_factory=list)
    enabled: bool = True


class ParserOut(BaseModel):
    id: uuid.UUID
    name: str
    source: str
    transforms: list[dict[str, Any]]
    enabled: bool


class ParserTestIn(BaseModel):
    transforms: list[dict[str, Any]]
    sample_event: dict[str, Any]


class ParserTestOut(BaseModel):
    event: dict[str, Any]
    warnings: list[str]


def _to_out(row: CustomParserRow) -> ParserOut:
    return ParserOut(id=row.id, name=row.name, source=row.source, transforms=list(row.transforms or []), enabled=row.enabled)


@router.get("/parsers", response_model=list[ParserOut])
async def list_parsers(
    current_user: Annotated[AuthUser, Depends(require_permission("settings:read"))],
    db: DBSession,
) -> list[ParserOut]:
    rows = (await db.execute(select(CustomParserRow).where(CustomParserRow.tenant_id == current_user.tenant_id))).scalars().all()
    return [_to_out(r) for r in rows]


@router.post("/parsers", response_model=ParserOut, status_code=status.HTTP_201_CREATED)
async def create_parser(
    body: ParserIn,
    current_user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
    db: DBSession,
) -> ParserOut:
    try:
        validate_transforms(body.transforms)
    except TransformError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    row = CustomParserRow(
        tenant_id=current_user.tenant_id,
        name=body.name,
        source=body.source,
        transforms=body.transforms,
        enabled=body.enabled,
        created_by=current_user.user_id,
    )
    db.add(row)
    await db.commit()
    await db.refresh(row)
    return _to_out(row)


@router.post("/parsers/test", response_model=ParserTestOut)
async def test_parser(
    body: ParserTestIn,
    current_user: Annotated[AuthUser, Depends(require_permission("settings:read"))],
) -> ParserTestOut:
    """Dry-run a parser pipeline against a sample event — validate + preview
    the reshaped event without persisting anything (W5.2/W5.3)."""
    try:
        validate_transforms(body.transforms)
    except TransformError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    result = apply_transforms(body.sample_event, body.transforms)
    return ParserTestOut(event=result.event, warnings=result.warnings)


@router.delete("/parsers/{parser_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_parser(
    parser_id: uuid.UUID,
    current_user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
    db: DBSession,
) -> None:
    row = (
        await db.execute(
            select(CustomParserRow).where(CustomParserRow.id == parser_id, CustomParserRow.tenant_id == current_user.tenant_id)
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="parser not found")
    await db.delete(row)
    await db.commit()
