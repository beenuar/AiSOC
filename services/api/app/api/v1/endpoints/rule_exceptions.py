"""Tenant exceptions for built-in single-event detections."""

import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import AwareDatetime, BaseModel, Field, StrictBool, StrictInt, StringConstraints, field_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.api.v1.deps import AuthUser, DBSession, require_permission
from app.models.alert import Alert
from app.models.detection_rule import DetectionRule
from app.services.audit import emit_audit
from app.services.builtin_rules import BuiltinRule, builtin_by_uuid
from app.services.detection_catalogue import exception_counts, materialise_builtin

router = APIRouter(prefix="/{rule_id}/exceptions")
Reader = Annotated[AuthUser, Depends(require_permission("rules:read"))]
Writer = Annotated[AuthUser, Depends(require_permission("rules:write"))]
FIELD_PATTERN = r"^[a-zA-Z0-9_@.:-]{1,128}$"
Key = Annotated[str, StringConstraints(pattern=FIELD_PATTERN)]
Text = Annotated[str, StringConstraints(min_length=1, max_length=256, pattern=r"\S")]


class ExceptionConditions(BaseModel):
    model_config = {"extra": "forbid"}
    conditions: dict[Key, Text | StrictBool | StrictInt] = Field(min_length=1, max_length=16)
    expires_at: AwareDatetime | None = None


class ExceptionPreview(ExceptionConditions):
    """Only the conditions affect historical matches. Accept older clients' full drafts."""

    name: str = ""
    reason: str = ""


class ExceptionDraft(ExceptionConditions):
    name: Text
    reason: Text

    @field_validator("expires_at")
    @classmethod
    def future_only(cls, value: datetime | None) -> datetime | None:
        if value is not None and value <= datetime.now(UTC):
            raise ValueError("Expiration must be in the future")
        return value


def _builtin(rule_id: uuid.UUID, tenant_id: uuid.UUID) -> BuiltinRule:
    rule = builtin_by_uuid(rule_id, tenant_id)
    if rule is None:
        raise HTTPException(404, "Built-in rule not found")
    if rule.kind != "stateless":
        raise HTTPException(409, "Exceptions require a single-event rule")
    return rule


async def _row(db: DBSession, rule_id: uuid.UUID, tenant_id: uuid.UUID, *, lock: bool = False) -> DetectionRule | None:
    stmt = select(DetectionRule).where(DetectionRule.id == rule_id, DetectionRule.tenant_id == tenant_id)
    if lock:
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    return (await db.execute(stmt)).scalar_one_or_none()


def _entries(row: DetectionRule | None) -> list[dict[str, Any]]:
    return list((row.suppression_config or {}).get("exceptions", [])) if row else []


@router.get("")
async def list_exceptions(rule_id: uuid.UUID, current_user: Reader, db: DBSession) -> list[dict[str, Any]]:
    rule = _builtin(rule_id, current_user.tenant_id)
    entries = _entries(await _row(db, rule_id, current_user.tenant_id))
    counts = await exception_counts(db, current_user.tenant_id, [rule.source_id] if entries else [])
    return [{**item, "suppressed_count": counts.get((rule.source_id, item["id"]), 0)} for item in entries]


async def _save(
    db: DBSession, row: DetectionRule, actor: AuthUser, entries: list[dict[str, Any]], action: str, entry: dict[str, Any]
) -> None:
    config = dict(row.suppression_config or {})
    if entries:
        config["exceptions"] = entries
    else:
        config.pop("exceptions", None)
    row.suppression_config = config
    row.version = (row.version or 1) + 1
    row.updated_at = datetime.now(UTC)
    await emit_audit(
        db=db,
        tenant_id=actor.tenant_id,
        actor_id=actor.user_id,
        actor_email=actor.email,
        action=action,
        resource="detection_rule",
        resource_id=str(row.id),
        changes={"exception_id": entry["id"], "name": entry["name"], "fields": list(entry["conditions"]), "reason": entry["reason"]},
        api_key_prefix=actor.api_key_prefix,
    )
    await db.commit()


@router.post("", status_code=201)
async def create_exception(rule_id: uuid.UUID, body: ExceptionDraft, current_user: Writer, db: DBSession) -> dict[str, Any]:
    tenant = current_user.tenant_id
    rule = _builtin(rule_id, tenant)
    try:
        async with db.begin_nested():
            await materialise_builtin(db, rule, tenant_id=tenant, actor_id=current_user.user_id, actor_email=current_user.email)
    except IntegrityError as exc:
        raise HTTPException(409, "Rule changed concurrently. Refresh and retry.") from exc
    row = await _row(db, rule_id, tenant, lock=True)
    if row is None:
        raise HTTPException(404, "Rule not found")
    entries = _entries(row)
    if len(entries) >= 50 or any(item["name"] == body.name for item in entries):
        raise HTTPException(409, "Use a unique name and at most 50 exceptions per rule")
    entry = {**body.model_dump(mode="json"), "id": str(uuid.uuid4()), "created_by": current_user.email or str(current_user.user_id)}
    await _save(db, row, current_user, [*entries, entry], "detection.exception.create", entry)
    return {**entry, "suppressed_count": 0}


@router.delete("/{exception_id}", status_code=204)
async def delete_exception(rule_id: uuid.UUID, exception_id: uuid.UUID, current_user: Writer, db: DBSession) -> None:
    _builtin(rule_id, current_user.tenant_id)
    row = await _row(db, rule_id, current_user.tenant_id, lock=True)
    entries = _entries(row)
    for index, entry in enumerate(entries):
        if row is not None and entry["id"] == str(exception_id):
            entries.pop(index)
            await _save(db, row, current_user, entries, "detection.exception.delete", entry)
            return
    raise HTTPException(404, "Exception not found")


def _fields(raw: dict[str, Any]) -> dict[str, Any]:
    # Fusion lifts vendor fields, with normalized connector fields winning collisions.
    fields = raw.get("raw_data", raw)
    if isinstance(fields, str):
        try:
            fields = json.loads(fields)
        except ValueError:
            return {}
    if not isinstance(fields, dict):
        return {}
    vendor = fields.get("raw_event")
    if isinstance(vendor, dict):
        fields = {**vendor, **fields}
    return fields


async def _recent_fields(db: DBSession, tenant_id: uuid.UUID, rule_id: uuid.UUID) -> list[dict[str, Any]]:
    rule = _builtin(rule_id, tenant_id)
    stmt = (
        select(Alert.raw_event)
        .where(
            Alert.tenant_id == tenant_id,
            Alert.rule_id == rule.source_id,
            Alert.created_at >= datetime.now(UTC) - timedelta(days=30),
        )
        .order_by(Alert.created_at.desc())
        .limit(500)
    )
    rows = (await db.scalars(stmt)).all()
    return [_fields(raw) if isinstance(raw, dict) else {} for raw in rows]


@router.get("/fields", dependencies=[Depends(require_permission("alerts:read"))])
async def exception_fields(rule_id: uuid.UUID, current_user: Reader, db: DBSession) -> dict[str, str]:
    """Suggest only field names and observed scalar types, never alert values."""
    hints: dict[str, str] = {}
    types = {str: "Text", int: "Integer", bool: "Boolean"}
    for fields in await _recent_fields(db, current_user.tenant_id, rule_id):
        for key, value in fields.items():
            kind = types.get(type(value))
            if kind and re.fullmatch(FIELD_PATTERN, key) and (key in hints or len(hints) < 500):
                hints[key] = kind if hints.get(key, kind) == kind else "Mixed"
    return hints


@router.post("/preview", dependencies=[Depends(require_permission("alerts:read"))])
async def preview_exception(rule_id: uuid.UUID, body: ExceptionPreview, current_user: Reader, db: DBSession) -> dict[str, int]:
    """Count matching past alerts, not hypothetical alerts or events from other tenants."""
    rows = await _recent_fields(db, current_user.tenant_id, rule_id)
    matched = sum(
        all(type(fields.get(key)) is type(value) and fields[key] == value for key, value in body.conditions.items()) for fields in rows
    )
    return {"scanned": len(rows), "matched": matched}
