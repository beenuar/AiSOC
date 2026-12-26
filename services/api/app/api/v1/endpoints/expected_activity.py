"""Expected activity: who is expected to do what, to which targets (#2558).

The write half of ``expected_activities`` (migration 205). The triage worker
reads the table before the model assesses a finding
(``services/agents/app/context/expected_activity.py``) and records what it
found with the verdict.

What a duty can do is narrow, and this surface keeps it that way:

* ``actor`` is one exact identity. A bare domain or a wildcard is refused,
  because "anyone at this company may" is the domain-only match the feature
  must never reward.
* ``actions`` and ``target_patterns`` are required: a duty with no scope is a
  blanket exception by another name.
* ``reason`` is free text for the analyst; it decides nothing.
* every change increments ``version`` and is audited, and a verdict records
  the id and version it used, so editing a duty never rewrites an earlier
  explanation.

``GET /expected-activity/preview?alert_id=`` runs the same evaluator the
triage worker runs (vendored at ``app/_vendor/expected_activity.py``, held
byte-identical by a test) over a stored finding, so an operator can see what
AiSOC extracted, which conditions matched and what is missing before relying
on a duty.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import text

from app._vendor import expected_activity as evaluator
from app.api.v1.deps import AuthUser
from app.db.rls import TenantDBSession
from app.services.audit import emit_audit

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/expected-activity", tags=["expected-activity"])

MAX_DUTIES_PER_TENANT = 500

# Written out in full in each statement: a column list spliced in by string
# formatting would put a formatted string into `text()`, which the SQL scanner
# rightly treats as an injection shape even when the pieces are constants.
_SELECT_ALL = """
SELECT id::text AS id, actor, actions, target_patterns, target_exclude,
       source_networks::text[] AS source_networks, reason, expires_at, enabled,
       version, created_by::text AS created_by, created_at, updated_at
  FROM expected_activities
 WHERE tenant_id = CAST(:t AS uuid)
 ORDER BY created_at
"""

_SELECT_ENABLED = """
SELECT id::text AS id, actor, actions, target_patterns, target_exclude,
       source_networks::text[] AS source_networks, reason, expires_at, enabled,
       version, created_by::text AS created_by, created_at, updated_at
  FROM expected_activities
 WHERE tenant_id = CAST(:t AS uuid) AND enabled
"""

_INSERT = """
INSERT INTO expected_activities
  (tenant_id, actor, actions, target_patterns, target_exclude, source_networks,
   reason, expires_at, enabled, created_by)
VALUES
  (CAST(:t AS uuid), :actor, :actions, :targets, :exclude, CAST(:networks AS cidr[]),
   :reason, :expires, :enabled, CAST(:by AS uuid))
RETURNING id::text AS id, actor, actions, target_patterns, target_exclude,
       source_networks::text[] AS source_networks, reason, expires_at, enabled,
       version, created_by::text AS created_by, created_at, updated_at
"""

_UPDATE = """
UPDATE expected_activities
   SET actor = :actor, actions = :actions, target_patterns = :targets, target_exclude = :exclude,
       source_networks = CAST(:networks AS cidr[]), reason = :reason, expires_at = :expires,
       enabled = :enabled, version = version + 1, updated_at = now()
 WHERE id = :id AND tenant_id = CAST(:t AS uuid)
RETURNING id::text AS id, actor, actions, target_patterns, target_exclude,
       source_networks::text[] AS source_networks, reason, expires_at, enabled,
       version, created_by::text AS created_by, created_at, updated_at
"""


class DutyIn(BaseModel):
    actor: str = Field(..., min_length=1, max_length=320, description="One exact identity, as ingest projects it (e.g. an email).")
    actions: list[str] = Field(..., min_length=1, max_length=50, description="Exact action names, e.g. group.member.add.")
    target_patterns: list[str] = Field(..., min_length=1, max_length=50, description="Glob patterns over the target's name or id.")
    target_exclude: list[str] = Field(default_factory=list, max_length=50)
    source_networks: list[str] = Field(default_factory=list, max_length=50, description="CIDRs the duty is carried out from.")
    reason: str = Field(..., min_length=1, max_length=500)
    expires_at: datetime | None = None
    enabled: bool = True

    @field_validator("actor")
    @classmethod
    def _one_identity(cls, value: str) -> str:
        value = value.strip().lower()
        if value.startswith("@") or "*" in value or "?" in value:
            raise ValueError("actor must be one exact identity; a domain or a wildcard would reward anyone who matches it")
        return value

    @field_validator("actions", "target_patterns", "target_exclude")
    @classmethod
    def _non_blank(cls, values: list[str]) -> list[str]:
        cleaned = [v.strip().lower() for v in values]
        if any(not v or len(v) > 200 for v in cleaned):
            raise ValueError("entries must be non-empty and at most 200 characters")
        return cleaned

    @field_validator("target_patterns")
    @classmethod
    def _not_everything(cls, values: list[str]) -> list[str]:
        if any(v.strip("*?") == "" for v in values):
            raise ValueError("a target pattern that matches everything is a blanket exception; name the targets")
        return values

    @field_validator("source_networks")
    @classmethod
    def _cidrs(cls, values: list[str]) -> list[str]:
        out = []
        for value in values:
            network = ipaddress.ip_network(value.strip(), strict=False)
            if network.prefixlen == 0:
                raise ValueError(f"{value} is every address; it corroborates nothing")
            out.append(str(network))
        return out


class DutyOut(DutyIn):
    id: str
    version: int
    created_by: str | None = None
    created_at: datetime
    updated_at: datetime
    expired: bool


def _out(row: Any) -> DutyOut:
    data = dict(row)
    expires = data.get("expires_at")
    return DutyOut(**data, expired=expires is not None and expires <= datetime.now(UTC))


def _changes(payload: DutyIn) -> dict[str, Any]:
    data = payload.model_dump(mode="json")
    return {k: data[k] for k in ("actor", "actions", "target_patterns", "target_exclude", "source_networks", "expires_at", "enabled")}


async def _audit(user: Any, db: Any, action: str, duty_id: str, changes: dict[str, Any]) -> None:
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=getattr(user, "api_key_prefix", None),
        action=f"expected_activity:{action}",
        resource="expected_activity",
        resource_id=duty_id,
        changes=changes,
    )


@router.get("", response_model=list[DutyOut])
async def list_expected_activity(user: AuthUser, db: TenantDBSession) -> list[DutyOut]:
    """Every duty this tenant recorded, enabled, disabled and expired."""
    await user.require_permission_db("settings:read", db)
    rows = (
        (
            await db.execute(
                text(_SELECT_ALL),
                {"t": str(user.tenant_id)},
            )
        )
        .mappings()
        .all()
    )
    return [_out(r) for r in rows]


@router.post("", response_model=DutyOut, status_code=status.HTTP_201_CREATED)
async def create_expected_activity(payload: DutyIn, user: AuthUser, db: TenantDBSession) -> DutyOut:
    await user.require_permission_db("settings:write", db)
    count = (
        await db.execute(text("SELECT count(*) FROM expected_activities WHERE tenant_id = CAST(:t AS uuid)"), {"t": str(user.tenant_id)})
    ).scalar_one()
    if int(count) >= MAX_DUTIES_PER_TENANT:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"this tenant has {count} duties and triage reads at most {MAX_DUTIES_PER_TENANT}; remove one first",
        )
    row = (
        (
            await db.execute(
                text(_INSERT),
                {
                    "t": str(user.tenant_id),
                    "actor": payload.actor,
                    "actions": payload.actions,
                    "targets": payload.target_patterns,
                    "exclude": payload.target_exclude,
                    "networks": payload.source_networks,
                    "reason": payload.reason,
                    "expires": payload.expires_at,
                    "enabled": payload.enabled,
                    "by": str(user.user_id) if user.user_id else None,
                },
            )
        )
        .mappings()
        .one()
    )
    await _audit(user, db, "create", row["id"], _changes(payload))
    await db.commit()
    return _out(row)


@router.put("/{duty_id}", response_model=DutyOut)
async def update_expected_activity(duty_id: uuid.UUID, payload: DutyIn, user: AuthUser, db: TenantDBSession) -> DutyOut:
    """Replace a duty. Its version increments, so verdicts that used the old one keep citing it."""
    await user.require_permission_db("settings:write", db)
    row = (
        (
            await db.execute(
                text(_UPDATE),
                {
                    "id": duty_id,
                    "t": str(user.tenant_id),
                    "actor": payload.actor,
                    "actions": payload.actions,
                    "targets": payload.target_patterns,
                    "exclude": payload.target_exclude,
                    "networks": payload.source_networks,
                    "reason": payload.reason,
                    "expires": payload.expires_at,
                    "enabled": payload.enabled,
                },
            )
        )
        .mappings()
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such duty")
    await _audit(user, db, "update", str(duty_id), {**_changes(payload), "version": row["version"]})
    await db.commit()
    return _out(row)


@router.delete("/{duty_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_expected_activity(duty_id: uuid.UUID, user: AuthUser, db: TenantDBSession) -> None:
    await user.require_permission_db("settings:write", db)
    row = (
        (
            await db.execute(
                text("DELETE FROM expected_activities WHERE id = :id AND tenant_id = CAST(:t AS uuid) RETURNING actor, version"),
                {"id": duty_id, "t": str(user.tenant_id)},
            )
        )
        .mappings()
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such duty")
    await _audit(user, db, "delete", str(duty_id), {"actor": row["actor"], "version": row["version"]})
    await db.commit()


@router.get("/preview")
async def preview_expected_activity(user: AuthUser, db: TenantDBSession, alert_id: uuid.UUID = Query(...)) -> dict[str, Any]:  # noqa: B008 - FastAPI query
    """What triage would conclude about this tenant's stored finding with the duties as they are now."""
    await user.require_permission_db("settings:read", db)
    alert = (
        (
            await db.execute(
                text("SELECT raw_event FROM alerts WHERE id = :id AND tenant_id = CAST(:t AS uuid)"),
                {"id": alert_id, "t": str(user.tenant_id)},
            )
        )
        .mappings()
        .first()
    )
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such alert")
    rows = (
        (
            await db.execute(
                text(_SELECT_ENABLED),
                {"t": str(user.tenant_id)},
            )
        )
        .mappings()
        .all()
    )
    duties = [
        evaluator.Duty(
            id=r["id"],
            version=r["version"],
            actor=r["actor"],
            actions=tuple(r["actions"]),
            target_patterns=tuple(r["target_patterns"]),
            target_exclude=tuple(r["target_exclude"]),
            source_networks=tuple(r["source_networks"]),
            reason=r["reason"],
            expires_at=r["expires_at"],
            enabled=r["enabled"],
        )
        for r in rows
    ]
    return evaluator.assess({"raw_event": alert["raw_event"] or {}}, duties).to_snapshot()
