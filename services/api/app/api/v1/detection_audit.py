"""Shared write history for the console and canonical rule APIs."""

from typing import Any, Literal

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import CurrentUser
from app.models.detection_rule import DetectionRule
from app.services.audit import emit_audit


async def audit_rule_change(
    db: AsyncSession,
    request: Request,
    actor: CurrentUser,
    rule: DetectionRule,
    operation: Literal["create", "update", "delete"],
    *,
    fields: list[str] | None = None,
) -> None:
    """Keep the committed version and changed field names, never the rule text or fixtures."""
    changes: dict[str, Any] = {"version": rule.version, "is_builtin": rule.is_builtin, "is_active": rule.status == "active"}
    if fields is not None:
        changes["fields"] = sorted(fields)
    await emit_audit(
        db=db,
        tenant_id=actor.tenant_id,
        actor_id=None if actor.role == "api_service" else actor.user_id,
        actor_email=actor.email,
        api_key_prefix=actor.api_key_prefix,
        request=request,
        action=f"detections:{operation}",
        resource="detection_rule",
        resource_id=str(rule.id),
        changes=changes,
    )
