"""Per-tenant data residency, enforced where data leaves for a region.

A tenant declares ``data_region`` (a cloud region or a geography) and may set
``residency_enforced``. When it is on, every place that sends the tenant's
data somewhere asks :func:`enforce` first:

* model calls: the endpoint the tenant's BYOK credential or the deployment's
  own model resolves to (``app.services.llm_resolver``, and the same check in
  the agents service at its model-call chokepoint);
* BYOK credentials: one whose endpoint is out of region is refused on save;
* exports: the archive bucket and portability exports name a bucket region.

Storage itself is where the deployment runs (``AISOC_DATA_REGION``), which a
tenant cannot move; turning enforcement on is refused when that region does
not satisfy the tenant's, so the setting can never claim more than holds.

The decision is :func:`app.services.governance.residency_decision`. Every
refusal is written to ``residency_violations`` in its own transaction, so it
is counted even when the request that caused it fails.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.airgap import AirgapViolation
from app.core.config import settings
from app.db.database import AsyncSessionLocal
from app.db.rls import set_rls_context
from app.services.governance import ResidencyDecision, residency_decision
from app.services.residency_regions import endpoint_region, normalise

logger = logging.getLogger(__name__)

_POLICY_SQL = text("SELECT data_region, residency_enforced FROM tenants WHERE id = :t")
_INSERT_VIOLATION_SQL = text(
    "INSERT INTO residency_violations (tenant_id, expected_region, actual_region, operation, detail) "
    "VALUES (:t, :expected, :actual, :operation, CAST(:detail AS jsonb))"
)


@dataclass(frozen=True)
class TenantResidency:
    data_region: str | None
    enforced: bool


async def tenant_policy(db: AsyncSession, tenant_id: uuid.UUID) -> TenantResidency:
    row = (await db.execute(_POLICY_SQL, {"t": tenant_id})).first()
    if row is None:
        return TenantResidency(None, False)
    region = row.data_region if isinstance(row.data_region, str) else None
    # Only a real boolean true enforces: anything else read back is not a setting.
    return TenantResidency(normalise(region) or None, row.residency_enforced is True)


def deployment_data_region() -> str | None:
    return normalise(settings.AISOC_DATA_REGION) or None


def deployment_llm_region() -> str | None:
    return normalise(settings.AISOC_LLM_REGION) or None


def model_endpoint_region(*, from_tenant: bool, provider: str | None, base_url: str | None, cred_settings: dict | None) -> str | None:
    """Where a model call goes: the tenant's endpoint, or the deployment's own."""
    if from_tenant:
        return endpoint_region(provider, base_url, cred_settings)
    return deployment_llm_region() or endpoint_region(None, base_url, None)


async def record_violation(
    tenant_id: uuid.UUID, *, expected: str | None, actual: str | None, operation: str, detail: dict[str, Any] | None = None
) -> None:
    """Write the refusal in its own transaction, so it survives the request failing."""
    import json

    try:
        async with AsyncSessionLocal() as session:
            await set_rls_context(session, tenant_id)
            await session.execute(
                _INSERT_VIOLATION_SQL,
                {
                    "t": tenant_id,
                    "expected": expected or "(none declared)",
                    "actual": actual or "(unknown)",
                    "operation": operation,
                    "detail": json.dumps(detail or {}, default=str),
                },
            )
            await session.commit()
    except Exception as exc:  # noqa: BLE001 - the refusal stands even if counting it failed
        logger.error("residency.violation_not_recorded tenant=%s error=%s", tenant_id, type(exc).__name__)


async def enforce(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    *,
    target_region: str | None,
    operation: str,
    detail: dict[str, Any] | None = None,
) -> ResidencyDecision:
    """Decide, and count a refusal."""
    policy = await tenant_policy(db, tenant_id)
    decision = residency_decision(
        tenant_region=policy.data_region, target_region=target_region, enforced=policy.enforced, operation=operation
    )
    if decision.record_violation:
        await record_violation(tenant_id, expected=policy.data_region, actual=target_region, operation=operation, detail=detail)
    return decision


class ResidencyViolation(AirgapViolation):
    """A model call or export refused because it would leave the tenant's region.

    A subclass of :class:`AirgapViolation` on purpose: both are egress refused
    by policy before the request is made, and every caller that already falls
    back to its deterministic path on an air-gap refusal does the same here.
    """


async def check_model_call(
    tenant_id: uuid.UUID,
    *,
    url: str,
    from_tenant: bool = False,
    provider: str | None = None,
    cred_settings: dict | None = None,
) -> None:
    """Raise :class:`ResidencyViolation` if this model call would leave the region."""
    target = model_endpoint_region(from_tenant=from_tenant, provider=provider, base_url=url, cred_settings=cred_settings)
    async with AsyncSessionLocal() as session:
        await set_rls_context(session, tenant_id)
        decision = await enforce(session, tenant_id, target_region=target, operation="model call", detail={"url": url})
    if not decision.allowed:
        raise ResidencyViolation(decision.reason)


__all__ = [
    "ResidencyViolation",
    "check_model_call",
    "TenantResidency",
    "deployment_data_region",
    "deployment_llm_region",
    "enforce",
    "model_endpoint_region",
    "record_violation",
    "tenant_policy",
]
