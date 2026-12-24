"""Per-tenant data residency at the agents' model-call chokepoint.

The API decides and records refusals for its own calls
(``services/api/app/services/residency.py``); this is the same rule for the
agents service, which makes most model calls. Region rules come from
:mod:`app.llm.residency_regions`, a copy of the API's kept identical by
``scripts/sync_vendored_residency_regions.py``.

When a tenant enforces residency, a model call goes ahead only if the endpoint
it resolves to is known to be in the tenant's region: the region the tenant's
BYOK credential declares or is configured for, or for the deployment's own
model ``AISOC_LLM_REGION``. An endpoint whose region is unknown is refused.
Each refusal is written to ``residency_violations``.

The tenant's setting is read from Postgres and kept for a minute. If it has
never been readable (no database configured) the call is not blocked, and a
warning says so: this service cannot enforce a setting it cannot see. Once
read, a later database failure keeps the last answer rather than dropping it.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import dataclass

import structlog

from app.llm.residency_regions import endpoint_region, normalise, region_satisfies

logger = structlog.get_logger(__name__)

_TTL_SECONDS = 60.0


class ResidencyRefused(RuntimeError):
    """A model call refused because its endpoint is outside the tenant's region."""


@dataclass(frozen=True)
class _Policy:
    tenant_id: uuid.UUID
    data_region: str | None
    enforced: bool


_CACHE: dict[str, tuple[float, _Policy]] = {}


def clear_cache() -> None:
    _CACHE.clear()


def deployment_llm_region() -> str | None:
    return normalise(os.environ.get("AISOC_LLM_REGION")) or None


def target_region(*, base_url: str | None, from_tenant: bool, provider: str | None = None, settings: dict | None = None) -> str | None:
    """Where this call's prompt would be processed."""
    if from_tenant:
        return endpoint_region(provider, base_url, settings)
    return deployment_llm_region() or endpoint_region(None, base_url, None)


def decide(policy: _Policy, region: str | None) -> str | None:
    """The refusal reason, or ``None`` when the call may go ahead."""
    if not policy.enforced:
        return None
    if not policy.data_region:
        return "residency is enforced but the tenant declares no data_region"
    if not region:
        return f"model call declares no region, so it cannot be shown to respect {policy.data_region}"
    if not region_satisfies(policy.data_region, region):
        return f"model call targets {region} and this tenant's data must stay in {policy.data_region}"
    return None


async def _load(tenant_ref: str) -> _Policy | None:
    from app.investigator import ledger  # noqa: PLC0415 - optional dependency in slim builds

    pool = await ledger.get_pool()
    if pool is None:
        return None
    async with pool.acquire() as conn:
        try:
            tid = uuid.UUID(tenant_ref)
            row = await conn.fetchrow("SELECT id, data_region, residency_enforced FROM tenants WHERE id = $1", tid)
        except ValueError:
            row = await conn.fetchrow(
                "SELECT id, data_region, residency_enforced FROM tenants WHERE slug = $1 OR name = $1 LIMIT 1", tenant_ref
            )
    if row is None:
        return None
    return _Policy(row["id"], normalise(row["data_region"]) or None, bool(row["residency_enforced"]))


async def policy_for(tenant_ref: str) -> _Policy | None:
    now = time.monotonic()
    cached = _CACHE.get(tenant_ref)
    if cached and now - cached[0] < _TTL_SECONDS:
        return cached[1]
    try:
        policy = await _load(tenant_ref)
    except Exception as exc:  # noqa: BLE001 - keep the last answer rather than dropping it
        logger.warning("residency.policy_unreadable", tenant=tenant_ref, error=type(exc).__name__)
        return cached[1] if cached else None
    if policy is not None:
        _CACHE[tenant_ref] = (now, policy)
    return policy


async def _record(policy: _Policy, region: str | None, detail: dict) -> None:
    from app.investigator import ledger  # noqa: PLC0415

    try:
        pool = await ledger.get_pool()
        if pool is None:
            return
        async with pool.acquire() as conn, conn.transaction():
            await conn.execute("SELECT set_config('app.current_tenant_id', $1, true)", str(policy.tenant_id))
            await conn.execute(
                "INSERT INTO residency_violations (tenant_id, expected_region, actual_region, operation, detail) "
                "VALUES ($1, $2, $3, 'model call', $4::jsonb)",
                policy.tenant_id,
                policy.data_region or "(none declared)",
                region or "(unknown)",
                json.dumps(detail, default=str),
            )
    except Exception as exc:  # noqa: BLE001 - the refusal stands even if counting it failed
        logger.error("residency.violation_not_recorded", tenant=str(policy.tenant_id), error=type(exc).__name__)


async def refusal(
    tenant_ref: str | None,
    *,
    base_url: str | None,
    from_tenant: bool,
    provider: str | None = None,
    settings: dict | None = None,
) -> str | None:
    """The reason this model call is refused, recorded; ``None`` to go ahead."""
    if not tenant_ref or not tenant_ref.strip() or tenant_ref == "default":
        return None
    policy = await policy_for(tenant_ref)
    if policy is None:
        return None
    region = target_region(base_url=base_url, from_tenant=from_tenant, provider=provider, settings=settings)
    reason = decide(policy, region)
    if reason:
        await _record(policy, region, {"base_url": base_url})
    return reason


async def check_model_call(tenant_ref: str | None, **kwargs: object) -> None:
    """Raise :class:`ResidencyRefused` when :func:`refusal` gives a reason."""
    reason = await refusal(tenant_ref, **kwargs)  # type: ignore[arg-type]
    if reason:
        raise ResidencyRefused(reason)


__all__ = ["ResidencyRefused", "check_model_call", "clear_cache", "decide", "policy_for", "refusal", "target_region"]
