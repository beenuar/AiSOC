"""New agentic-framework intelligence selects a hunt campaign, once (live Postgres).

The selection SQL, the tenant predicate and the cursor are the parts that can
be wrong, so they run against a real database with migrations applied. The
campaign itself (a model with a budget) and the ledger write are replaced:
what is under test is what the scheduler chooses to hunt and why.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import asyncpg
import pytest
from app.hunt import hypothesis_scheduler as sched
from app.hunt.campaign import CampaignResult

pytestmark = [pytest.mark.asyncio, pytest.mark.integration]


def _dsn() -> str:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    return dsn.replace("postgresql+asyncpg://", "postgresql://")


async def _seed(tenant: str, other: str) -> None:
    conn = await asyncpg.connect(_dsn(), timeout=5)
    try:
        for tid in (tenant, other):
            await conn.execute("INSERT INTO tenants(id,name,slug) VALUES($1::uuid,'Intel hunts',$2)", tid, "ih-" + tid[:12])
            await conn.execute(
                "INSERT INTO hunt_campaign_policies(tenant_id,enabled,cadence_minutes,max_per_tick) VALUES($1::uuid,TRUE,60,2)",
                tid,
            )
    finally:
        await conn.close()


async def _ioc(tenant: str, value: str, *, tags: list[str] | None = None, family: str | None = None, ago: timedelta | None = None) -> None:
    conn = await asyncpg.connect(_dsn(), timeout=5)
    try:
        created = datetime.now(UTC) - (ago or timedelta(0))
        await conn.execute(
            "INSERT INTO threat_intel_iocs(tenant_id,ioc_type,value,source,tags,malware_family,confidence,created_at) "
            "VALUES($1::uuid,'ip',$2,'feed-test',$3,$4,70,$5)",
            tenant,
            value,
            tags or [],
            family,
            created,
        )
    finally:
        await conn.close()


async def _cleanup(tenants: list[str]) -> None:
    conn = await asyncpg.connect(_dsn(), timeout=5)
    try:
        for table in ("threat_intel_iocs", "hunt_campaign_policies"):
            await conn.execute(f"DELETE FROM {table} WHERE tenant_id = ANY($1::uuid[])", tenants)  # noqa: S608 - fixed names
        await conn.execute("DELETE FROM tenants WHERE id = ANY($1::uuid[])", tenants)
    finally:
        await conn.close()


async def _tick(monkeypatch: pytest.MonkeyPatch, tenant: str) -> list[dict[str, Any]]:
    """One real scheduler tick; returns what was launched for ``tenant``."""
    launched: list[dict[str, Any]] = []

    async def _campaign(hypothesis: str, **kwargs: Any) -> CampaignResult:
        if kwargs["tenant_id"] == tenant:
            launched.append({"hypothesis": hypothesis})
        return CampaignResult(hypothesis=hypothesis, outcome="no_finding")

    ledger = AsyncMock()
    monkeypatch.setattr(sched, "run_campaign", _campaign)
    monkeypatch.setattr(sched.ledger_module, "record_event", ledger)
    monkeypatch.setattr(sched, "make_chat_model", lambda *a, **k: object())
    monkeypatch.setenv("DATABASE_DSN", _dsn())
    # Only this test's tenants are due: every other row in the database was
    # run moments ago as far as this tick is concerned.
    conn = await asyncpg.connect(_dsn(), timeout=5)
    try:
        await conn.execute("UPDATE hunt_campaign_policies SET last_run_at = NULL WHERE tenant_id = $1::uuid", tenant)
    finally:
        await conn.close()
    summary = await sched.run_once()
    assert not [e for e in summary.errors if e.startswith(tenant)], summary.errors
    for call in ledger.await_args_list:
        if str(call.kwargs["tenant_id"]) == tenant:
            launched[-1]["reason"] = call.kwargs["payload"]["reason"]
            launched[-1]["source"] = call.kwargs["payload"]["source"]
    return launched


async def _cursor(tenant: str) -> Any:
    conn = await asyncpg.connect(_dsn(), timeout=5)
    try:
        return await conn.fetchval("SELECT intel_cursor FROM hunt_campaign_policies WHERE tenant_id = $1::uuid", tenant)
    finally:
        await conn.close()


@pytest.fixture
async def tenants():
    tenant, other = str(uuid.uuid4()), str(uuid.uuid4())
    _dsn()
    await _seed(tenant, other)
    try:
        yield tenant, other
    finally:
        await _cleanup([tenant, other])


async def test_new_agentic_framework_indicators_launch_one_campaign_with_its_reason(monkeypatch, tenants) -> None:
    tenant, _ = tenants
    await _ioc(tenant, "192.0.2.44", tags=[sched.AGENTIC_TAG])
    await _ioc(tenant, "198.51.100.7", family="ARTEX")
    await _ioc(tenant, "203.0.113.9")  # ordinary intel: not a reason to hunt agents

    launched = await _tick(monkeypatch, tenant)

    assert len(launched) == 1
    assert launched[0]["source"] == "new_agentic_intel"
    assert launched[0]["reason"].startswith("2 new indicator(s)")
    assert "ip:192.0.2.44" in launched[0]["hypothesis"] and "ip:198.51.100.7" in launched[0]["hypothesis"]
    assert "203.0.113.9" not in launched[0]["hypothesis"]
    assert "ARTEX" in launched[0]["hypothesis"]
    assert await _cursor(tenant) is not None


async def test_the_same_indicators_do_not_launch_a_second_campaign(monkeypatch, tenants) -> None:
    tenant, _ = tenants
    await _ioc(tenant, "192.0.2.44", tags=[sched.AGENTIC_TAG])
    assert len(await _tick(monkeypatch, tenant)) == 1
    assert await _tick(monkeypatch, tenant) == []
    # A new one does.
    await _ioc(tenant, "192.0.2.45", tags=[sched.AGENTIC_TAG])
    again = await _tick(monkeypatch, tenant)
    assert len(again) == 1 and again[0]["reason"].startswith("1 new indicator(s)")


async def test_another_tenants_intel_selects_nothing_here(monkeypatch, tenants) -> None:
    tenant, other = tenants
    await _ioc(other, "192.0.2.44", tags=[sched.AGENTIC_TAG])
    assert await _tick(monkeypatch, tenant) == []


async def test_turning_campaigns_on_does_not_hunt_all_of_history(monkeypatch, tenants) -> None:
    tenant, _ = tenants
    await _ioc(tenant, "192.0.2.44", tags=[sched.AGENTIC_TAG], ago=timedelta(days=30))
    assert await _tick(monkeypatch, tenant) == []


async def test_a_false_positive_or_retired_indicator_is_not_a_reason(monkeypatch, tenants) -> None:
    tenant, _ = tenants
    await _ioc(tenant, "192.0.2.44", tags=[sched.AGENTIC_TAG])
    conn = await asyncpg.connect(_dsn(), timeout=5)
    try:
        await conn.execute("UPDATE threat_intel_iocs SET false_positive = TRUE WHERE tenant_id = $1::uuid", tenant)
    finally:
        await conn.close()
    assert await _tick(monkeypatch, tenant) == []
