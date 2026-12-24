"""Per-tenant residency holds the agents' model calls in region, on real Postgres.

The tenant's ``data_region`` and ``residency_enforced`` are read from the
``tenants`` table through the service's own pool, and every refusal is read
back from ``residency_violations``. Two paths are exercised: the resolver
that decides whether auto-triage and explain may call a model at all, and the
chokepoint every LangChain call passes through. The model object at the
chokepoint is a stand-in that records whether it was called; what is under
test is whether the call reaches it.

Set ``AISOC_TEST_POSTGRES_DSN`` to a migrated database.
"""

from __future__ import annotations

import json
import os
import uuid

import asyncpg
import pytest
import pytest_asyncio
from app.core.cost_telemetry import CostTracker
from app.investigator import ledger
from app.llm.contract import safe_ainvoke
from app.llm.factory import llm_override
from app.security import residency
from app.security.llm_resolver import resolve_llm_config
from langchain_core.messages import AIMessage, HumanMessage

pytestmark = [pytest.mark.asyncio, pytest.mark.touches_database]

US_BEDROCK = "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1"
EU_BEDROCK = "https://bedrock-runtime.eu-central-1.amazonaws.com/openai/v1"


class _Model:
    """Records whether a call got this far."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.model_name = "stand-in"
        self.calls = 0

    async def ainvoke(self, messages, **kwargs):  # noqa: ANN001, ANN003
        self.calls += 1
        return AIMessage(content="ok")


@pytest_asyncio.fixture
async def db(monkeypatch):
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    monkeypatch.setenv("DATABASE_URL", dsn)
    monkeypatch.delenv("AISOC_LLM_REGION", raising=False)
    monkeypatch.delenv("AISOC_AIRGAPPED", raising=False)
    monkeypatch.setattr(ledger, "_POOL", None)
    residency.clear_cache()
    conn = await asyncpg.connect(dsn, timeout=5, command_timeout=20)
    created: list[uuid.UUID] = []

    async def tenant(region: str | None, enforced: bool, *, endpoint: str | None = None) -> uuid.UUID:
        tid = uuid.uuid4()
        created.append(tid)
        await conn.execute(
            "INSERT INTO tenants (id, name, slug, data_region, residency_enforced) VALUES ($1, 'residency', $2, $3, $4)",
            tid,
            "res-" + tid.hex,
            region,
            enforced,
        )
        if endpoint:
            await conn.execute("SELECT set_config('app.current_tenant_id', $1, false)", str(tid))
            await conn.execute(
                "INSERT INTO tenant_llm_credentials (tenant_id, provider, base_url, model, settings, enabled) "
                "VALUES ($1, 'custom', $2, 'stand-in', '{}'::jsonb, true)",
                tid,
                endpoint,
            )
            await conn.execute("SELECT set_config('app.current_tenant_id', '', false)")
        return tid

    async def violations(tid: uuid.UUID) -> list[dict]:
        await conn.execute("SELECT set_config('app.current_tenant_id', $1, false)", str(tid))
        rows = await conn.fetch(
            "SELECT expected_region, actual_region, operation, detail FROM residency_violations WHERE tenant_id = $1", tid
        )
        await conn.execute("SELECT set_config('app.current_tenant_id', '', false)")
        return [dict(r) | {"detail": json.loads(r["detail"]) if isinstance(r["detail"], str) else r["detail"]} for r in rows]

    try:
        yield tenant, violations
    finally:
        pool = ledger._POOL
        if pool is not None:
            await pool.close()
        await conn.close()


async def test_the_resolver_refuses_an_out_of_region_endpoint_and_counts_it(db) -> None:
    tenant, violations = db
    tid = await tenant("eu", True, endpoint=US_BEDROCK)
    cfg = await resolve_llm_config(str(tid))
    assert cfg.allowed is False
    assert "us-east-1" in cfg.reason and "eu" in cfg.reason
    (v,) = await violations(tid)
    assert (v["expected_region"], v["actual_region"], v["operation"]) == ("eu", "us-east-1", "model call")

    in_region = await tenant("eu", True, endpoint=EU_BEDROCK)
    cfg = await resolve_llm_config(str(in_region))
    assert cfg.allowed is True and cfg.data_region == "eu-central-1"
    assert await violations(in_region) == []

    off = await tenant("eu", False, endpoint=US_BEDROCK)
    assert (await resolve_llm_config(str(off))).allowed is True, "not enforced: nothing changes"
    assert await violations(off) == []


async def test_the_chokepoint_stops_the_call_before_it_leaves(db) -> None:
    tenant, violations = db
    tid = await tenant("eu", True)
    messages = [HumanMessage(content="summarise this alert")]

    out_of_region = _Model(US_BEDROCK)
    async with CostTracker(run_id=str(uuid.uuid4()), tenant_id=str(tid), persist=False):
        with llm_override(base_url=US_BEDROCK, api_key="k", model="stand-in"), pytest.raises(residency.ResidencyRefused):
            await safe_ainvoke(out_of_region, messages, cache_response=False)
    assert out_of_region.calls == 0, "refused before the model was called"

    declared = _Model(US_BEDROCK.replace("us-east-1", "eu-west-1"))
    async with CostTracker(run_id=str(uuid.uuid4()), tenant_id=str(tid), persist=False):
        with llm_override(base_url=declared.base_url, api_key="k", model="stand-in", data_region="eu-west-1"):
            await safe_ainvoke(declared, messages, cache_response=False)
    assert declared.calls == 1

    # The deployment's own model, with no region declared, is unknown: refused.
    own = _Model("http://litellm:4000/v1")
    async with CostTracker(run_id=str(uuid.uuid4()), tenant_id=str(tid), persist=False):
        with pytest.raises(residency.ResidencyRefused):
            await safe_ainvoke(own, messages, cache_response=False)
    assert own.calls == 0
    assert [v["actual_region"] for v in await violations(tid)] == ["us-east-1", "(unknown)"]


async def test_the_operator_declares_where_the_deployment_model_runs(db, monkeypatch) -> None:
    tenant, _violations = db
    tid = await tenant("eu", True)
    monkeypatch.setenv("AISOC_LLM_REGION", "eu-west-1")
    own = _Model("http://litellm:4000/v1")
    async with CostTracker(run_id=str(uuid.uuid4()), tenant_id=str(tid), persist=False):
        await safe_ainvoke(own, [HumanMessage(content="hello")], cache_response=False)
    assert own.calls == 1

    # A call made for no tenant carries no tenant's data, and is not gated.
    monkeypatch.delenv("AISOC_LLM_REGION")
    free = _Model("http://litellm:4000/v1")
    await safe_ainvoke(free, [HumanMessage(content="hello")], cache_response=False)
    assert free.calls == 1
