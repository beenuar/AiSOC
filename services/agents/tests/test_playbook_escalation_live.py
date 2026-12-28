"""Containment approvals pause with the tenant's timing and escalate once (live Postgres).

The shipped ``agentic-intrusion-containment-v1`` playbook runs live through
the real engine up to its approval, and the pause it writes is read back from
``aisoc_playbook_pauses``: the deadline and the escalation time are the ones
the tenant's policy set, not defaults. Then the sweeper's escalation pass runs
against the real table in two tenants:

* an approval past its escalation time is sent to the API once, under its own
  tenant, and a second pass sends nothing;
* one not yet due, one already answered, and one with no escalation are left
  alone;
* a push the API refused is released and retried on the next pass; one the
  API answers 409 (decided meanwhile) is not.

The API is served by a transport that records each request, because what is
under test here is which approvals are claimed and what is sent for them.
``services/api/tests/test_agentic_containment_live.py`` drives the API side.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncpg
import httpx
import pytest
from app.playbook import engine
from app.playbook import pause as playbook_pause
from app.playbook.alert_trigger import alert_context
from app.playbook.store import PlaybookStore

pytestmark = [pytest.mark.asyncio, pytest.mark.integration]

PLAYBOOK = "agentic-intrusion-containment-v1"
_RealClient = httpx.AsyncClient


def _dsn() -> str:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    return dsn.replace("postgresql+asyncpg://", "postgresql://")


@pytest.fixture
async def db(monkeypatch):  # noqa: ANN001, ANN201
    pool = await asyncpg.create_pool(_dsn(), min_size=1, max_size=2)
    tenants = [str(uuid.uuid4()), str(uuid.uuid4())]
    async with pool.acquire() as conn:
        for tid in tenants:
            await conn.execute("INSERT INTO tenants(id,name,slug) VALUES($1::uuid,'Escalation',$2)", tid, "esc-" + tid[:12])

    async def _pool() -> Any:
        return pool

    monkeypatch.setattr(playbook_pause, "_pool", _pool)
    try:
        yield pool, tenants
    finally:
        async with pool.acquire() as conn:
            await conn.execute("DELETE FROM aisoc_playbook_pauses WHERE tenant_id = ANY($1::uuid[])", tenants)
            await conn.execute("DELETE FROM tenants WHERE id = ANY($1::uuid[])", tenants)
        await pool.close()


@pytest.fixture
def api(monkeypatch):  # noqa: ANN001, ANN201
    state: dict[str, Any] = {"requests": [], "escalate_status": {}}

    def handler(request: httpx.Request) -> httpx.Response:
        state["requests"].append(request)
        path = request.url.path
        if path == "/api/v1/approvals" and request.method == "POST":
            return httpx.Response(201, json={"id": str(uuid.uuid4())})
        if path.endswith("/escalate"):
            approval_id = path.split("/")[-2]
            return httpx.Response(state["escalate_status"].get(approval_id, 200), json={"id": approval_id})
        return httpx.Response(200, json={})

    def _client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(handler)
        return _RealClient(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _client)
    monkeypatch.setenv("AISOC_API_SERVICE_TOKEN", "svc-token")
    monkeypatch.setenv("AISOC_API_URL", "http://api.test")
    return state


def _escalations(state: dict[str, Any]) -> list[tuple[str, str]]:
    return [(r.url.path.split("/")[-2], r.headers["x-aisoc-tenant-id"]) for r in state["requests"] if r.url.path.endswith("/escalate")]


async def _pause(tenant: str, *, escalate_at: datetime | None, status: str = "waiting") -> str:
    approval_id = str(uuid.uuid4())
    pause = await playbook_pause.suspend(
        tenant_id=tenant,
        run_id=str(uuid.uuid4()),
        playbook_id=PLAYBOOK,
        playbook_name="Agentic Intrusion Containment",
        step_index=0,
        step_id="approve_containment",
        run_context={"tenant_id": tenant},
        step_results=[],
        approval_id=approval_id,
        ttl_hours=1,
        escalate_at=escalate_at,
    )
    assert pause is not None
    if status != "waiting":
        assert await playbook_pause.resolve(pause_id=pause.id, tenant_id=tenant, status=status, resolution="test")
    return approval_id


async def test_the_shipped_playbook_pauses_with_the_policys_timing(db, api) -> None:  # noqa: ANN001
    pool, (tenant, _) = db
    shipped = PlaybookStore.default()
    shipped.seed_defaults()
    playbook = next(pb for pb in shipped.list(tenant_id=tenant) if pb.id == PLAYBOOK)

    class _State:
        tenant_id = tenant
        incident_id = "a-1"
        raw_alert = {"severity": "critical", "tags": ["agentic"], "rule_id": "agentic-web-shell-chain", "hostname": "web-01"}
        verdict = "true_positive"
        confidence = 0.9

    context = {
        **alert_context(_State()),
        "containment": {
            "scenario": "web_shell_chain",
            "mode": "live",
            "actions": ["isolate_host"],
            "require_approval": True,
            "approval": {"expires_hours": 0.25, "escalate_after_minutes": 5},
        },
    }
    started = datetime.now(UTC)
    run = await engine.PlaybookEngine().run(playbook, context, dry_run=False)
    assert run.status == engine.RunStatus.PAUSED
    # Paused before any action: nothing was dispatched.
    assert [r["step_id"] for r in run.step_results] == ["approve_containment"]

    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            "SELECT expires_at, escalate_at, escalated_at, kind FROM aisoc_playbook_pauses WHERE run_id = $1", run.run_id
        )
    assert row["kind"] == "approval" and row["escalated_at"] is None
    assert timedelta(minutes=14) < row["expires_at"] - started <= timedelta(minutes=15, seconds=5)
    assert timedelta(minutes=4) < row["escalate_at"] - started <= timedelta(minutes=5, seconds=5)


async def test_due_approvals_escalate_once_under_their_own_tenant(db, api) -> None:  # noqa: ANN001
    _, (tenant, other) = db
    past = datetime.now(UTC) - timedelta(minutes=1)
    due_a = await _pause(tenant, escalate_at=past)
    due_b = await _pause(other, escalate_at=past)
    await _pause(tenant, escalate_at=datetime.now(UTC) + timedelta(minutes=10))
    await _pause(tenant, escalate_at=past, status="resumed")
    await _pause(tenant, escalate_at=None)

    done = await engine.escalate_due_approvals()
    assert sorted(done) == sorted([due_a, due_b])
    assert sorted(_escalations(api)) == sorted([(due_a, tenant), (due_b, other)])

    api["requests"].clear()
    assert await engine.escalate_due_approvals() == []
    assert _escalations(api) == []


async def test_a_refused_push_is_retried_and_a_decided_one_is_not(db, api) -> None:  # noqa: ANN001
    _, (tenant, _) = db
    past = datetime.now(UTC) - timedelta(minutes=1)
    refused = await _pause(tenant, escalate_at=past)
    decided = await _pause(tenant, escalate_at=past)
    api["escalate_status"] = {refused: 503, decided: 409}

    assert await engine.escalate_due_approvals() == [decided]

    api["requests"].clear()
    api["escalate_status"] = {}
    assert await engine.escalate_due_approvals() == [refused]
    assert _escalations(api) == [(refused, tenant)]
