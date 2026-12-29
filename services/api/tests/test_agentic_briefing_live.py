"""The executive briefing on AI attack agents, from real rows on PostgreSQL.

One tenant's week: two AI agents (one contained five minutes after it acted,
one nobody contained, in a scenario whose containment is off), one automated
source, an AI tool nobody has reviewed, and a triage verdict quarantined for
prompt infection. Another tenant's agent must never be counted. Nothing is
scored for exposure, so that section must say "not measured" rather than zero.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")


def _actor(key: str, *, mode: str, addresses: list[str]) -> dict:
    agentic = mode == "agentic"
    return {
        "actor_key": key,
        "key_kind": "ip",
        "mode": mode,
        "score": 2.4 if agentic else 0.4,
        "threshold": 2.0,
        "signals": [{"kind": "blocked_then_mutated", "label": "x", "detail": "retried", "weight": 2.4}]
        if agentic
        else [{"kind": "machine_rate", "label": "x", "detail": "fast", "weight": 0.4}],
        "addresses": addresses,
        "requests_in_window": 300,
    }


@pytest_asyncio.fixture
async def world():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("the briefing proof requires live PostgreSQL")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    owner = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with owner.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        await owner.dispose()
        if REQUIRED:
            pytest.fail(f"database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other = uuid.uuid4(), uuid.uuid4()
    now = datetime.now(UTC)
    contained_alert = uuid.uuid4()
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'br', :s)"), {"id": t, "s": "br-" + t.hex})

        async def alert(t: uuid.UUID, actor: dict, rule: str, stage: str, minutes_ago: int, *, aid: uuid.UUID | None = None) -> None:
            at = now - timedelta(minutes=minutes_ago)
            await conn.execute(
                text(
                    "INSERT INTO alerts (id, tenant_id, title, severity, rule_id, chain_id, chain_stage, enrichment_data, "
                    "event_time, first_seen, last_seen, created_at) "
                    "VALUES (:id, :t, :title, 'high', :rule, :chain, :stage, CAST(:e AS jsonb), :at, :at, :at, :at)"
                ),
                {
                    "id": aid or uuid.uuid4(),
                    "t": t,
                    "title": f"{actor['actor_key']} {stage}",
                    "rule": rule,
                    "chain": f"chain-{actor['actor_key']}",
                    "stage": stage,
                    "e": json.dumps({"agentic_actor": actor}),
                    "at": at,
                },
            )

        loose = _actor("ip:203.0.113.10", mode="agentic", addresses=["203.0.113.10"])
        caught = _actor("ip:203.0.113.20", mode="agentic", addresses=["203.0.113.20"])
        scanner = _actor("ip:192.0.2.30", mode="automated", addresses=["192.0.2.30"])
        await alert(tenant, loose, "agentic-tempo", "reconnaissance", 300)
        await alert(tenant, loose, "agentic-tempo", "initial-access", 290)
        await alert(tenant, caught, "agentic-web-shell-chain", "execution", 200, aid=contained_alert)
        await alert(tenant, scanner, "agentic-tempo", "reconnaissance", 100)
        await alert(other, _actor("ip:198.51.100.40", mode="agentic", addresses=["198.51.100.40"]), "agentic-tempo", "impact", 50)

        await conn.execute(
            text(
                "INSERT INTO agentic_containment_records (tenant_id, alert_id, scenario, run_id, status, actions, contained, finished_at) "
                "VALUES (:t, :a, 'web_shell_chain', 'run-br-1', 'completed', CAST(:acts AS jsonb), true, :at)"
            ),
            {
                "t": tenant,
                "a": contained_alert,
                "acts": json.dumps([{"capability": "isolate_host", "target": "web-01", "status": "executed"}]),
                "at": now - timedelta(minutes=195),
            },
        )
        await conn.execute(
            text(
                "INSERT INTO aisoc_ai_assets (tenant_id, kind, external_id, discovery_source, display_name, risk_score, first_seen_at) "
                "VALUES (:t, 'coding_agent', 'agent-x', 'endpoint', 'Unreviewed coding agent', 70, :at)"
            ),
            {"t": tenant, "at": now - timedelta(days=1)},
        )
        await conn.execute(
            text(
                "INSERT INTO alerts (tenant_id, title, severity, tags, event_time, first_seen, last_seen) "
                "VALUES (:t, 'phish with instructions', 'medium', CAST(:tags AS jsonb), :at, :at, :at)"
            ),
            {"t": tenant, "tags": json.dumps(["prompt-infection"]), "at": now - timedelta(hours=3)},
        )

    def as_user(t: uuid.UUID) -> None:
        app.dependency_overrides[get_current_user] = lambda: CurrentUser(
            user_id=uuid.uuid4(), tenant_id=t, role="analyst", email="br@example.test", resolved_permissions=frozenset({"alerts:read"})
        )

    previous = app.dependency_overrides.get(get_current_user)
    as_user(tenant)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield {"client": client, "as_user": as_user, "tenant": tenant, "other": other, "owner": owner}
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with owner.begin() as conn:
            for table in ("agentic_containment_policies", "agentic_containment_records", "aisoc_ai_assets", "alerts"):
                await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id IN (:a, :b)"), {"a": tenant, "b": other})  # noqa: S608
        await owner.dispose()


async def _briefing(client: httpx.AsyncClient) -> dict:
    response = await client.get("/api/v1/agentic/briefing", params={"days": 7})
    assert response.status_code == 200, response.text
    return response.json()


async def test_the_week_in_numbers_from_real_rows(world) -> None:
    body = await _briefing(world["client"])
    agents = body["agents"]
    assert agents["ai_agents"] == 2, "the other tenant's agent is never counted"
    assert agents["automated"] == 1
    response = body["response"]
    assert response["ai_agents_contained"] == 1
    assert response["ai_agents_not_contained"] == 1
    assert response["median_time_to_contain_seconds"] == 300
    assert response["furthest_stage_uncontained"] == "initial-access"
    own = body["own_ai"]
    assert own["unreviewed_ai_assets"] == 1
    assert own["prompt_infections"] == 1


async def test_it_asks_leadership_for_decisions_the_facts_support(world) -> None:
    decisions = {d["kind"]: d for d in (await _briefing(world["client"]))["decisions"]}
    assert "turn_on_containment" in decisions
    assert "tempo_intrusion" in decisions["turn_on_containment"]["detail"] or "tempo" in decisions["turn_on_containment"]["title"].lower()
    assert decisions["review_ai_assets"]["count"] == 1
    assert decisions["prompt_infection"]["count"] == 1


async def test_no_containment_ask_where_containment_is_already_on(world) -> None:
    async with world["owner"].begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO agentic_containment_policies (tenant_id, scenario, mode, actions, require_approval, approval_minutes) "
                "VALUES (:t, 'tempo_intrusion', 'preview', ARRAY['block_ip'], true, 15)"
            ),
            {"t": world["tenant"]},
        )
    decisions = {d["kind"] for d in (await _briefing(world["client"]))["decisions"]}
    assert "turn_on_containment" not in decisions


async def test_what_was_not_measured_says_so(world) -> None:
    body = await _briefing(world["client"])
    assert body["exposure"]["measured"] is False
    assert "Not measured" in body["markdown"]
    assert body["headline"]
    assert body["markdown"].startswith("# ")
    readiness = body["readiness"]
    assert 0 <= readiness["score"] <= 100 and readiness["measured"] <= readiness["of"] == 7
    assert f"Readiness: {readiness['score']}/100" in body["markdown"]


async def test_another_tenant_sees_only_its_own_week(world) -> None:
    world["as_user"](world["other"])
    body = await _briefing(world["client"])
    assert body["agents"]["ai_agents"] == 1
    assert body["own_ai"]["unreviewed_ai_assets"] == 0
    assert body["response"]["median_time_to_contain_seconds"] is None
