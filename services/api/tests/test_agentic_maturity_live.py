"""Readiness against AI attack agents, measured from what is configured and seen.

One tenant has a healthy edge connector and scored sources, live containment
that contained an agent in five minutes, three AI tools of which one nobody
reviewed, and one person who has practised in the lab. Another tenant has
nothing. Each dimension's level is checked against what was seeded, and an
empty AI inventory reads "not measured" and is left out of the score rather
than counted as zero.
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


@pytest_asyncio.fixture
async def world():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("the readiness proof requires live PostgreSQL")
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
    alert_id = uuid.uuid4()
    actor = {
        "actor_key": "ip:203.0.113.60",
        "key_kind": "ip",
        "mode": "agentic",
        "score": 2.4,
        "threshold": 2.0,
        "signals": [{"kind": "blocked_then_mutated", "detail": "retried", "weight": 2.4}],
        "addresses": ["203.0.113.60"],
        "requests_in_window": 300,
    }
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'mt', :s)"), {"id": t, "s": "mt-" + t.hex})
        await conn.execute(
            text(
                "INSERT INTO connectors (tenant_id, name, connector_type, is_enabled, health_status, last_sync) "
                "VALUES (:t, 'edge', 'cloudflare', true, 'healthy', :now)"
            ),
            {"t": tenant, "now": now},
        )
        await conn.execute(
            text(
                "INSERT INTO alerts (id, tenant_id, title, severity, rule_id, chain_stage, enrichment_data, "
                "event_time, first_seen, last_seen) "
                "VALUES (:id, :t, 'agent', 'high', 'agentic-tempo', 'initial-access', CAST(:e AS jsonb), :at, :at, :at)"
            ),
            {"id": alert_id, "t": tenant, "e": json.dumps({"agentic_actor": actor}), "at": now - timedelta(minutes=30)},
        )
        await conn.execute(
            text(
                "INSERT INTO agentic_containment_policies (tenant_id, scenario, mode, actions, require_approval, approval_minutes) "
                "VALUES (:t, 'tempo_intrusion', 'live', ARRAY['block_ip'], false, 15)"
            ),
            {"t": tenant},
        )
        await conn.execute(
            text(
                "INSERT INTO agentic_containment_records (tenant_id, alert_id, scenario, run_id, status, actions, contained, finished_at) "
                "VALUES (:t, :a, 'tempo_intrusion', 'run-mt', 'completed', CAST(:acts AS jsonb), true, :at)"
            ),
            {
                "t": tenant,
                "a": alert_id,
                "acts": json.dumps([{"capability": "block_ip", "target": "203.0.113.60", "status": "executed"}]),
                "at": now - timedelta(minutes=25),
            },
        )
        for i, sanctioned in enumerate((True, True, None)):
            await conn.execute(
                text(
                    "INSERT INTO aisoc_ai_assets (tenant_id, kind, external_id, discovery_source, display_name, sanctioned) "
                    "VALUES (:t, 'ai_app', :x, 'endpoint', :n, :s)"
                ),
                {"t": tenant, "x": f"app-{i}", "n": f"AI app {i}", "s": sanctioned},
            )
        await conn.execute(
            text("INSERT INTO agentic_lab_attempts (tenant_id, user_id, scenario_id, score) VALUES (:t, :u, 'too-little', 100)"),
            {"t": tenant, "u": uuid.uuid4()},
        )

    def as_user(t: uuid.UUID) -> None:
        app.dependency_overrides[get_current_user] = lambda: CurrentUser(
            user_id=uuid.uuid4(), tenant_id=t, role="analyst", email="mt@example.test", resolved_permissions=frozenset({"alerts:read"})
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
            for table in (
                "agentic_lab_attempts",
                "aisoc_ai_assets",
                "agentic_containment_records",
                "agentic_containment_policies",
                "alerts",
                "connectors",
            ):
                await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id IN (:a, :b)"), {"a": tenant, "b": other})  # noqa: S608
        await owner.dispose()


async def _maturity(client: httpx.AsyncClient) -> dict:
    response = await client.get("/api/v1/agentic/maturity")
    assert response.status_code == 200, response.text
    return response.json()


async def test_each_dimension_is_levelled_from_what_was_seeded(world) -> None:
    body = await _maturity(world["client"])
    levels = {d["key"]: d["level"] for d in body["dimensions"]}
    assert levels["see"] == 3, "a healthy edge connector and scored sources"
    assert levels["contain"] == 3, "live containment that contained within fifteen minutes"
    assert levels["govern_own_ai"] == 2, "one of three AI tools unreviewed"
    assert levels["practise"] == 1, "lab practice, no authorised test"
    for d in body["dimensions"]:
        assert d["evidence"], d["key"]
        assert d["level"] == 3 or d["next_step"], f"{d['key']} below the top says what to do next"


async def test_a_connector_that_stopped_syncing_is_not_seeing(world) -> None:
    async with world["owner"].begin() as conn:
        await conn.execute(
            text("UPDATE connectors SET last_sync = now() - interval '3 hours' WHERE tenant_id = :t"), {"t": world["tenant"]}
        )
    see = next(d for d in (await _maturity(world["client"]))["dimensions"] if d["key"] == "see")
    assert see["level"] == 1
    assert "not syncing" in see["next_step"]


async def test_the_score_is_over_what_was_measured(world) -> None:
    body = await _maturity(world["client"])
    measured = [d for d in body["dimensions"] if d["level"] is not None]
    assert body["measured"] == len(measured)
    assert body["score"] == round(100 * sum(d["level"] for d in measured) / (3 * len(measured)))
    assert body["stage"] in ("initial", "developing", "defined", "leading")


async def test_a_tenant_with_nothing_is_low_and_an_empty_inventory_is_not_measured(world) -> None:
    world["as_user"](world["other"])
    body = await _maturity(world["client"])
    levels = {d["key"]: d for d in body["dimensions"]}
    assert levels["see"]["level"] == 0
    assert levels["contain"]["level"] == 0
    assert levels["govern_own_ai"]["level"] is None
    assert "Not measured" in levels["govern_own_ai"]["evidence"][0]
    assert levels["practise"]["level"] == 0
    assert body["score"] < 50
