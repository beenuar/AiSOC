"""AiSOC's own agents in the AI estate, through the shipped app and real PostgreSQL.

The rows seeded here are the ones fusion writes for a self-observation event:
an AI asset whose external id is ``aisoc-agents/<agent>`` (asserted on the
fusion side by ``services/fusion/tests/test_agent_self_observation_rules.py``)
and alerts carrying the self-observation connector id. Read back under the
tenant's own RLS session; a second tenant's rows and a customer agent's rows
must not appear.
"""

from __future__ import annotations

import os
import re
import uuid
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio
REPO = Path(__file__).resolve().parents[3]


@pytest_asyncio.fixture
async def api():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the self-observation view proof requires live PostgreSQL")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await seed.dispose()
        if required:
            pytest.fail(f"database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other, uid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    perms = {"ai_estate:read"}

    def _user() -> CurrentUser:
        return CurrentUser(
            user_id=uid, tenant_id=tenant, role="admin", email=f"t-{tenant.hex}@example.test", resolved_permissions=frozenset(perms)
        )

    async with seed.begin() as conn:
        for t in (tenant, other):
            await conn.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'self obs', :slug)"), {"id": t, "slug": "so-" + t.hex}
            )
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": uid, "t": tenant, "e": f"t-{tenant.hex}@example.test"},
        )
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, perms, seed, tenant, other
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        await seed.dispose()


def _agents_connector_id() -> str:
    """CONNECTOR_ID as the agents service defines it, read from its source."""
    source = (REPO / "services/agents/app/core/self_observation.py").read_text()
    match = re.search(r'^CONNECTOR_ID = str\(uuid\.uuid5\(uuid\.NAMESPACE_URL, "([^"]+)"\)\)$', source, re.MULTILINE)
    assert match, "CONNECTOR_ID not found in the agents service"
    return str(uuid.uuid5(uuid.NAMESPACE_URL, match.group(1)))


async def _asset(seed, tenant, external_id: str, attributes: str = "{}") -> None:
    async with seed.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO aisoc_ai_assets (tenant_id, kind, external_id, display_name, discovery_source, attributes)"
                " VALUES (:t, 'ai_app', :x, :x, 'ai_runtime', CAST(:a AS jsonb))"
            ),
            {"t": tenant, "x": external_id, "a": attributes},
        )


async def _alert(seed, tenant, connector_id, rule: str, status: str = "new") -> None:
    async with seed.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO alerts (tenant_id, title, severity, status, connector_id, connector_type, rule_id, rule_name)"
                " VALUES (:t, :title, 'high', :s, :c, 'ai_runtime', :r, :n)"
            ),
            {"t": tenant, "title": f"{rule} on an AiSOC agent", "s": status, "c": connector_id, "r": rule, "n": f"name of {rule}"},
        )


async def test_the_connector_id_matches_the_one_the_agents_send() -> None:
    from app.api.v1.endpoints.aisoc_agents_observed import SELF_OBSERVATION_CONNECTOR_ID

    assert str(SELF_OBSERVATION_CONNECTOR_ID) == _agents_connector_id()


async def test_nothing_seen_says_so(api) -> None:
    client, _perms, _seed, _tenant, _other = api
    body = (await client.get("/api/v1/ai-security/aisoc-agents")).json()
    assert body == {"connectorId": _agents_connector_id(), "seen": False, "agents": [], "rules": [], "recentAlerts": []}


async def test_own_agents_and_their_alerts_only(api) -> None:
    client, perms, seed, tenant, other = api
    cid = _agents_connector_id()
    await _asset(seed, tenant, "aisoc-agents/triage", '{"models": ["gpt-4o"], "tools": ["extract_iocs", "chat"]}')
    await _asset(seed, tenant, "aisoc-agents/investigation")
    await _asset(seed, tenant, "customer-support-bot")  # a customer's own agent
    await _asset(seed, other, "aisoc-agents/copilot")  # another tenant's
    await _alert(seed, tenant, cid, "det-application-086")
    await _alert(seed, tenant, cid, "det-application-086", status="closed")
    await _alert(seed, tenant, cid, "det-application-085")
    await _alert(seed, tenant, uuid.uuid4(), "det-application-085")  # a customer connector
    await _alert(seed, other, cid, "det-application-085")

    body = (await client.get("/api/v1/ai-security/aisoc-agents")).json()
    assert body["seen"] is True
    assert sorted(a["agent"] for a in body["agents"]) == ["investigation", "triage"]
    triage = next(a for a in body["agents"] if a["agent"] == "triage")
    assert triage["models"] == ["gpt-4o"] and triage["tools"] == ["chat", "extract_iocs"]
    assert {(r["ruleId"], r["open"], r["total"]) for r in body["rules"]} == {("det-application-086", 1, 2), ("det-application-085", 1, 1)}
    assert len(body["recentAlerts"]) == 3

    perms.clear()
    assert (await client.get("/api/v1/ai-security/aisoc-agents")).status_code == 403


async def test_asset_sanctions_preserve_three_distinct_decisions_without_notes(api) -> None:
    client, perms, seed, tenant, _other = api
    perms.add("ai_estate:write")
    await _asset(seed, tenant, "aisoc-agents/triage", '{"models": ["sample"]}')
    asset_id = (await client.get("/api/v1/ai-assets")).json()["items"][0]["id"]
    client.headers["X-Request-ID"] = "review-observed-agent"
    path = f"/api/v1/ai-assets/{asset_id}/sanction"
    for decision in (True, False, None):
        response = await client.post(path, json={"sanctioned": decision, "note": "operator note"})
        assert response.status_code == 200, response.text
        assert response.json()["sanctioned"] is decision
        assert response.json()["attributes"]["models"] == ["sample"]
    async with seed.connect() as conn:
        rows = (
            await conn.execute(
                text(
                    "SELECT actor_id, resource_id, changes, metadata FROM audit_log WHERE tenant_id = :t "
                    "AND action = 'ai_asset:sanctioned' ORDER BY chain_index"
                ),
                {"t": tenant},
            )
        ).all()
        reviewer = await conn.scalar(text("SELECT id FROM users WHERE tenant_id = :t"), {"t": tenant})
    assert [row.changes for row in rows] == [
        {"previous": None, "sanctioned": True},
        {"previous": True, "sanctioned": False},
        {"previous": False, "sanctioned": None},
    ]
    for row in rows:
        assert (row.actor_id, row.resource_id) == (reviewer, asset_id)
        assert row.metadata["request_id"] == "review-observed-agent"
