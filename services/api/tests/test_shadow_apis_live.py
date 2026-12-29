"""Shadow API discovery against a real lake and a real inventory.

Seeds request URLs into ClickHouse and an API inventory, an agentic actor's
alert and two other tenants into PostgreSQL, then reads discovery and edits
the inventory through the shipped app.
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

REQUIRED = os.environ.get("SHADOW_API_LIVE_REQUIRED", "").lower() not in ("", "0", "false")
AGENT = "203.0.113.9"


def _skip(reason: str) -> None:
    if REQUIRED:
        pytest.fail(reason)
    pytest.skip(reason)


def _clickhouse():  # noqa: ANN202 - a clickhouse_driver Client
    host = os.environ.get("CLICKHOUSE_HOST", "")
    if not host:
        _skip("requires ClickHouse with the lake schema (CLICKHOUSE_HOST)")
    from clickhouse_driver import Client

    client = Client(
        host=host,
        port=int(os.environ.get("CLICKHOUSE_PORT", "9000")),
        user=os.environ.get("CLICKHOUSE_USER", "default"),
        password=os.environ.get("CLICKHOUSE_PASSWORD", ""),
        database=os.environ.get("CLICKHOUSE_DATABASE", "aisoc"),
    )
    try:
        client.execute("SELECT 1")
    except Exception as exc:  # noqa: BLE001
        _skip(f"ClickHouse did not answer: {type(exc).__name__}")
    return client


@pytest_asyncio.fixture
async def world():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        _skip("requires live PostgreSQL with the API migration chain")
    ch = _clickhouse()
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        await seed.dispose()
        _skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other, quiet = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    users: dict[uuid.UUID, uuid.UUID] = {}
    now = datetime.now(UTC)
    async with seed.begin() as conn:
        for t in (tenant, other, quiet):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'shadow', :s)"), {"id": t, "s": "sh-" + t.hex})
            users[t] = uuid.uuid4()
            await conn.execute(
                text(
                    "INSERT INTO users (id, tenant_id, email, username, hashed_password, role, is_active) "
                    "VALUES (:id, :t, :e, :e, :pw, 'admin', true)"
                ),
                {"id": users[t], "t": t, "e": f"sh-{users[t].hex[:8]}@example.test", "pw": "x" * 60},
            )
        await conn.execute(
            text(
                "INSERT INTO api_inventory (tenant_id, host, path_template, source) "
                "VALUES (:t, 'shop.example.com', '/api/v2/orders/{id}', 'declared')"
            ),
            {"t": tenant},
        )
        actor = {"actor_key": "fp:shadow-test", "mode": "agentic", "addresses": [AGENT], "score": 0.9}
        await conn.execute(
            text(
                "INSERT INTO alerts (id, tenant_id, title, severity, rule_id, enrichment_data, created_at) "
                "VALUES (:id, :t, 'agentic tempo', 'high', 'agentic-tempo', CAST(:e AS jsonb), :c)"
            ),
            {"id": uuid.uuid4(), "t": tenant, "e": json.dumps({"agentic_actor": actor}), "c": now - timedelta(hours=1)},
        )

    def event(t: uuid.UUID, url: str, ip: str, *, age_hours: float = 1, outcome: str = "success") -> dict:
        return {
            "tenant_id": t,
            "event_time": now - timedelta(hours=age_hours),
            "url": url,
            "source_ip": "::ffff:" + ip,
            "outcome": outcome,
            "class_uid": 4002,
        }

    rows = [
        *(event(tenant, f"https://shop.example.com/api/v2/orders/{n}", "198.51.100.1") for n in (17, 18, 19)),
        event(tenant, "https://shop.example.com/api/v1/orders/17?x=1", AGENT),
        event(tenant, "https://shop.example.com/api/v1/orders/18", AGENT, outcome="failure"),
        event(tenant, "https://shop.example.com/.env", "198.51.100.2", outcome="failure"),
        event(tenant, "https://shop.example.com/about", "198.51.100.3"),
        event(tenant, "https://shop.example.com/api/v0/legacy", "198.51.100.4", age_hours=24 * 20),
        event(other, "https://other.example.com/api/internal/users", "198.51.100.5"),
    ]
    ch.execute("INSERT INTO aisoc.raw_events (tenant_id, event_time, url, source_ip, outcome, class_uid) VALUES", rows)

    def as_user(t: uuid.UUID, perms: frozenset[str] = frozenset({"alerts:read", "settings:write"})) -> None:
        app.dependency_overrides[get_current_user] = lambda: CurrentUser(
            user_id=users[t], tenant_id=t, role="admin", email="s@example.test", resolved_permissions=perms
        )

    previous = app.dependency_overrides.get(get_current_user)
    as_user(tenant)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, as_user, {"tenant": tenant, "other": other, "quiet": quiet}
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        from app.db import clickhouse as ch_module

        await ch_module.close_clickhouse()
        for t in (tenant, other, quiet):
            ch.execute("ALTER TABLE aisoc.raw_events DELETE WHERE tenant_id = %(t)s", {"t": t})
        ch.disconnect()
        async with seed.begin() as conn:
            for table in ("api_inventory", "alerts"):
                await conn.execute(
                    text(f"DELETE FROM {table} WHERE tenant_id IN (:a, :b, :c)"),  # noqa: S608
                    {"a": tenant, "b": other, "c": quiet},
                )
        await seed.dispose()


async def test_undeclared_endpoints_are_found_and_agent_traffic_comes_first(world) -> None:
    client, _as_user, _ids = world
    body = (await client.get("/api/v1/agentic/shadow-apis")).json()
    assert body["status"] == "measured"
    order = [(e["path_template"], e["documented"]) for e in body["endpoints"]]
    assert order == [("/api/v1/orders/{id}", False), ("/.env", False), ("/api/v2/orders/{id}", True)]

    v1, env, v2 = body["endpoints"]
    assert (v1["hits"], v1["agent_hits"], v1["refused"], v1["distinct_paths"]) == (2, 2, 1, 2)
    assert v1["host"] == "shop.example.com"
    # What an edge rule can close: the literal prefix before the first variable segment.
    assert (v1["edge_prefix"], env["edge_prefix"]) == ("/api/v1/orders", "/.env")
    assert env["sensitive"] == "environment file" and env["agent_hits"] == 0
    assert (v2["hits"], v2["sources_at_least"]) == (3, 1)
    assert body["totals"] == {"api_endpoints": 3, "shadow": 2, "shadow_hit_by_agents": 1, "sensitive": 1}
    assert body["agentic_sources"] == 1 and body["inventory_size"] == 1


async def test_an_imported_openapi_document_documents_its_paths(world) -> None:
    client, _as_user, _ids = world
    spec = {"openapi": "3.0.0", "servers": [{"url": "https://shop.example.com/api/v1"}], "paths": {"/orders/{orderId}": {}}}
    imported = (await client.post("/api/v1/agentic/api-inventory/openapi", json={"spec": spec})).json()
    assert imported == {"endpoints": 1, "added": 1, "already_present": 0, "hosts": ["shop.example.com"]}
    again = (await client.post("/api/v1/agentic/api-inventory/openapi", json={"spec": spec})).json()
    assert again["added"] == 0 and again["already_present"] == 1

    body = (await client.get("/api/v1/agentic/shadow-apis")).json()
    v1 = next(e for e in body["endpoints"] if e["path_template"] == "/api/v1/orders/{id}")
    assert v1["documented"] is True
    assert body["totals"]["shadow"] == 1


async def test_the_inventory_is_edited_per_tenant_and_refuses_what_is_not_an_endpoint(world) -> None:
    client, as_user, ids = world
    bad = await client.post("/api/v1/agentic/api-inventory", json={"host": "not a host", "path_template": "/api/x"})
    assert bad.status_code == 422
    bad = await client.post("/api/v1/agentic/api-inventory", json={"host": "shop.example.com", "path_template": "api/x?y=1"})
    assert bad.status_code == 422
    bad = await client.post("/api/v1/agentic/api-inventory/openapi", json={"spec": {"paths": {"/a": {}}}})
    assert bad.status_code == 422 and "host" in bad.json()["detail"]

    made = (
        await client.post("/api/v1/agentic/api-inventory", json={"host": "https://Shop.Example.com", "path_template": "/.env", "note": "n"})
    ).json()
    assert made["host"] == "shop.example.com" and made["added"] is True
    listed = (await client.get("/api/v1/agentic/api-inventory")).json()["endpoints"]
    assert {(e["host"], e["path_template"], e["source"]) for e in listed} == {
        ("shop.example.com", "/api/v2/orders/{id}", "declared"),
        ("shop.example.com", "/.env", "declared"),
    }

    as_user(ids["other"])
    gone = await client.delete(f"/api/v1/agentic/api-inventory/{made['id']}")
    assert gone.status_code == 404
    assert (await client.get("/api/v1/agentic/api-inventory")).json()["endpoints"] == []
    as_user(ids["tenant"])
    gone = await client.delete(f"/api/v1/agentic/api-inventory/{made['id']}")
    assert gone.status_code == 204
    gone = await client.delete(f"/api/v1/agentic/api-inventory/{made['id']}")
    assert gone.status_code == 404

    as_user(ids["tenant"], frozenset({"alerts:read"}))
    refused = await client.post("/api/v1/agentic/api-inventory", json={"host": "shop.example.com", "path_template": "/x"})
    assert refused.status_code == 403


async def test_another_tenant_sees_only_its_own_traffic(world) -> None:
    client, as_user, ids = world
    as_user(ids["other"])
    body = (await client.get("/api/v1/agentic/shadow-apis")).json()
    assert [(e["host"], e["path_template"]) for e in body["endpoints"]] == [("other.example.com", "/api/internal/users")]
    assert body["agentic_sources"] == 0


async def test_no_urls_and_no_lake_are_not_measured_never_empty(world, monkeypatch) -> None:
    client, as_user, ids = world
    as_user(ids["quiet"])
    body = (await client.get("/api/v1/agentic/shadow-apis")).json()
    assert body["status"] == "not_measured" and body["totals"] is None
    assert "connector that reports the URL" in body["reason"]

    from app.db.clickhouse import LakeQueryNotConfiguredError
    from app.services import shadow_apis

    async def down(*_a, **_k):  # noqa: ANN202
        raise LakeQueryNotConfiguredError("CLICKHOUSE_HOST is not configured")

    as_user(ids["tenant"])
    monkeypatch.setattr(shadow_apis, "execute_lake_query", down)
    body = (await client.get("/api/v1/agentic/shadow-apis")).json()
    assert body["status"] == "not_measured"
    assert "could not be read" in body["reason"] and body["endpoints"] == []
