"""MCP gateway policies, through the shipped app and real PostgreSQL.

The gateway reads ``GET /api/v1/ai-security/mcp-gateway/policies/{agent}``;
the shape it parses is checked here against the SDK's own parser, loaded from
``packages/aisoc-ai-sdk``, so the two cannot drift apart.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio
REPO = Path(__file__).resolve().parents[3]
URL = "/api/v1/ai-security/mcp-gateway/policies"


@pytest_asyncio.fixture
async def api():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the MCP gateway policy proof requires live PostgreSQL")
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
    who = {"tenant": tenant}
    perms = {"ai_estate:read"}

    def _user() -> CurrentUser:
        return CurrentUser(
            user_id=uid, tenant_id=who["tenant"], role="admin", email=f"t-{tenant.hex}@example.test", resolved_permissions=frozenset(perms)
        )

    async with seed.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'gw', :slug)"), {"id": t, "slug": "gw-" + t.hex})
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": uid, "t": tenant, "e": f"t-{tenant.hex}@example.test"},
        )
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, perms, seed, who, tenant, other
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        await seed.dispose()


def _sdk_policy(data: dict):
    path = REPO / "packages/aisoc-ai-sdk"
    sys.path.insert(0, str(path))
    try:
        spec = importlib.util.spec_from_file_location("sdk_gateway", path / "aisoc_ai/mcp_gateway.py")
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules["sdk_gateway"] = module
        spec.loader.exec_module(module)
        return module.GatewayPolicy.from_json(data)
    finally:
        sys.path.remove(str(path))
        sys.modules.pop("sdk_gateway", None)


@pytest.mark.parametrize("field", ["timeout_seconds", "max_response_bytes"])
async def test_explicit_null_limit_rejects_the_whole_server_patch(api, field) -> None:
    client, perms, _seed, _who, _tenant, _other = api
    perms.update({"settings:read", "settings:write"})
    path = "/api/v1/mcp-servers"
    created = await client.post(path, json={"name": "sample", "transport": "stdio", "command": "unused"})
    assert created.status_code == 201, created.text
    server = created.json()
    endpoint = f"{path}/{server['id']}"
    rejected = await client.patch(endpoint, json={field: None, "enabled": True})
    assert rejected.status_code == 422
    assert field in rejected.json()["detail"]
    assert (await client.get(path)).json()["servers"] == [server]

    # Omitting either limit leaves both unchanged.
    updated = await client.patch(endpoint, json={"enabled": True})
    assert updated.status_code == 200, updated.text
    assert updated.json()["enabled"] is True
    assert updated.json()[field] == server[field]


async def test_no_policy_is_a_404_the_gateway_reads_as_no_tools(api) -> None:
    client, _perms, _seed, _who, _tenant, _other = api
    resp = await client.get(f"{URL}/support-bot")
    assert resp.status_code == 404
    assert "no tools" in resp.json()["detail"]
    assert (await client.get(URL)).json() == {"items": []}


async def test_write_read_back_audit_and_isolation(api) -> None:
    client, perms, seed, who, tenant, other = api
    body = {"mode": "enforce", "allowedTools": {"github": ["search_issues", "get_issue", "search_issues"]}, "blockInjection": True}
    assert (await client.put(f"{URL}/support-bot", json=body)).status_code == 403, "writing needs ai_estate:write"

    perms.add("ai_estate:write")
    put = await client.put(f"{URL}/support-bot", json=body)
    assert put.status_code == 200, put.text
    assert put.json()["allowedTools"] == {"github": ["get_issue", "search_issues"]}

    read = (await client.get(f"{URL}/support-bot")).json()
    policy = _sdk_policy(read)
    assert policy.allows("github", "get_issue") and not policy.allows("github", "delete_repo")
    assert not policy.allows("slack", "get_issue"), "a server the policy does not name allows nothing"

    updated = await client.put(f"{URL}/support-bot", json={"mode": "monitor", "allowedTools": {"github": ["*"]}, "blockInjection": False})
    assert updated.json()["mode"] == "monitor"
    assert _sdk_policy(updated.json()).allows("github", "anything")

    async with seed.connect() as conn:
        actions = (
            (
                await conn.execute(
                    text("SELECT action FROM audit_log WHERE tenant_id = :t AND resource = 'mcp_gateway_policy' ORDER BY created_at"),
                    {"t": tenant},
                )
            )
            .scalars()
            .all()
        )
    assert actions == ["mcp_gateway.policy.put", "mcp_gateway.policy.put"]

    who["tenant"] = other
    assert (await client.get(f"{URL}/support-bot")).status_code == 404, "another tenant's agent is not this one"
    who["tenant"] = tenant

    deleted = await client.delete(f"{URL}/support-bot")
    assert deleted.status_code == 204
    deleted = await client.get(f"{URL}/support-bot")
    assert deleted.status_code == 404
    deleted_again = await client.delete(f"{URL}/support-bot")
    assert deleted_again.status_code == 404


async def test_bad_policies_are_refused(api) -> None:
    client, perms, _seed, _who, _tenant, _other = api
    perms.add("ai_estate:write")
    for bad in (
        {"mode": "audit"},
        {"allowedTools": {"github": ["*", "get_issue"]}},
        {"allowedTools": {"bad server": ["x"]}},
        {"allowedTools": {"github": ["rm -rf"]}},
    ):
        assert (await client.put(f"{URL}/support-bot", json=bad)).status_code == 422, bad
    deleted = await client.put(f"{URL}/bad agent", json={})
    assert deleted.status_code == 422


@pytest.mark.parametrize("service", [False, True])
async def test_registry_audit_survives_removing_the_server(api, monkeypatch, service) -> None:
    from app.api.v1.deps import CurrentUser, get_current_user
    from app.main import app

    client, perms, seed, _who, tenant, _other = api
    perms.add("settings:write")
    actor = app.dependency_overrides[get_current_user]()
    if service:
        actor = CurrentUser(
            user_id=tenant,
            tenant_id=tenant,
            role="api_service",
            email="registry@example.test",
            scopes=["settings:write"],
            api_key_prefix="registry-test",
        )
        monkeypatch.setitem(app.dependency_overrides, get_current_user, lambda: actor)

    client.headers["X-Request-ID"] = "registry-test"
    url = "/api/v1/mcp-servers"
    created = await client.post(url, json={"name": "sample", "transport": "stdio", "command": "unused", "label": "private"})
    assert created.status_code == 201, created.text
    server_id = created.json()["id"]
    path = f"{url}/{server_id}"
    updated = await client.patch(path, json={"enabled": True, "args": ["hidden"], "label": "private"})
    assert updated.status_code == 200, updated.text
    deleted = await client.patch(path, json={"enabled": True})
    assert deleted.status_code == 200
    deleted = await client.delete(path)
    assert deleted.status_code == 204
    deleted = await client.delete(path)
    assert deleted.status_code == 404
    async with seed.connect() as conn:
        rows = (
            await conn.execute(
                text(
                    "SELECT action, actor_id, resource_id, changes, metadata FROM audit_log WHERE tenant_id = :t "
                    "AND resource = 'mcp_server' ORDER BY chain_index"
                ),
                {"t": tenant},
            )
        ).all()
    assert [(row.action, row.changes) for row in rows] == [
        ("mcp_server:registered", {"transport": "stdio", "enabled": False}),
        ("mcp_server:updated", {"transport": "stdio", "enabled": True, "fields": ["args", "enabled"]}),
        ("mcp_server:updated", {"transport": "stdio", "enabled": True, "fields": []}),
        ("mcp_server:removed", None),
    ]
    for row in rows:
        assert row.resource_id == server_id
        assert row.actor_id == (None if service else actor.user_id)
        assert row.metadata["request_id"] == "registry-test"
        if service:
            assert row.metadata["api_key_prefix"] == actor.api_key_prefix
