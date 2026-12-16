"""Per-tenant execution switches through the shipped app and real PostgreSQL.

Playbook execution and SIEM writeback were one process-wide variable each, so
a deployment serving several customers could not let one execute without
letting all of them. Only the authenticated identity and the vendor dispatch
are substituted: routing, permissions, the tenant-scoped session, the
switches table, the audit write and the dispatch route's decision run as
shipped.
"""

from __future__ import annotations

import os
import uuid

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

SERVICE_TOKEN = "execution-switch-test-token"


@pytest_asyncio.fixture
async def api(monkeypatch: pytest.MonkeyPatch):
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("execution switch proof requires live PostgreSQL with the API migration chain")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed_engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    # The unit job sets a placeholder DSN with no server behind it: skip there,
    # fail where the workflow says a database must answer.
    try:
        async with seed_engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await seed_engine.dispose()
        if required:
            pytest.fail(f"execution switch database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no execution switch database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.api.v1.endpoints import playbook_steps
    from app.db.database import engine as app_engine
    from app.main import app

    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", SERVICE_TOKEN)
    dispatched: list[tuple[uuid.UUID, bool]] = []

    class _Report:
        def as_dict(self) -> dict[str, object]:
            return {"executed": False, "status": "recorded"}

    async def _record_dispatch(db, *, tenant_id, dry_run, **_):  # noqa: ANN001, ANN202
        dispatched.append((tenant_id, dry_run))
        return _Report()

    monkeypatch.setattr(playbook_steps, "dispatch_step", _record_dispatch)

    tenant, other = uuid.uuid4(), uuid.uuid4()
    principal = CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=tenant,
        role="tenant_admin",
        email="switch-admin@example.test",
        resolved_permissions=frozenset({"settings:read", "settings:write"}),
    )
    previous = app.dependency_overrides.get(get_current_user)
    try:
        async with seed_engine.begin() as conn:
            for t in (tenant, other):
                await conn.execute(
                    text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'switch test', :slug)"), {"id": t, "slug": "sw-" + t.hex}
                )
            # The audit row names its actor, and the actor must exist.
            await conn.execute(
                text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :email, :email, 'x')"),
                {"id": principal.user_id, "t": tenant, "email": f"switch-{tenant.hex}@example.test"},
            )
        app.dependency_overrides[get_current_user] = lambda: principal
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, tenant, other, dispatched, seed_engine
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with seed_engine.begin() as conn:
            for t in (tenant, other):
                await conn.execute(text("DELETE FROM tenant_execution_switches WHERE tenant_id=:id"), {"id": t})
        await seed_engine.dispose()


async def _engine_dispatch(client: httpx.AsyncClient, tenant: uuid.UUID) -> None:
    app_dispatch = await client.post(
        "/api/v1/playbook-steps/dispatch",
        json={"capability": "isolate_host", "target": "wks-1", "dry_run": False, "tenant_id": str(tenant)},
        headers={"x-aisoc-service-token": SERVICE_TOKEN},
    )
    assert app_dispatch.status_code == 200, app_dispatch.text


async def test_per_tenant_mode_executes_only_for_the_tenant_that_opted_in(api, monkeypatch: pytest.MonkeyPatch) -> None:
    client, tenant, other, dispatched, seed_engine = api
    monkeypatch.setenv("AISOC_PLAYBOOK_ACTIONS_EXECUTE", "per-tenant")

    before = (await client.get("/api/v1/execution-switches")).json()["playbook_actions_execute"]
    assert before == {
        "deployment_mode": "per-tenant",
        "deployment_variable": "AISOC_PLAYBOOK_ACTIONS_EXECUTE",
        "tenant_value": None,
        "effective": False,
    }

    put = await client.put("/api/v1/execution-switches", json={"playbook_actions_execute": True})
    assert put.status_code == 200, put.text
    assert put.json()["playbook_actions_execute"]["effective"] is True
    assert put.json()["siem_writeback_execute"]["tenant_value"] is None, "a switch not named is left alone"

    await _engine_dispatch(client, tenant)
    await _engine_dispatch(client, other)
    assert dispatched == [(tenant, False), (other, True)], "only the tenant that opted in may execute"

    async with seed_engine.connect() as conn:
        audited = (
            await conn.execute(
                text("SELECT count(*) FROM audit_log WHERE tenant_id=:t AND action='execution_switches.update'"),
                {"t": tenant},
            )
        ).scalar()
    assert audited == 1


async def test_off_is_a_kill_switch_and_on_lets_a_tenant_opt_out(api, monkeypatch: pytest.MonkeyPatch) -> None:
    client, tenant, other, dispatched, _ = api
    assert (await client.put("/api/v1/execution-switches", json={"playbook_actions_execute": True})).status_code == 200

    monkeypatch.setenv("AISOC_PLAYBOOK_ACTIONS_EXECUTE", "0")
    await _engine_dispatch(client, tenant)
    assert dispatched[-1] == (tenant, True), "with the deployment switch off, no tenant setting can execute"

    monkeypatch.setenv("AISOC_PLAYBOOK_ACTIONS_EXECUTE", "1")
    assert (await client.put("/api/v1/execution-switches", json={"playbook_actions_execute": False})).status_code == 200
    await _engine_dispatch(client, tenant)
    await _engine_dispatch(client, other)
    assert dispatched[-2:] == [(tenant, True), (other, False)], "on: every tenant executes unless it opted out"


async def test_an_empty_or_unknown_update_is_refused(api) -> None:
    client, *_ = api
    assert (await client.put("/api/v1/execution-switches", json={})).status_code == 422
    assert (await client.put("/api/v1/execution-switches", json={"delete_everything": True})).status_code == 422
