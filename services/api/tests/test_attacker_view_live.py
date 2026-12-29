"""The attacker's-eye view, snapshot to snapshot, on real PostgreSQL through the shipped app.

A baseline raises nothing; an asset that becomes reachable raises one alert;
an unchanged surface raises nothing; an item that goes away is reported gone;
a view that could not be read carries its items over instead of clearing
them; and the schedule runs a tenant only when it has turned the view on and
its interval is up.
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
            pytest.fail("the attacker's-eye view proof requires live PostgreSQL")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        await seed.dispose()
        if REQUIRED:
            pytest.fail(f"database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, quiet = uuid.uuid4(), uuid.uuid4()
    users: dict[uuid.UUID, uuid.UUID] = {}
    async with seed.begin() as conn:
        for t in (tenant, quiet):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'view', :s)"), {"id": t, "s": "av-" + t.hex})
            users[t] = uuid.uuid4()
            await conn.execute(
                text(
                    "INSERT INTO users (id, tenant_id, email, username, hashed_password, role, is_active) "
                    "VALUES (:id, :t, :e, :e, :pw, 'admin', true)"
                ),
                {"id": users[t], "t": t, "e": f"av-{users[t].hex[:8]}@example.test", "pw": "x" * 60},
            )

    async def add_asset(value: str, ports: list[int]) -> None:
        async with seed.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO external_assets (id, tenant_id, asset_type, value, metadata_json) "
                    "VALUES (:id, :t, 'ip', :v, CAST(:m AS jsonb))"
                ),
                {"id": uuid.uuid4(), "t": tenant, "v": value, "m": json.dumps({"ports": ports})},
            )

    async def remove_asset(value: str) -> None:
        async with seed.begin() as conn:
            await conn.execute(text("DELETE FROM external_assets WHERE tenant_id = :t AND value = :v"), {"t": tenant, "v": value})

    async def alerts() -> list[tuple[str, str, str]]:
        async with seed.connect() as conn:
            rows = await conn.execute(
                text("SELECT rule_id, severity, title FROM alerts WHERE tenant_id = :t ORDER BY created_at"), {"t": tenant}
            )
            return [tuple(r) for r in rows.fetchall()]

    def as_user(t: uuid.UUID) -> None:
        app.dependency_overrides[get_current_user] = lambda: CurrentUser(
            user_id=users[t],
            tenant_id=t,
            role="admin",
            email="av@example.test",
            resolved_permissions=frozenset({"alerts:read", "settings:write"}),
        )

    previous = app.dependency_overrides.get(get_current_user)
    as_user(tenant)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield {
                "client": client,
                "as_user": as_user,
                "add": add_asset,
                "remove": remove_asset,
                "alerts": alerts,
                "seed": seed,
                "tenant": tenant,
                "quiet": quiet,
            }
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with seed.begin() as conn:
            for table in ("alerts", "attacker_view_snapshots", "attacker_view_settings", "external_assets", "auth_sweep_findings"):
                await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id IN (:a, :b)"), {"a": tenant, "b": quiet})  # noqa: S608
        await seed.dispose()


async def test_only_what_changed_raises_an_alert(world) -> None:
    client = world["client"]
    await world["add"]("198.51.100.10", [11434, 443])  # 1 + 4 + 2 = 7: high

    first = (await client.post("/api/v1/agentic/attacker-view/run")).json()
    assert (first["baseline"], first["items"], first["new"]) == (True, 1, 0)
    assert await world["alerts"]() == []

    await world["add"]("198.51.100.20", [2375, 22])  # 1 + 4 + 3 = 8: high
    second = (await client.post("/api/v1/agentic/attacker-view/run")).json()
    assert (second["baseline"], second["items"], second["new"], second["gone"]) == (False, 2, 1, 0)
    assert [i["key"] for i in second["new_items"]] == ["exposure:198.51.100.20"]
    raised = await world["alerts"]()
    assert len(raised) == 1
    assert raised[0][:2] == ("agentic-attacker-view:exposure", "high")
    assert raised[0][2].startswith("New for an attacker: 198.51.100.20 is in the high band")

    third = (await client.post("/api/v1/agentic/attacker-view/run")).json()
    assert (third["new"], third["gone"]) == (0, 0)
    assert len(await world["alerts"]()) == 1

    await world["remove"]("198.51.100.20")
    fourth = (await client.post("/api/v1/agentic/attacker-view/run")).json()
    assert (fourth["new"], fourth["gone_keys"]) == (0, ["exposure:198.51.100.20"])
    assert len(await world["alerts"]()) == 1

    # It comes back: a new alert, not a collision with the old one.
    await world["add"]("198.51.100.20", [2375, 22])
    fifth = (await client.post("/api/v1/agentic/attacker-view/run")).json()
    assert fifth["new"] == 1
    assert len(await world["alerts"]()) == 2

    latest = (await client.get("/api/v1/agentic/attacker-view")).json()
    assert latest["snapshot"]["id"] == fifth["snapshot_id"]
    assert latest["snapshot"]["summary"]["new"] == 1


async def test_a_view_that_could_not_be_read_carries_its_items_over(world) -> None:
    client = world["client"]
    carried = {"key": "shadow_api:shop.example.com/api/v1/x", "kind": "shadow_api", "title": "t", "detail": "d"}
    async with world["seed"].begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO attacker_view_snapshots (tenant_id, taken_at, items, summary) "
                "VALUES (:t, now() - interval '1 day', CAST(:i AS jsonb), '{}'::jsonb)"
            ),
            {"t": world["tenant"], "i": json.dumps([carried])},
        )
    body = (await client.post("/api/v1/agentic/attacker-view/run")).json()
    assert body["views"]["shadow_apis"].startswith("not read")
    assert body["gone_keys"] == []  # a lake that did not answer clears nothing
    assert body["views"]["sweep"] == "last recorded answers (not re-run)"  # probing is off in this deployment


async def test_the_schedule_runs_a_tenant_only_when_it_is_on_and_due(world) -> None:
    from app.db.database import AsyncSessionLocal
    from app.db.rls import set_rls_context
    from app.services import attacker_view

    client = world["client"]
    await world["add"]("198.51.100.10", [11434, 443])
    now = datetime.now(UTC)

    async with AsyncSessionLocal() as db:
        await set_rls_context(db, world["tenant"])
        assert await attacker_view.run_if_due(db, world["tenant"], now=now) is None  # not turned on

    bad = await client.put("/api/v1/agentic/attacker-view/settings", json={"enabled": True, "interval_hours": 0})
    assert bad.status_code == 422
    put = (await client.put("/api/v1/agentic/attacker-view/settings", json={"enabled": True, "interval_hours": 12})).json()
    assert put == {"enabled": True, "interval_hours": 12, "run_sweep": True, "last_run_at": None}

    async with AsyncSessionLocal() as db:
        await set_rls_context(db, world["tenant"])
        first = await attacker_view.run_if_due(db, world["tenant"], now=now)
        await db.commit()
    assert first is not None and first["baseline"] is True
    async with AsyncSessionLocal() as db:
        await set_rls_context(db, world["tenant"])
        assert await attacker_view.run_if_due(db, world["tenant"], now=now + timedelta(hours=11)) is None
        later = await attacker_view.run_if_due(db, world["tenant"], now=now + timedelta(hours=12, minutes=1))
        await db.commit()
    assert later is not None and later["baseline"] is False

    world["as_user"](world["quiet"])
    quiet = (await client.get("/api/v1/agentic/attacker-view")).json()
    assert quiet == {
        "settings": {"enabled": False, "interval_hours": 24, "run_sweep": True, "last_run_at": None},
        "snapshot": None,
    }
