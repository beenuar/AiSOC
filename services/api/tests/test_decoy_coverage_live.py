"""Decoy coverage and hit rates, through the real app and a real database.

``GET /api/v1/agentic/decoys`` reads the honeytokens service's tables beside
the tenant's own inventory. Those tables belong to the honeytokens chain, not
the API's, so this test creates them from the honeytokens service's own
SQLAlchemy models (loaded by file path, so the columns are the real ones and
cannot drift from what the API reads), installs the same row-level security
the honeytokens chain does, and drops them afterwards when it created them.
The API is called as the runtime role with a tenant principal.

The first test runs before the tables exist and proves the answer is "not
deployed" rather than every asset reported uncovered.
"""

from __future__ import annotations

import importlib.util
import json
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

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
MODELS = Path(__file__).resolve().parents[2] / "honeytokens" / "app" / "models" / "honeytoken.py"
POLICY = (
    "USING (tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid "
    "OR (NULLIF(current_setting('app.current_tenant_id', true), '')) IS NULL)"
)


def _honeytoken_metadata():  # noqa: ANN202 - a SQLAlchemy MetaData
    spec = importlib.util.spec_from_file_location("aisoc_honeytoken_models", MODELS)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["aisoc_honeytoken_models"] = module
    spec.loader.exec_module(module)
    return module.Base.metadata


@pytest_asyncio.fixture
async def owner():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("needs live PostgreSQL with the API migration chain")
        pytest.skip("needs live PostgreSQL with the API migration chain (integration.yml)")
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    # The unit job sets a Postgres URL with nothing listening behind it. That
    # is "no database here", the same answer as no URL at all; the
    # integration job sets MSSP_ISOLATION_REQUIRED, where it is a failure.
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await engine.dispose()
        if REQUIRED:
            pytest.fail(f"no database answered: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database ({type(exc).__name__})")
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def seeded(owner):
    tenant, other = uuid.uuid4(), uuid.uuid4()
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'decoys', :slug)"), {"id": t, "slug": f"dc-{t.hex}"})
        await conn.execute(
            text(
                "INSERT INTO assets (tenant_id, name, fqdn, criticality, asset_type) VALUES "
                "(:t, 'shop', 'shop.example.com', 'critical', 'service'), "
                "(:t, 'payroll', 'payroll.example.com', 'high', 'service'), "
                "(:t, 'printer', 'printer.example.com', 'low', 'host')"
            ),
            {"t": tenant},
        )
        await conn.execute(
            text(
                "INSERT INTO external_assets (tenant_id, asset_type, value) VALUES "
                "(:t, 'web_service', 'https://api.shop.example.com:443'), (:t, 'ip', '198.51.100.7')"
            ),
            {"t": tenant},
        )
    yield tenant, other
    async with owner.begin() as conn:
        for table in ("assets", "external_assets"):
            await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id = ANY(:t)"), {"t": [tenant, other]})  # noqa: S608
        if (await conn.execute(text("SELECT to_regclass('public.honeytokens')"))).scalar():
            await conn.execute(text("DELETE FROM honeytokens WHERE tenant_id = ANY(:t)"), {"t": [tenant, other]})


@pytest_asyncio.fixture
async def client(seeded):
    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, _ = seeded
    principal = CurrentUser(
        user_id=uuid.uuid4(), tenant_id=tenant, role="analyst", email="d@example.test", resolved_permissions=frozenset({"alerts:read"})
    )
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: principal
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
            yield c
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()


@pytest_asyncio.fixture
async def honeytoken_tables(owner):
    """The honeytokens chain's tables, from its models, with its RLS."""
    metadata = _honeytoken_metadata()
    async with owner.begin() as conn:
        existed = bool((await conn.execute(text("SELECT to_regclass('public.honeytokens')"))).scalar())
        if not existed:
            await conn.run_sync(metadata.create_all)
            for table in ("honeytokens", "honeytoken_triggers"):
                await conn.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
                await conn.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
                await conn.execute(text(f"CREATE POLICY {table}_tenant ON {table} {POLICY}"))
            tables = ", ".join(metadata.tables)
            await conn.execute(text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {tables} TO aisoc_app"))
    yield
    if not existed:
        async with owner.begin() as conn:
            await conn.run_sync(metadata.drop_all)


async def _decoy(
    owner, tenant: uuid.UUID, kind: str, host: str, *, status: str = "active", touches: tuple[tuple[str, bool], ...] = ()
) -> None:
    token_id = uuid.uuid4()
    decoy = {"kind": kind, "host": host, "path": "/.env", "markers": [], "rotations": 2, "rotated_at": "2026-12-01T00:00:00+00:00"}
    async with owner.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO honeytokens (id, tenant_id, name, token_type, token_value, metadata, status) "
                "VALUES (:id, :t, 'd', 'decoy', 'x', CAST(:m AS jsonb), :s)"
            ),
            {"id": token_id, "t": tenant, "m": json.dumps({"decoy": decoy}), "s": status},
        )
        for source, fake_win in touches:
            await conn.execute(
                text(
                    "INSERT INTO honeytoken_triggers (honeytoken_id, tenant_id, source_ip, request_body) "
                    "VALUES (:id, :t, :ip, CAST(:b AS jsonb))"
                ),
                {"id": token_id, "t": tenant, "ip": source, "b": json.dumps({"fake_win": fake_win})},
            )


async def test_without_the_honeytokens_tables_it_says_not_deployed(owner, client) -> None:
    async with owner.connect() as conn:
        if (await conn.execute(text("SELECT to_regclass('public.honeytokens')"))).scalar():
            pytest.skip("this database already carries the honeytokens chain")
    body = (await client.get("/api/v1/agentic/decoys")).json()
    assert body["deployed"] is False
    assert body["totals"]["covered"] is None, "not measured, never a confident zero"
    assert {a["host"] for a in body["assets"]} == {"shop.example.com", "payroll.example.com", "api.shop.example.com"}


async def test_coverage_and_hit_rates_for_this_tenant_only(owner, seeded, honeytoken_tables, client) -> None:
    tenant, other = seeded
    await _decoy(
        owner, tenant, "env_file", "shop.example.com", touches=(("203.0.113.9", False), ("203.0.113.9", True), ("198.51.100.7", False))
    )
    await _decoy(owner, tenant, "admin_panel", "unlisted.example.com")
    await _decoy(owner, tenant, "upload", "payroll.example.com", status="revoked", touches=(("203.0.113.1", True),))
    await _decoy(owner, other, "env_file", "api.shop.example.com", touches=(("192.0.2.1", True),))

    response = await client.get("/api/v1/agentic/decoys", params={"days": 30})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["deployed"] is True
    assets = {a["host"]: a for a in body["assets"]}
    assert set(assets) == {"shop.example.com", "payroll.example.com", "api.shop.example.com"}
    assert assets["shop.example.com"]["covered"] and assets["shop.example.com"]["decoys"] == ["env_file"]
    assert not assets["payroll.example.com"]["covered"], "a revoked decoy covers nothing"
    assert not assets["api.shop.example.com"]["covered"], "another tenant's decoy covers nothing here"
    assert assets["api.shop.example.com"]["internet_facing"] is True
    assert body["totals"] == {"important": 3, "covered": 1, "decoys": 2, "touched": 1, "fake_wins": 1}

    env = next(d for d in body["decoys"] if d["kind"] == "env_file")
    assert (env["touches"], env["sources"], env["fake_wins"]) == (3, 2, 1)
    assert env["on_important_asset"] is True and env["rotations"] == 2
    unlisted = next(d for d in body["decoys"] if d["kind"] == "admin_panel")
    assert unlisted["touches"] == 0 and unlisted["on_important_asset"] is False


async def test_the_columns_read_are_the_honeytokens_service_s_own() -> None:
    """The API's SQL names columns of another service's tables; hold them to its models."""
    from app.services import decoy_coverage as dc

    tables = _honeytoken_metadata().tables
    honeytokens = set(tables["honeytokens"].columns.keys())
    triggers = set(tables["honeytoken_triggers"].columns.keys())
    assert {"id", "status", "metadata", "created_at", "tenant_id", "token_type", "expires_at"} <= honeytokens
    assert {"honeytoken_id", "source_ip", "request_body", "triggered_at", "tenant_id"} <= triggers
    assert "metadata->'decoy'" in str(dc._DECOYS_SQL) and "request_body->>'fake_win'" in str(dc._TOUCHES_SQL)
