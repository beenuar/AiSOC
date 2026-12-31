"""A failed optional demo import must leave a usable, empty managed tenant."""

from __future__ import annotations

import os
import uuid

import httpx
import pytest
from app.api.v1 import deps
from app.db import database
from app.main import create_application
from app.models.connector import Connector
from app.models.tenant import Tenant, User
from app.models.waitlist import WaitlistEntry
from app.services.tenant_provision import provisioner
from sqlalchemy import insert, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.asyncio
@pytest.mark.parametrize("database_error", [True, False])
async def test_failed_demo_import_is_rolled_back_without_losing_the_tenant(monkeypatch, database_error):
    dsn = os.getenv("DATABASE_URL", "")
    if not dsn.startswith("postgres"):
        if os.getenv("MSSP_ISOLATION_REQUIRED") == "1":
            pytest.fail("PostgreSQL is required")
        pytest.skip("requires migrated PostgreSQL")
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    # The unit job sets a placeholder Postgres DSN with nothing behind it, so a
    # postgres scheme alone does not mean a database is there.
    try:
        async with engine.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except OSError as exc:
        await engine.dispose()
        if os.getenv("MSSP_ISOLATION_REQUIRED") == "1":
            pytest.fail(f"PostgreSQL is required but unavailable: {exc}")
        pytest.skip(f"PostgreSQL unavailable ({type(exc).__name__})")
    entry = uuid.uuid4()
    email = f"owner-{entry.hex}@example.test"
    principal = deps.CurrentUser(uuid.uuid4(), uuid.uuid4(), "admin", "operator@example.test")
    attempted = []

    async def interrupted(db, tenant):
        values = {"id": uuid.uuid4(), "tenant_id": tenant.id, "name": "Fixture", "connector_type": "fixture", "category": "fixture"}
        await db.execute(insert(Connector).values(**values))
        attempted.append(tenant.id)
        if database_error:
            # A duplicate insert aborts the PostgreSQL transaction until rollback.
            await db.execute(insert(Connector).values(**values))
        raise RuntimeError("import interrupted")

    monkeypatch.setattr(provisioner, "_default_demo_seeder", interrupted)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(WaitlistEntry).values(id=entry, email=email, company="Fixture", role="Operator", motivation="Test"))
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            monkeypatch.setattr(database, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = lambda: principal
            path = "/api/v1/admin/tenants/provision"
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                body = {"waitlist_entry_id": str(entry), "seed_demo": True}
                response = await client.post(path, json=body)
                assert response.status_code == 201
                result = response.json()
                tenant = uuid.UUID(result["tenant_id"])
                assert result["demo_seeded"] is False
                assert await conn.scalar(select(Tenant.id).where(Tenant.id == tenant)) == tenant
                assert await conn.scalar(select(User.email).where(User.tenant_id == tenant)) == email
                assert await conn.scalar(select(WaitlistEntry.provisioned_tenant_id).where(WaitlistEntry.id == entry)) == tenant
                assert await conn.scalar(select(Connector.id).where(Connector.tenant_id == tenant)) is None
                retry = await client.post(path, json=body)
                assert retry.status_code == 201 and retry.json()["tenant_id"] == str(tenant)
                assert attempted == [tenant]
    finally:
        await engine.dispose()
