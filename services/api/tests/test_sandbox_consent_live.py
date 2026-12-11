"""Sandbox upload consent through HTTP and real PostgreSQL.

``PUT /api/v1/sandbox/consent`` answered 500 in both directions, so a tenant
could neither agree to file uploads nor withdraw that agreement. The upsert
bound the actor inside ``CASE WHEN :enabled THEN :actor ELSE NULL END``. A
bare parameter inside ``CASE`` is resolved as ``text``, and
``aisoc_sandbox_upload_policy.consented_by`` is a ``uuid``, so Postgres
refused the statement before it ran. The unit suite's fake session accepted it.

These run the real router against the migrated schema as the runtime role.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
import pytest_asyncio
from app.api.v1.deps import CurrentUser, get_current_user
from app.api.v1.endpoints.sandbox import router
from app.db.database import get_db
from app.services.sandbox.store import CONSENT_TEXT_VERSION
from fastapi import FastAPI
from live_rls import bind_tenant
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


@dataclass
class SandboxAPI:
    client: httpx.AsyncClient
    db: AsyncSession
    tenant: uuid.UUID
    user: uuid.UUID

    async def consent(self, enabled: bool) -> httpx.Response:
        return await self.client.put(
            "/api/v1/sandbox/consent",
            json={"provider": "mock", "uploads_enabled": enabled, "consent_text_version": CONSENT_TEXT_VERSION},
        )

    async def row(self) -> dict[str, Any] | None:
        row = (
            (
                await self.db.execute(
                    text(
                        "SELECT uploads_enabled, consent_text_version, consented_by, consented_at "
                        "FROM aisoc_sandbox_upload_policy WHERE tenant_id = :t AND provider = 'mock'"
                    ),
                    {"t": self.tenant},
                )
            )
            .mappings()
            .one_or_none()
        )
        return dict(row) if row else None


@pytest_asyncio.fixture
async def api():
    dsn = os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").strip() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("live PostgreSQL is required")
        pytest.skip("requires PostgreSQL with the API migration chain")
    engine = create_async_engine(dsn)
    try:
        async with engine.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except Exception as exc:
        await engine.dispose()
        if required:
            pytest.fail(f"PostgreSQL is required but unavailable: {type(exc).__name__}: {exc}")
        pytest.skip(f"PostgreSQL unavailable ({type(exc).__name__}); integration.yml runs this suite")
    tenant, user = uuid.uuid4(), uuid.uuid4()
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as db:
            await db.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'Sandbox consent test', :slug)"),
                {"id": tenant, "slug": f"sandbox-consent-{tenant}"},
            )
            # consented_by references users(id), so the actor is a real row.
            await bind_tenant(db, tenant)
            await db.execute(
                text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :email, :email, 'x')"),
                {"id": user, "t": tenant, "email": f"{user.hex}@example.test"},
            )
            await db.commit()
            # The production principal's user_id is `users.id` as asyncpg
            # returns it: asyncpg's own UUID subclass, which SQLAlchemy does
            # not map to a bind type, so the parameter reaches Postgres with
            # no cast. A plain uuid.UUID here gets `::UUID` and hides the
            # defect, so the id is read back the way get_current_user reads it.
            loaded_id = (await db.execute(text("SELECT id FROM users WHERE id = :id"), {"id": user})).scalar_one()
            assert type(loaded_id) is not uuid.UUID
            principal = CurrentUser(
                user_id=loaded_id,
                tenant_id=tenant,
                role="admin",
                email=f"{user.hex}@example.test",
                resolved_permissions=frozenset({"settings:read", "settings:write", "threat_intel:read"}),
            )
            app = FastAPI()
            app.include_router(router, prefix="/api/v1")
            app.dependency_overrides[get_current_user] = lambda: principal

            async def session():
                async with factory() as request_db:
                    try:
                        yield request_db
                        await request_db.commit()
                    except Exception:
                        await request_db.rollback()
                        raise

            app.dependency_overrides[get_db] = session
            try:
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://api.test") as client:
                    yield SandboxAPI(client, db, tenant, user)
            finally:
                await db.rollback()
                await bind_tenant(db, tenant)
                await db.execute(text("DELETE FROM aisoc_sandbox_upload_policy WHERE tenant_id = :t"), {"t": tenant})
                await db.execute(text("DELETE FROM users WHERE tenant_id = :t"), {"t": tenant})
                await db.execute(text("DELETE FROM tenants WHERE id = :t"), {"t": tenant})
                await db.commit()
    finally:
        await engine.dispose()


async def test_enabling_uploads_records_who_agreed_to_which_text(api: SandboxAPI) -> None:
    response = await api.consent(True)

    assert response.status_code == 200, response.text
    assert response.json()["uploads_enabled"] is True
    row = await api.row()
    assert row is not None
    assert row["uploads_enabled"] is True
    assert row["consent_text_version"] == CONSENT_TEXT_VERSION
    assert row["consented_by"] == api.user
    assert row["consented_at"] is not None


async def test_withdrawing_consent_clears_the_attribution(api: SandboxAPI) -> None:
    assert (await api.consent(True)).status_code == 200

    response = await api.consent(False)

    assert response.status_code == 200, response.text
    assert response.json()["uploads_enabled"] is False
    row = await api.row()
    assert row is not None
    assert row["uploads_enabled"] is False
    assert (row["consent_text_version"], row["consented_by"], row["consented_at"]) == (None, None, None)


async def test_the_provider_list_reflects_the_recorded_consent(api: SandboxAPI) -> None:
    assert (await api.consent(True)).status_code == 200

    response = await api.client.get("/api/v1/sandbox/providers")

    assert response.status_code == 200, response.text
    mock = next(p for p in response.json()["providers"] if p["name"] == "mock")
    assert mock["uploads_enabled_for_tenant"] is True
