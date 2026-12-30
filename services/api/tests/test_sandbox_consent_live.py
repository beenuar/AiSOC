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
from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
from app.api.v1.endpoints.sandbox import router
from app.db.database import get_db
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.services.sandbox.store import CONSENT_TEXT_VERSION
from fastapi import FastAPI, Request
from live_rls import bind_tenant
from sqlalchemy import event, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


@dataclass
class SandboxAPI:
    app: FastAPI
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
async def api(monkeypatch: pytest.MonkeyPatch):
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

            async def operator(request: Request) -> CurrentUser:
                return _record_authenticated_principal(request, principal)

            app = FastAPI()
            app.include_router(router, prefix="/api/v1")
            monkeypatch.setattr(audit_middleware, "AsyncSessionLocal", factory)
            app.add_middleware(audit_middleware.AuditMiddleware)
            app.dependency_overrides[get_current_user] = operator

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
                    yield SandboxAPI(app, client, db, tenant, user)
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


@pytest.mark.parametrize("service_key", [False, True])
async def test_provider_consent_history_survives_withdrawal(api: SandboxAPI, service_key: bool) -> None:
    path = "/api/v1/sandbox/consent"
    body = {"provider": " MOCK ", "uploads_enabled": True, "consent_text_version": "obsolete"}
    stale = await api.client.put(path, json=body)
    assert stale.status_code == 409

    granted = await api.consent(True)
    assert granted.status_code == 200
    if service_key:

        async def service(request: Request) -> CurrentUser:
            user = CurrentUser(
                api.tenant, api.tenant, "api_service", "api-key:fixture", scopes=["settings:write"], api_key_prefix="fixture"
            )
            return _record_authenticated_principal(request, user)

        api.app.dependency_overrides[get_current_user] = service

    withdrawn = await api.client.put(path, json={**body, "uploads_enabled": False}, headers={"X-Request-ID": "withdraw"})
    assert withdrawn.status_code == 200
    assert withdrawn.json()["provider"] == "mock"
    query = select(AuditLog).where(AuditLog.tenant_id == api.tenant).order_by(AuditLog.chain_index)
    rows = (await api.db.scalars(query)).all()
    assert len(rows) == 3
    failed, grant, withdrawal = rows
    assert failed.metadata_ and failed.metadata_["status_code"] == 409
    for row in (grant, withdrawal):
        assert row.action == "sandbox.consent.update"
        assert (row.resource, row.resource_id) == ("sandbox_upload_policy", "mock")
    assert grant.actor_id == api.user
    assert grant.changes == {"uploads_enabled": True, "consent_text_version": CONSENT_TEXT_VERSION}
    assert withdrawal.actor_id == (None if service_key else api.user)
    assert withdrawal.actor_email == ("api-key:fixture" if service_key else grant.actor_email)
    assert withdrawal.metadata_ and withdrawal.metadata_["request_id"] == "withdraw"
    assert withdrawal.metadata_["auth_method"] == ("api_key" if service_key else "session")
    assert withdrawal.changes == {"uploads_enabled": False, "consent_text_version": None}


async def test_failed_audit_insert_rolls_back_consent(api: SandboxAPI) -> None:
    def fail_insert(_mapper: Any, _connection: Any, row: AuditLog) -> None:
        if row.tenant_id == api.tenant:
            raise RuntimeError("audit insert failed")

    event.listen(AuditLog, "before_insert", fail_insert)
    try:
        with pytest.raises(RuntimeError, match="audit insert failed"):
            await api.consent(True)
    finally:
        event.remove(AuditLog, "before_insert", fail_insert)
    policy = await api.row()
    assert policy is None
