"""Verify API key lifecycle audit events on a migrated test database."""

from __future__ import annotations

import os
import uuid

import pytest
from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
from app.api.v1.endpoints import api_keys
from app.db import database
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.tenant import ApiKey
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


async def test_lifecycle_records_one_event_per_write_for_the_same_key(monkeypatch: pytest.MonkeyPatch) -> None:
    dsn = os.getenv("DATABASE_URL", "")
    if not dsn:
        pytest.skip("requires a migrated test Postgres database")

    tenant, actor = uuid.uuid4(), uuid.uuid4()
    principal = CurrentUser(
        actor, tenant, "admin", f"{actor}@example.test", scopes=["users:write", "alerts:read", "cases:read"], api_key_prefix="operator"
    )

    async def operator(request: Request) -> CurrentUser:
        return _record_authenticated_principal(request, principal)

    app = FastAPI()
    app.include_router(api_keys.router, prefix="/api/v1")
    app.add_middleware(audit_middleware.AuditMiddleware)
    app.dependency_overrides[get_current_user] = operator
    monkeypatch.setattr(api_keys, "generate_api_key", lambda: ("fixture", "target", "fixture-record"))

    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))

    try:
        async with engine.connect() as probe:
            await probe.execute(text("SELECT 1"))

    except Exception as exc:  # noqa: BLE001 - any connect failure means no database here
        await engine.dispose()

        if os.getenv("MSSP_ISOLATION_REQUIRED") == "1":
            pytest.fail(f"MSSP_ISOLATION_REQUIRED is set and no database answered: {exc}")

        pytest.skip(f"no database answered at DATABASE_URL ({type(exc).__name__})")
    try:
        async with engine.connect() as conn:
            # Isolate both writers under the connection's outer rollback.
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:t, 'audit', :s)"), {"t": tenant, "s": tenant.hex})
            await conn.execute(
                text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
                {"id": actor, "t": tenant, "e": principal.email},
            )
            sessions = async_sessionmaker(conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
            monkeypatch.setattr(database, "AsyncSessionLocal", sessions)
            monkeypatch.setattr(audit_middleware, "AsyncSessionLocal", sessions)

            route = "/api/v1/api-keys"
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                create = {"name": "first", "scopes": ["alerts:read"]}
                result = await client.post(route, json=create, headers={"x-request-id": "create"})
                assert result.status_code == 201
                key_id = await conn.scalar(select(ApiKey.id).where(ApiKey.tenant_id == tenant))
                assert key_id is not None
                path = f"{route}/{key_id}"
                update = {"name": "second", "scopes": ["cases:read"], "expires_in_days": 30}
                result = await client.patch(path, json=update, headers={"x-request-id": "update"})
                assert result.status_code == 200
                result = await client.delete(path, headers={"x-request-id": "revoke"})
                assert result.status_code == 204
                result = await client.delete(path, headers={"x-request-id": "repeat"})
                assert result.status_code == 204

            expires_at, active = (await conn.execute(select(ApiKey.expires_at, ApiKey.is_active).where(ApiKey.id == key_id))).one()
            assert expires_at is not None and not active
            async with sessions() as db:
                rows = (await db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index))).all()
                assert [row.resource_id for row in rows] == [str(key_id)] * 4
                assert [row.action for row in rows] == ["api_keys:create", "api_keys:update", "api_keys:delete", "api_keys:delete"]
                assert rows[0].changes == {"scopes": ["alerts:read"], "expires_at": None}
                assert rows[1].changes == {"renamed": True, "scopes": ["cases:read"], "expires_at": expires_at.isoformat()}
                assert rows[2].changes == {"was_active": True, "is_active": False}
                assert rows[3].changes == {"was_active": False, "is_active": False}
                for row, operation in zip(rows, ("create", "update", "revoke", "repeat"), strict=True):
                    assert row.resource == "api_key"
                    assert (row.actor_id, row.actor_email) == (actor, principal.email)
                    assert row.metadata_ is not None
                    assert row.metadata_["api_key_prefix"] == "operator"
                    assert row.metadata_["request_id"] == operation
    finally:
        await engine.dispose()
