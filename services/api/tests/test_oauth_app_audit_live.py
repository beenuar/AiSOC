"""Exercise OAuth app registration with the audit middleware on a migrated PostgreSQL."""

from __future__ import annotations

import os
import uuid
from types import SimpleNamespace

import pytest
from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
from app.api.v1.endpoints import oauth
from app.db import database
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


async def test_oauth_app_writes_record_one_outcome_per_request(monkeypatch: pytest.MonkeyPatch) -> None:
<<<<<<< HEAD
    dsn = os.getenv("DATABASE_URL", "")
    if not dsn:
        pytest.skip("requires a migrated test PostgreSQL database")
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with engine.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001 - any connect failure means no database here
        await engine.dispose()
        if os.getenv("MSSP_ISOLATION_REQUIRED") == "1":
            pytest.fail(f"MSSP_ISOLATION_REQUIRED is set and no database answered: {exc}")
        pytest.skip(f"no database answered at DATABASE_URL ({type(exc).__name__})")
=======
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires a migrated test PostgreSQL database")
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
>>>>>>> fd01fee8f (feat(audit): record OAuth application registration changes)
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    user = CurrentUser(
        user_id=actor,
        tenant_id=tenant,
        role="admin",
        email=f"registration-{actor.hex}@example.test",
        resolved_permissions=frozenset({"connectors:write"}),
        api_key_prefix="registration-test",
    )

    async def operator(request: Request) -> CurrentUser:
        return _record_authenticated_principal(request, user)

    app = FastAPI()
    app.include_router(oauth.router, prefix="/api/v1")
    app.add_middleware(audit_middleware.AuditMiddleware)
    app.dependency_overrides[get_current_user] = operator
    monkeypatch.setattr(oauth, "get_vault", lambda: SimpleNamespace(encrypt=lambda _: "fixture"))
    try:
        async with engine.connect() as conn:
            # Keep commits by either audit writer inside the fixture transaction.
            await conn.begin()
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:t, 'Registration', :s)"), {"t": tenant, "s": tenant.hex})
            await conn.execute(
                text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:u, :t, :e, :e, 'x')"),
                {"u": actor, "t": tenant, "e": user.email},
            )
            sessions = async_sessionmaker(conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
            for module in (database, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                path = "/api/v1/oauth/app/example_connector"
                client.headers["X-Request-ID"] = "registration"
                for name in ("first", "replacement"):
                    response = await client.put(path, json={"client_id": name, "client_secret": "unused", "scopes": ["fixture"]})
                    assert response.status_code == 200, response.text
                    assert response.json()["client_id"] == name
<<<<<<< HEAD
                result = await client.delete(path)
                assert result.status_code == 204
                result = await client.delete(path)
                assert result.status_code == 204
=======
                assert (await client.delete(path)).status_code == 204
                assert (await client.delete(path)).status_code == 204
>>>>>>> fd01fee8f (feat(audit): record OAuth application registration changes)

            async with sessions() as db:
                rows = (await db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index))).all()
                assert [(row.action, row.changes) for row in rows] == [
                    ("oauth.app.upsert", {"created": True}),
                    ("oauth.app.upsert", {"created": False}),
                    ("oauth.app.delete", {"removed": True}),
                    ("oauth.app.delete", {"removed": False}),
                ]
                for row in rows:
                    assert (row.actor_id, row.actor_email) == (actor, user.email)
                    assert (row.resource, row.resource_id) == ("oauth_app", "example_connector")
                    assert row.metadata_["api_key_prefix"] == user.api_key_prefix
                    assert row.metadata_["request_id"] == "registration"
    finally:
        await engine.dispose()
