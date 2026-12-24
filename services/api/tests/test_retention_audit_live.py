"""Exercise retention writes and the audit middleware on a migrated test database."""

from __future__ import annotations

import os
import uuid

import pytest
from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
from app.api.v1.endpoints import data_lifecycle
from app.db import database
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.parametrize("partial", [False, True])
async def test_retention_audits_effective_windows_once_per_save(monkeypatch: pytest.MonkeyPatch, partial: bool) -> None:
    dsn = os.getenv("DATABASE_URL", "")
    if not dsn:
        pytest.skip("requires a migrated test Postgres database")

    tenant, actor = uuid.uuid4(), uuid.uuid4()
    principal = CurrentUser(
        actor, tenant, "admin", f"{actor}@example.test", scopes=["settings:read", "settings:write"], api_key_prefix="fixture"
    )

    async def operator(request: Request) -> CurrentUser:
        return _record_authenticated_principal(request, principal)

    app = FastAPI()
    app.include_router(data_lifecycle.router, prefix="/api/v1")
    app.add_middleware(audit_middleware.AuditMiddleware)
    app.dependency_overrides[get_current_user] = operator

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
            # Keep both writers under the test connection's outer rollback.
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:t, 'retention', :s)"), {"t": tenant, "s": tenant.hex})
            await conn.execute(
                text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
                {"id": actor, "t": tenant, "e": principal.email},
            )
            sessions = async_sessionmaker(conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
            monkeypatch.setattr(database, "AsyncSessionLocal", sessions)
            monkeypatch.setattr(audit_middleware, "AsyncSessionLocal", sessions)

            defaults = {"raw_events_days": 90, "alerts_days": 365, "audit_days": 730}
            first = {"raw_events_days": 900} if partial else {**defaults, "raw_events_days": 900, "alerts_days": 30}
            expected = {**defaults, **first, "raw_events_days": 400}
            final = {**expected, "audit_days": 120}
            route = "/api/v1/data-lifecycle/retention"
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                for body in (first, {"audit_days": 120, "alerts_days": None}):
                    response = await client.put(route, json=body, headers={"x-request-id": "retention-test"})
                    assert response.status_code == 200, response.text
                saved = (await client.get(route)).json()
                assert {key: saved[key] for key in final} == final

            async with sessions() as db:
                rows = (await db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index))).all()
                assert [row.action for row in rows] == ["retention_policy.update"] * 2
                assert rows[0].changes == {"before": defaults, "after": expected}
                assert rows[1].changes == {"before": expected, "after": final}
                for row in rows:
                    assert (row.resource, row.resource_id) == ("retention_policy", str(tenant))
                    assert (row.actor_id, row.actor_email) == (actor, principal.email)
                    assert row.metadata_ is not None
                    assert row.metadata_["api_key_prefix"] == "fixture"
                    assert row.metadata_["request_id"] == "retention-test"
    finally:
        await engine.dispose()
