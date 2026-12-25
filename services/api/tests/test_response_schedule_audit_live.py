"""Exercise schedule updates and repeated clears with the real audit middleware."""

from __future__ import annotations

import os
import uuid

import pytest
from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
from app.api.v1.endpoints import response_schedule
from app.db import rls
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


async def test_schedule_audits_effective_settings_and_whether_a_clear_removed_a_row(monkeypatch: pytest.MonkeyPatch) -> None:
    dsn = os.getenv("DATABASE_URL", "")
    if not dsn:
        pytest.skip("requires a migrated test Postgres database")

    tenant, actor = uuid.uuid4(), uuid.uuid4()
    principal = CurrentUser(actor, tenant, "admin", f"{actor}@example.test", scopes=["settings:write"], api_key_prefix="fixture")

    async def operator(request: Request) -> CurrentUser:
        return _record_authenticated_principal(request, principal)

    app = FastAPI()
    app.include_router(response_schedule.router, prefix="/api/v1")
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
            # Both writers share the test connection so its outer rollback also removes the audit rows.
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:t, 'schedule', :s)"), {"t": tenant, "s": tenant.hex})
            await conn.execute(
                text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
                {"id": actor, "t": tenant, "e": principal.email},
            )
            sessions = async_sessionmaker(conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
            monkeypatch.setattr(rls, "AsyncSessionLocal", sessions)
            monkeypatch.setattr(audit_middleware, "AsyncSessionLocal", sessions)

            settings = {
                "timezone_name": "UTC",
                "freeze_active": True,
                "require_human_outside_business_hours": True,
                "require_human_without_on_call": False,
                "applies_from_impact": "high",
            }
            windows = [{"weekday": 0, "start_minute": 540, "end_minute": 1020}]
            path = "/api/v1/response-schedule"
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                for active, hours in ((True, windows), (False, [])):
                    body = {**settings, "freeze_active": active, "freeze_reason": "private note", "windows": hours}
                    saved = await client.put(path, json=body)
                    assert saved.status_code == 200, saved.text
                    assert saved.json()["freeze_active"] is active
                    assert len(saved.json()["windows"]) == len(hours)
                for _ in range(2):
                    result = await client.delete(path)
                    assert result.status_code == 204

            async with sessions() as db:
                rows = (await db.scalars(select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index))).all()
                assert [row.action for row in rows] == ["response_schedule.update"] * 2 + ["response_schedule.clear"] * 2
                assert [row.changes for row in rows] == [
                    {**settings, "window_count": 1},
                    {**settings, "freeze_active": False, "window_count": 0},
                    {"removed": True},
                    {"removed": False},
                ]
                for row in rows:
                    assert (row.actor_id, row.actor_email) == (actor, principal.email)
                    assert (row.resource, row.resource_id) == ("response_schedule", str(tenant))
                    assert row.metadata_ is not None
                    assert row.metadata_["api_key_prefix"] == "fixture"
    finally:
        await engine.dispose()
