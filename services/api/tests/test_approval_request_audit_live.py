"""Exercise approval creation through the HTTP router and audit middleware on PostgreSQL."""

from __future__ import annotations

import os
import uuid
from unittest.mock import AsyncMock

import pytest
from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
from app.api.v1.endpoints import approvals
from app.db import database, rls
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.services.approval_delivery import DeliveryReport
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.parametrize("role", ["analyst", "api_service"])
async def test_approval_request_is_audited_once_before_notification(role, monkeypatch) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires a migrated test PostgreSQL database")
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    user = CurrentUser(
        user_id=actor,
        tenant_id=tenant,
        role=role,
        email=f"{role}-{actor.hex}@example.test",
        resolved_permissions=frozenset({"approvals:write"}),
    )

    async def requester(request: Request) -> CurrentUser:
        return _record_authenticated_principal(request, user)

    app = FastAPI()
    app.include_router(approvals.router, prefix="/api/v1")
    app.add_middleware(audit_middleware.AuditMiddleware)
    app.dependency_overrides[get_current_user] = requester
    monkeypatch.setattr(approvals, "deliver_approval", AsyncMock(return_value=DeliveryReport()))
    try:
        async with engine.connect() as conn:
            # Keep all handler and middleware commits inside the test transaction.
            await conn.begin()
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:t, 'Approvals', :s)"), {"t": tenant, "s": tenant.hex})
            if role != "api_service":
                await conn.execute(
                    text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:u, :t, :e, :e, 'x')"),
                    {"u": actor, "t": tenant, "e": user.email},
                )
            sessions = async_sessionmaker(conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
            for module in (database, rls, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)

            history = select(AuditLog).where(AuditLog.tenant_id == tenant)
            at_notification: list[AuditLog] = []

            async def notify(row, *, event):
                async with sessions() as db:
                    at_notification.extend((await db.scalars(history)).all())

            monkeypatch.setattr(approvals, "_notify_realtime", notify)
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                response = await client.post(
                    "/api/v1/approvals",
                    headers={"X-Request-ID": "approval-request"},
                    json={
                        "title": "Manual review",
                        "summary": "Private notes",
                        "requested_by": "Playbook label",
                        "risk_level": "high",
                        "action": {"notes": "Action details"},
                    },
                )
                assert response.status_code == 201, response.text
            assert len(at_notification) == 1
            event = at_notification[0]
            assert (event.action, event.resource, event.resource_id) == ("approvals:create", "approval", response.json()["id"])
            assert event.changes == {"status": "pending", "risk_level": "high"}
            assert event.actor_id == (None if role == "api_service" else actor)
            assert event.actor_email == user.email
            assert event.metadata_["request_id"] == "approval-request"
            assert event.entry_hash
            async with sessions() as db:
                _observed_1 = await db.scalars(history)
                assert _observed_1.one().id == event.id
    finally:
        await engine.dispose()
