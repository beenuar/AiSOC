"""Escalation route changes through FastAPI and its audit middleware on PostgreSQL."""

from __future__ import annotations

import os
import uuid

import httpx
import pytest
from app.api.v1 import deps
from app.db import database
from app.db.rls import set_rls_context
from app.main import create_application
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.outbound_webhook import OutboundWebhook
from app.models.tenant import Tenant, User
from fastapi import Request
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.asyncio
@pytest.mark.parametrize("service_key", [False, True])
async def test_route_history_survives_removal(monkeypatch: pytest.MonkeyPatch, service_key: bool) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant, actor, webhook = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    email = "api-key:fixture" if service_key else f"operator-{actor.hex}@example.com"

    async def operator(request: Request) -> deps.CurrentUser:
        if service_key:
            user = deps.CurrentUser(tenant, tenant, "api_service", email, scopes=["settings:write"], api_key_prefix="fixture")
        else:
            user = deps.CurrentUser(actor, tenant, "admin", email)
        return deps._record_authenticated_principal(request, user)

    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Routing test", slug=f"routing-{tenant.hex}"))
            # Keep both audit writers' commits inside the transaction rolled back on connection close.
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            async with sessions.begin() as db:
                await set_rls_context(db, tenant)
                if not service_key:
                    await db.execute(
                        insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="admin")
                    )
                await db.execute(
                    insert(OutboundWebhook).values(id=webhook, tenant_id=tenant, name="Disabled", url="https://receiver.example.invalid")
                )
            for module in (database, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = operator
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                path = "/api/v1/operating-model/escalation-routes"
                settings = {
                    "webhook_id": str(webhook),
                    "responsibility": "provider",
                    "min_severity": "critical",
                    "unacked_minutes": 15,
                    "enabled": True,
                }
                created = await client.post(path, json=settings, headers={"X-Request-ID": "create"})
                assert created.status_code == 201
                route_id = created.json()["id"]
                removed = await client.delete(f"{path}/{route_id}", headers={"X-Request-ID": "delete"})
                assert removed.status_code == 204
                _observed_1 = await client.get(path)
                assert _observed_1.json() == []

            query = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
            rows = (await conn.execute(query)).mappings().all()
            assert len(rows) == 2
            for row, action in zip(rows, ("create", "delete"), strict=True):
                assert row["action"] == f"escalation_route.{action}"
                assert row["resource"] == "escalation_route"
                assert row["resource_id"] == route_id
                assert row["actor_id"] == (None if service_key else actor)
                assert row["actor_email"] == email
                assert row["metadata"]["request_id"] == action
                assert row["metadata"]["auth_method"] == ("api_key" if service_key else "session")
                assert row["changes"] == settings
    finally:
        await engine.dispose()
