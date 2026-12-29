"""Record chat collection opt-ins and retention choices through the HTTP API."""

from __future__ import annotations

import os
import uuid
from unittest.mock import Mock

import httpx
import pytest
from app.api.v1 import deps
from app.api.v1.endpoints import ai_chat_compliance
from app.db import database, rls
from app.main import create_application
from app.middleware import audit_middleware
from app.models.ai_chat_compliance import AI_CHAT_PROVIDERS
from app.models.audit import AuditLog
from app.models.tenant import Tenant, User
from fastapi import Request
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.asyncio
@pytest.mark.parametrize("service_key", [False, True])
async def test_chat_collection_and_retention_history(monkeypatch: pytest.MonkeyPatch, service_key: bool) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    email = "api-key:fixture" if service_key else f"operator-{actor.hex}@example.test"

    async def operator(request: Request) -> deps.CurrentUser:
        if service_key:
            user = deps.CurrentUser(
                tenant, tenant, "api_service", email, scopes=["ai_estate:read", "ai_estate:write"], api_key_prefix="fixture"
            )
        else:
            user = deps.CurrentUser(actor, tenant, "admin", email)
        return deps._record_authenticated_principal(request, user)

    vault = Mock(encrypt=Mock(return_value="fixture-envelope"))
    monkeypatch.setattr(ai_chat_compliance, "get_vault", lambda: vault)
    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Chat test", slug=f"chat-{tenant.hex}"))
            # Keep the handler and middleware commits inside the test transaction.
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            if not service_key:
                async with sessions.begin() as db:
                    await rls.set_rls_context(db, tenant)
                    await db.execute(
                        insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="admin")
                    )
            for module in (rls, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = operator
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                path = "/api/v1/ai-chat-compliance/config"
                provider = AI_CHAT_PROVIDERS[0]
                body = {"provider": provider, "accessKey": "fixture-only", "enabled": True}
                saved = await client.put(path, json=body, headers={"X-Request-ID": "feed"})
                assert saved.status_code == 200 and saved.json()["contentLabels"] is False
                edited = await client.put(path, json={**body, "contentLabels": True}, headers={"X-Request-ID": "labels"})
                assert edited.status_code == 200 and edited.json()["contentLabels"] is True
                stopped = await client.delete(path, headers={"X-Request-ID": "stop"})
                assert stopped.status_code == 204
                current = await client.get(path)
                assert current.status_code == 200 and current.json()["configured"] is False
                later = await client.delete(path, params={"purge": True}, headers={"X-Request-ID": "later"})
                assert later.status_code == 204

            query = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
            rows = (await conn.execute(query)).mappings().all()
            expected = [
                ("feed", "update", {"provider": provider, "enabled": True, "content_labels_enabled": False}),
                ("labels", "update", {"provider": provider, "enabled": True, "content_labels_enabled": True}),
                ("stop", "delete", {"config_removed": True, "purge_requested": False}),
                ("later", "delete", {"config_removed": False, "purge_requested": True}),
            ]
            assert len(rows) == len(expected)
            for row, (rid, action, changes) in zip(rows, expected, strict=True):
                assert row["action"] == f"ai_chat_compliance.config.{action}"
                assert (row["resource"], row["resource_id"]) == ("ai_chat_compliance_config", str(tenant))
                assert row["actor_id"] == (None if service_key else actor)
                assert row["actor_email"] == email
                assert row["metadata"]["request_id"] == rid
                assert row["metadata"]["auth_method"] == ("api_key" if service_key else "session")
                assert row["changes"] == changes
    finally:
        await engine.dispose()
