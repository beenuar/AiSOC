"""Verify connector administration history through the API and audit middleware."""

from __future__ import annotations

import os
import uuid
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from app.api.v1 import deps
from app.api.v1.endpoints import connectors
from app.db import database
from app.db.rls import set_rls_context
from app.main import create_application
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.tenant import Tenant, User
from fastapi import Request
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.asyncio
async def test_connector_history_survives_removal(monkeypatch: pytest.MonkeyPatch) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    email = f"operator-{actor.hex}@example.test"

    async def operator(request: Request) -> deps.CurrentUser:
        return deps._record_authenticated_principal(request, deps.CurrentUser(actor, tenant, "admin", email))

    catalog = connectors.CatalogResult(entries=[{"connector_id": "fixture", "capabilities": ["pull_alerts"]}], source="live")
    monkeypatch.setattr(connectors, "_fetch_catalog", AsyncMock(return_value=catalog))
    monkeypatch.setattr(connectors, "get_vault", lambda: Mock(encrypt_dict=Mock(return_value={})))
    monkeypatch.setattr(connectors, "_generate_ingest_token", lambda: "fixture-only")
    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Connector test", slug=f"connector-{tenant.hex}"))
            # Roll back both writers' commits when the connection closes.
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            async with sessions.begin() as db:
                await set_rls_context(db, tenant)
                await db.execute(
                    insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="admin")
                )
            for module in (database, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = operator
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                body = {"name": "Original", "connector_type": "fixture"}
                created = await client.post("/api/v1/connectors", json=body, headers={"X-Request-ID": "create"})
                assert created.status_code == 201
                connector_id = created.json()["id"]
                path = f"/api/v1/connectors/{connector_id}"
                patch = {"name": "Edited", "is_enabled": False, "tags": ["internal"]}
                updated = await client.patch(path, json=patch, headers={"X-Request-ID": "edit"})
                assert updated.status_code == 200 and updated.json()["is_enabled"] is False
                for operation, allowed in (("restrict", ["pull_alerts"]), ("disable", []), ("reset", None)):
                    result = await client.put(
                        f"{path}/capabilities", json={"allowed_capabilities": allowed}, headers={"X-Request-ID": operation}
                    )
                    assert result.status_code == 200 and result.json()["allowed_capabilities"] == allowed
                _observed_1 = await client.post(f"{path}/push/refresh", headers={"X-Request-ID": "refresh"})
                assert _observed_1.status_code == 200
                _observed_2 = await client.delete(path, headers={"X-Request-ID": "delete"})
                assert _observed_2.status_code == 204
                _observed_3 = await client.delete(path, headers={"X-Request-ID": "repeat"})
                assert _observed_3.status_code == 404

            query = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
            rows = (await conn.execute(query)).mappings().all()
            expected = [
                ("create", "create", {"is_enabled": True}),
                ("edit", "update", {"fields": ["is_enabled", "name", "tags"], "is_enabled": False}),
                ("restrict", "update_capabilities", {"allowed_count": 1}),
                ("disable", "update_capabilities", {"allowed_count": 0}),
                ("reset", "update_capabilities", {"allowed_count": None}),
                ("refresh", "refresh_ingest_token", None),
                ("delete", "delete", {"is_enabled": False}),
            ]
            for row, (request_id, action, changes) in zip(rows[:-1], expected, strict=True):
                assert (row["resource"], row["resource_id"]) == ("connector", connector_id)
                assert (row["actor_id"], row["actor_email"]) == (actor, email)
                assert row["action"] == f"connectors:{action}"
                assert row["changes"] == changes
                assert row["metadata"]["request_id"] == request_id
                assert row["metadata"]["auth_method"] == "session"
            # A repeated removal has only the middleware's failed-request record.
            assert rows[-1]["metadata"]["request_id"] == "repeat"
            assert rows[-1]["metadata"]["status_code"] == 404
            assert rows[-1]["changes"] is None
    finally:
        await engine.dispose()
