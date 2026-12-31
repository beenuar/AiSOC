"""Marketplace receipts and installed state through FastAPI and PostgreSQL."""

from __future__ import annotations

import os
import uuid
from datetime import datetime

import httpx
import pytest
import pytest_asyncio
from app.api.v1 import deps
from app.api.v1.endpoints import marketplace
from app.db import database, rls
from app.main import create_application
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.tenant import Tenant, User
from fastapi import Request
from sqlalchemy import insert, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

PATH = "/api/v1/marketplace/install"
ITEM = {"id": "fixture-item", "type": "plugin"}


@pytest_asyncio.fixture
async def market(monkeypatch: pytest.MonkeyPatch):
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant = uuid.uuid4()
    first, second = uuid.uuid4(), uuid.uuid4()
    operators = {
        name: deps.CurrentUser(actor, tenant, "admin", f"operator-{actor.hex}@example.com")
        for name, actor in (("first", first), ("second", second))
    }
    service = deps.CurrentUser(tenant, tenant, "api_service", "api-key:fixture", scopes=["settings:write"], api_key_prefix="fixture")

    async def operator(request: Request) -> deps.CurrentUser:
        name = request.headers.get("X-Fixture-Actor", "first")
        return deps._record_authenticated_principal(request, service if name == "service" else operators[name])

    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Marketplace", slug=f"market-{tenant.hex}"))
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            async with sessions.begin() as db:
                await rls.set_rls_context(db, tenant)
                for user in operators.values():
                    await db.execute(
                        insert(User).values(
                            id=user.user_id,
                            tenant_id=tenant,
                            email=user.email,
                            username=user.user_id.hex,
                            hashed_password="x",
                            role="admin",
                        )
                    )
            for module in (database, rls, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            item = {**ITEM, "version": "1.0", "sha256": "a" * 64}
            monkeypatch.setattr(marketplace, "_load_index", lambda: {"items": [item]})
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = operator
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                yield client, conn, tenant, second, item
    finally:
        await engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize("actor", ["second", "service"])
async def test_install_receipt_matches_saved_operator(market, actor: str) -> None:
    client, conn, tenant, second, item = market
    if actor == "second":
        first = await client.post(PATH, json=ITEM)
        assert first.status_code == 200
        assert first.json()["already_installed"] is False
        item.update(version="2.0", sha256="b" * 64)
    installed = await client.post(PATH, json=ITEM, headers={"X-Fixture-Actor": actor})
    assert installed.status_code == 200
    receipt = installed.json()
    assert receipt["already_installed"] is (actor == "second")
    assert receipt["installed_by"] == (f"operator-{second.hex}@example.com" if actor == "second" else "api-key:fixture")
    query = text("SELECT id, installed_by, installed_at, version, image_digest FROM marketplace_installs WHERE tenant_id = :tenant")
    row = (await conn.execute(query, {"tenant": tenant})).one()
    assert row.installed_by == (second if actor == "second" else None)
    assert row.installed_at == datetime.fromisoformat(receipt["installed_at"])
    assert row.version == receipt["version"] == item["version"]
    assert row.image_digest == receipt["content_sha256"] == item["sha256"]
    events = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
    rows = (await conn.execute(events)).mappings().all()
    assert len(rows) == (2 if actor == "second" else 1)
    for index, event in enumerate(rows):
        assert event["action"] == "marketplace.install"
        assert event["resource_id"] == str(row.id)
        assert event["changes"] == {"item_type": "plugin", "already_installed": bool(index)}
    assert rows[-1]["actor_id"] == row.installed_by
    assert rows[-1]["actor_email"] == receipt["installed_by"]


@pytest.mark.asyncio
async def test_uninstall_matches_the_installed_type(market) -> None:
    client, conn, tenant, _, _ = market
    installed = await client.post(PATH, json=ITEM)
    assert installed.status_code == 200
    wrong_type = await client.delete(PATH, params={**ITEM, "type": "playbook"})
    assert wrong_type.status_code == 404
    listing = await client.get("/api/v1/marketplace/installed")
    assert listing.json()["total"] == 1
    assert listing.json()["items"][0]["type"] == "plugin"
    removed = await client.delete(PATH, params=ITEM)
    assert removed.status_code == 200
    assert removed.json() == {**ITEM, "status": "uninstalled"}
    retry = await client.delete(PATH, params=ITEM)
    assert retry.status_code == 404
    empty = await client.get("/api/v1/marketplace/installed")
    assert empty.json() == {"items": [], "total": 0}
    query = select(AuditLog).where(AuditLog.tenant_id == tenant, AuditLog.resource == "marketplace_install").order_by(AuditLog.chain_index)
    created, deleted = (await conn.execute(query)).mappings().all()
    assert deleted["action"] == "marketplace.uninstall"
    assert deleted["resource_id"] == created["resource_id"]
    assert deleted["changes"] == {"item_type": "plugin"}
