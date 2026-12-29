"""Outbound webhook settings through FastAPI and AuditMiddleware, without a receiver or a vault."""

from __future__ import annotations

import os
import uuid
from types import SimpleNamespace

import httpx
import pytest
import pytest_asyncio
from app.api.v1 import deps
from app.api.v1.endpoints import outbound_webhooks
from app.db import database, rls
from app.main import create_application
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.outbound_webhook import OutboundDelivery, OutboundWebhook
from app.models.tenant import Tenant, User
from app.services import outbound_webhooks as delivery_service
from fastapi import Request
from sqlalchemy import insert, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


@pytest_asyncio.fixture
async def destination(monkeypatch: pytest.MonkeyPatch):
    dsn = os.getenv("DATABASE_URL", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    email = f"operator-{actor.hex}@example.com"

    async def operator(request: Request) -> deps.CurrentUser:
        user = deps.CurrentUser(actor, tenant, "admin", email)
        return deps._record_authenticated_principal(request, user)

    # No DNS lookup or live signing material.
    monkeypatch.setattr(outbound_webhooks, "validate_outbound_url", lambda url: url)
    monkeypatch.setattr(outbound_webhooks, "secrets", SimpleNamespace(token_urlsafe=lambda _: "test-marker"))
    markers = iter(("initial", "replacement"))
    vault = SimpleNamespace(encrypt_dict=lambda _: {"secret": next(markers)}, decrypt_dict=lambda _: {"secret": "test-marker"})
    monkeypatch.setattr(delivery_service, "get_vault", lambda: vault)
    monkeypatch.setattr(delivery_service, "validate_outbound_url", lambda url: url)
    monkeypatch.setattr(outbound_webhooks, "get_vault", lambda: vault)
    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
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
            await conn.execute(insert(Tenant).values(id=tenant, name="Webhook test", slug=f"hooks-{tenant.hex}"))
            await conn.execute(
                insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="admin")
            )
            # Roll back the route and middleware commits together when the connection closes.
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            for module in (rls, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = operator
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                path = "/api/v1/outbound-webhooks"
                destination = {"name": "Synthetic receiver", "url": str(client.base_url.join("inbox"))}
                created = await client.post(path, json=destination, headers={"X-Request-ID": "create"})
                assert created.status_code == 201
                lookup = select(OutboundWebhook.id).where(OutboundWebhook.tenant_id == tenant)
                webhook_id = await conn.scalar(lookup)
                assert webhook_id is not None
                yield client, conn, tenant, actor, email, webhook_id
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_destination_changes_have_one_audit_row_per_request(destination) -> None:
    client, conn, tenant, actor, email, webhook_id = destination
    lookup = select(OutboundWebhook.id).where(OutboundWebhook.tenant_id == tenant)
    path = f"/api/v1/outbound-webhooks/{webhook_id}"
    edit = {"event_types": ["case.created", "case.closed"], "enabled": True}
    for request_id in ("edit", "repeat"):
        response = await client.patch(path, json=edit, headers={"X-Request-ID": request_id})
        assert response.status_code == 200
        assert response.json()["enabled"] is True
    rotated = await client.post(f"{path}/rotate-secret", headers={"X-Request-ID": "rotate"})
    assert rotated.status_code == 200
    removed = await client.delete(path, headers={"X-Request-ID": "delete"})
    assert removed.status_code == 204
    assert await conn.scalar(lookup) is None

    active = {"enabled": True, "event_type_count": 2, "all_events": False}
    expected = [
        ("create", "create", {"enabled": False, "event_type_count": 0, "all_events": True}),
        ("edit", "update", {**active, "changed_fields": ["event_types", "enabled"]}),
        ("repeat", "update", {**active, "changed_fields": []}),
        ("rotate", "rotate_secret", active),
        ("delete", "delete", active),
    ]
    query = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
    rows = (await conn.execute(query)).mappings().all()
    assert len(rows) == len(expected)
    for row, (request_id, operation, changes) in zip(rows, expected, strict=True):
        assert row["action"] == f"outbound_webhook.{operation}"
        assert row["actor_id"] == actor
        assert row["actor_email"] == email
        assert row["metadata"]["request_id"] == request_id
        assert row["metadata"]["auth_method"] == "session"
        assert row["resource"] == "outbound_webhook"
        assert row["resource_id"] == str(webhook_id)
        assert row["changes"] == changes


@pytest.mark.asyncio
async def test_manual_replay_records_each_result_without_reusing_the_last_http_code(destination, monkeypatch) -> None:
    client, conn, tenant, actor, _, webhook_id = destination
    enabled = await client.patch(f"/api/v1/outbound-webhooks/{webhook_id}", json={"enabled": True})
    assert enabled.status_code == 200
    delivery = uuid.uuid4()
    await conn.execute(
        insert(OutboundDelivery).values(
            id=delivery,
            tenant_id=tenant,
            webhook_id=webhook_id,
            event_type="case.created",
            payload={"title": "private marker"},
            status="dead",
            attempts=6,
            last_status_code=503,
        )
    )
    attempts = []

    def receive(request: httpx.Request) -> httpx.Response:
        attempts.append(request.content)
        if len(attempts) == 1:
            raise httpx.ConnectError("offline marker", request=request)
        return httpx.Response(204)

    async with httpx.AsyncClient(transport=httpx.MockTransport(receive)) as receiver:

        async def send(row, webhook):
            return await delivery_service.attempt_delivery(row, webhook, client=receiver)

        monkeypatch.setattr(outbound_webhooks, "attempt_delivery", send)
        path = f"/api/v1/outbound-webhooks/deliveries/{delivery}/replay"
        # Interleave another manual replay immediately after the first commit.
        # Re-reading the row at that point would return attempt eight to both callers.
        commit = AsyncSession.commit
        replies = []

        async def commit_then_replay(session):
            await commit(session)
            if len(attempts) == 1:
                monkeypatch.setattr(AsyncSession, "commit", commit)
                replies.append(await client.post(path, headers={"X-Request-ID": "online"}))

        monkeypatch.setattr(AsyncSession, "commit", commit_then_replay)
        first = await client.post(path, headers={"X-Request-ID": "offline"})
        assert first.status_code == 200
        assert first.json()["attempts"] == 7
        assert first.json()["status"] == "dead"
        assert first.json()["last_status_code"] is None
        (second,) = replies
        assert second.status_code == 200
        assert second.json()["attempts"] == 8
        assert second.json()["status"] == "delivered"
        assert second.json()["last_status_code"] == 204
        assert len(attempts) == 2 and attempts[0] == attempts[1]

    query = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
    _, _, offline, online = (await conn.execute(query)).mappings().all()
    for row, request_id, attempt, status, code in [(offline, "offline", 7, "dead", None), (online, "online", 8, "delivered", 204)]:
        assert row["action"] == "outbound_webhook.replay"
        assert row["resource"] == "outbound_delivery"
        assert row["resource_id"] == str(delivery)
        assert row["actor_id"] == actor
        assert row["metadata"]["request_id"] == request_id
        assert row["changes"] == {"webhook_id": str(webhook_id), "attempt": attempt, "status": status, "status_code": code}
        assert row["entry_hash"]
