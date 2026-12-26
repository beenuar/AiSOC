"""Inbox token lifecycle through FastAPI and its audit middleware on PostgreSQL."""

from __future__ import annotations

import os
import uuid

import httpx
import pytest
from app.api.v1 import deps
from app.api.v1.endpoints import inbox
from app.db import database, rls
from app.db.rls import set_rls_context
from app.main import create_application
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.tenant import Tenant, User
from fastapi import Request
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.asyncio
@pytest.mark.parametrize("service_key", [False, True])
async def test_inbox_rotation_links_the_two_display_fingerprints(monkeypatch: pytest.MonkeyPatch, service_key: bool) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    tokens = iter((f"fixture-{tenant.hex}-original", f"fixture-{tenant.hex}-replaced"))
    monkeypatch.setattr(inbox, "_generate_inbox_token", lambda: next(tokens))
    email = "api-key:fixture" if service_key else f"operator-{actor.hex}@example.com"

    async def operator(request: Request) -> deps.CurrentUser:
        if service_key:
            user = deps.CurrentUser(
                tenant, tenant, "api_service", email, scopes=["connectors:write", "connectors:read"], api_key_prefix="fixture"
            )
        else:
            user = deps.CurrentUser(actor, tenant, "admin", email)
        return deps._record_authenticated_principal(request, user)

    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Inbox test", slug=f"inbox-{tenant.hex}"))
            # Keep both audit writers' commits inside the transaction rolled back on connection close.
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            async with sessions.begin() as db:
                await set_rls_context(db, tenant)
                if not service_key:
                    await db.execute(
                        insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="admin")
                    )
            for module in (rls, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = operator
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                path = "/api/v1/inbox/tokens"
                body = {"template_id": "generic-json", "label": "Private label", "hmac_secret": "synthetic-fixture-only"}
                minted = await client.post(path, json=body, headers={"X-Request-ID": "mint"})
                assert minted.status_code == 201
                old = (await client.get(path)).json()[0]["fingerprint"]
                assert old == "...original"
                rotated = await client.post(f"{path}/{old}/rotate", headers={"X-Request-ID": "rotate"})
                assert rotated.status_code == 200
                new = "...replaced"
                assert rotated.json()["token"].endswith(new[3:])
                revoked = await client.delete(f"{path}/{new}", headers={"X-Request-ID": "revoke"})
                assert revoked.status_code == 204

                query = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
                events = (await conn.execute(query)).mappings().all()
                assert len(events) == 3
                if not service_key:
                    _observed_1 = await client.delete(f"{path}/{new}")
                    assert _observed_1.status_code == 404
                    revocations = await conn.execute(query.where(AuditLog.action == "inbox_token.revoke"))
                    assert revocations.mappings().one() == events[-1]

            for row, verb, fingerprint in zip(events, ("mint", "rotate", "revoke"), (old, new, new), strict=True):
                assert row["action"] == f"inbox_token.{verb}"
                assert row["resource"] == "inbox_token"
                assert row["resource_id"] == fingerprint
                assert row["actor_id"] == (None if service_key else actor)
                assert row["actor_email"] == email
                assert row["metadata"]["request_id"] == verb
                assert row["metadata"]["auth_method"] == ("api_key" if service_key else "session")
                changes = {"template_id": "generic-json"}
                if verb == "rotate":
                    changes["previous_fingerprint"] = old
                assert row["changes"] == changes
                for value in (minted.json()["token"], rotated.json()["token"], body["label"], body["hmac_secret"]):
                    assert value not in str(row)
    finally:
        await engine.dispose()
