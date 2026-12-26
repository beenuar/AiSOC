"""Exercise passkey lifecycle history through FastAPI and its audit middleware on PostgreSQL."""

from __future__ import annotations

import os
import uuid
from types import SimpleNamespace

import httpx
import pytest
from app.api.v1 import deps
from app.api.v1.endpoints import passkeys
from app.db import database, rls
from app.main import create_application
from app.middleware import audit_middleware
from app.models.audit import AuditLog
from app.models.tenant import Tenant, User
from fastapi import Request
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


@pytest.mark.asyncio
async def test_registration_and_revocation_share_the_internal_passkey_id(monkeypatch: pytest.MonkeyPatch) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires an explicit test Postgres DSN with migrations applied")
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    email = f"operator-{actor.hex}@example.com"

    async def operator(request: Request) -> deps.CurrentUser:
        return deps._record_authenticated_principal(request, deps.CurrentUser(actor, tenant, "analyst", email))

    verified = SimpleNamespace(credential_id=uuid.uuid4().bytes, credential_public_key=b"fixture", sign_count=0)
    verifier = SimpleNamespace(verify_registration_response=lambda **kwargs: verified)
    monkeypatch.setattr(passkeys, "_import_webauthn", lambda: (verifier, None))
    url, args = database._normalize_async_pg_url(dsn)
    engine = create_async_engine(url, connect_args=args)
    try:
        async with engine.connect() as conn:
            await conn.execute(insert(Tenant).values(id=tenant, name="Passkey test", slug=f"passkey-{tenant.hex}"))
            # Keep the route and middleware commits inside the test transaction.
            sessions = async_sessionmaker(conn, expire_on_commit=False, join_transaction_mode="create_savepoint")
            async with sessions() as db:
                await rls.set_rls_context(db, tenant)
                await db.execute(
                    insert(User).values(id=actor, tenant_id=tenant, email=email, username=actor.hex, hashed_password="x", role="analyst")
                )
                challenge = await passkeys._store_challenge(
                    db, purpose="register", challenge=uuid.uuid4().bytes, user_id=actor, tenant_id=tenant, email_hint=None
                )
            for module in (database, rls, audit_middleware):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            app = create_application()
            app.dependency_overrides[deps.get_current_user] = operator
            query = select(AuditLog).where(AuditLog.tenant_id == tenant).order_by(AuditLog.chain_index)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver/api/v1/passkeys/") as client:
                created = await client.post(
                    "register/finish",
                    json={"challenge": challenge, "credential": {"device_name": "Fixture device"}},
                    headers={"X-Request-ID": "register"},
                )
                assert created.status_code == 200
                internal_id = created.json()["id"]
                path = f"credentials/{internal_id}"
                _observed_1 = await client.delete(path, headers={"X-Request-ID": "revoke"})
                assert _observed_1.status_code == 204
                rows = (await conn.execute(query)).mappings().all()
                assert [row["action"] for row in rows] == ["passkey.registered", "passkey.revoked"]
                for row, request_id in zip(rows, ("register", "revoke"), strict=True):
                    assert row["resource"] == "passkey"
                    assert row["resource_id"] == internal_id
                    assert row["actor_id"] == actor
                    assert row["actor_email"] == email
                    assert row["metadata"]["request_id"] == request_id
                    assert row["changes"] is None

                _observed_2 = await client.delete(path)
                assert _observed_2.status_code == 404
                revocations = await conn.execute(query.where(AuditLog.action == "passkey.revoked"))
                assert revocations.mappings().one() == rows[1]
    finally:
        await engine.dispose()
