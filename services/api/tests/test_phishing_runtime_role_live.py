"""Phishing reports become campaigns under the role production connects as.

`aisoc_phishing_campaigns` and its recipient ledger carry the strict policy
`WITH CHECK (tenant_id = current_tenant_id())`. Three writers inserted into
them through sessions that never bind a tenant: `POST /phishing/reports` (a
plain `DBSession`), and both doors of the intake worker, which run on a
deliberately cross-tenant session. Under the `aisoc_app` runtime role every
one of those inserts is refused. The endpoint answered 500 for any reported
message with a recipient; the worker counted each refusal into a list of
errors, and in the vendor-alert sweep the first refusal aborted the
transaction, so every later alert in the batch failed with it.

Nothing showed it because the suites that touch these tables connected as
the owner, which bypasses RLS. These run the shipped endpoint and the shipped
worker on `DATABASE_URL`, which in `integration.yml` is the NOBYPASSRLS
runtime role, and read the result back as the owner.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

RUNTIME_DSN = os.environ.get("DATABASE_URL", "")
OWNER_DSN = os.environ.get("DATABASE_MIGRATION_URL", "")
REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")


def _asyncpg(dsn: str) -> str:
    return dsn.replace("postgresql://", "postgresql+asyncpg://", 1)


@pytest_asyncio.fixture
async def owner():
    if "postgres" not in RUNTIME_DSN or "postgres" not in OWNER_DSN:
        if REQUIRED:
            pytest.fail("needs DATABASE_URL (runtime role) and DATABASE_MIGRATION_URL (owner) against live PostgreSQL")
        pytest.skip("needs live PostgreSQL as the runtime role and as the owner (integration.yml)")
    engine = create_async_engine(_asyncpg(OWNER_DSN))
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
            bypass = (await conn.execute(text("SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user"))).scalar()
    except Exception as exc:
        await engine.dispose()
        if REQUIRED:
            pytest.fail(f"no database answered at DATABASE_MIGRATION_URL: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database ({type(exc).__name__})")
    runtime = create_async_engine(_asyncpg(RUNTIME_DSN))
    async with runtime.connect() as conn:
        runtime_bypass = (await conn.execute(text("SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname = current_user"))).scalar()
    await runtime.dispose()
    if runtime_bypass:
        # A runtime role that bypasses RLS proves nothing about the policy.
        pytest.fail("DATABASE_URL connects as a role that bypasses RLS; point it at the runtime role")
    del bypass
    tenant = uuid.uuid4()
    async with engine.begin() as conn:
        await conn.execute(
            text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'phishing runtime role', :slug)"),
            {"id": tenant, "slug": f"phish-rr-{tenant.hex}"},
        )
    try:
        yield engine, tenant
    finally:
        async with engine.begin() as conn:
            for table in ("aisoc_phishing_campaign_recipients", "aisoc_phishing_campaigns", "aisoc_phishing_submissions", "alerts"):
                await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id = :t"), {"t": tenant})  # noqa: S608 - fixed table names
        from app.db.database import engine as app_engine

        await app_engine.dispose()
        await engine.dispose()


async def _campaigns(engine, tenant: uuid.UUID) -> list[tuple[str, int]]:
    async with engine.connect() as conn:
        rows = await conn.execute(
            text("SELECT sender, recipient_count FROM aisoc_phishing_campaigns WHERE tenant_id = :t ORDER BY sender"), {"t": tenant}
        )
        return [(r[0], int(r[1])) for r in rows]


async def test_the_report_endpoint_creates_the_campaign(owner) -> None:
    engine, tenant = owner
    from app.api.v1.deps import CurrentUser, get_current_user
    from app.main import app

    principal = CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=tenant,
        role="analyst",
        email="reporter@example.test",
        resolved_permissions=frozenset({"cases:read", "cases:write"}),
    )
    graph_message = {
        "id": "AAMk-runtime-role",
        "internetMessageId": f"<{uuid.uuid4().hex}@phish.example.net>",
        "subject": "Invoice overdue",
        "from": {"emailAddress": {"address": "billing@phish.example.net"}},
        "toRecipients": [{"emailAddress": {"address": f"user{i}@example.com"}} for i in range(3)],
        "body": {"contentType": "text", "content": "Pay now at https://phish.example.net/pay"},
        "receivedDateTime": datetime.now(UTC).isoformat(),
    }
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: principal
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            response = await client.post("/api/v1/phishing/reports", json={"source": "m365_graph", "payload": graph_message})
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["campaign_id"] is not None
    assert [count for _, count in await _campaigns(engine, tenant)] == [3]


async def test_the_vendor_alert_sweep_records_every_alert(owner) -> None:
    engine, tenant = owner
    now = datetime.now(UTC)
    async with engine.begin() as conn:
        for index in range(2):
            raw = {
                "sender": f"sender{index}@phish.example.net",
                "recipients": [f"victim{index}@example.com"],
                "subject": f"Proofpoint {index}",
                "messageID": f"<pp-{uuid.uuid4().hex}@phish.example.net>",
                "messageTime": now.isoformat(),
            }
            await conn.execute(
                text("""INSERT INTO alerts (id, tenant_id, title, severity, status, connector_type, raw_event,
                                            event_time, first_seen, last_seen, created_at, updated_at)
                        VALUES (:id, :t, 'phish', 'high', 'new', 'proofpoint', CAST(:raw AS jsonb), :ts, :ts, :ts, :ts, :ts)"""),
                {"id": uuid.uuid4(), "t": tenant, "raw": json.dumps(raw), "ts": now},
            )

    from app.workers import phishing_report_intake

    report = await phishing_report_intake.run_once()

    assert not [e for e in report.errors if "vendor" in e], report.errors
    assert await _campaigns(engine, tenant) == [("sender0@phish.example.net", 1), ("sender1@phish.example.net", 1)]


async def test_retrying_a_vip_registration_returns_the_persisted_id(owner, monkeypatch) -> None:
    from app.api.v1.deps import CurrentUser, get_current_user
    from app.main import app

    engine, tenant = owner
    actor = uuid.uuid4()
    email = f"{actor.hex}@example.test"
    async with engine.begin() as conn:
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:u, :t, :e, :e, 'x')"),
            {"u": actor, "t": tenant, "e": email},
        )
    user = CurrentUser(actor, tenant, "admin", email)
    monkeypatch.setitem(app.dependency_overrides, get_current_user, lambda: user)
    path = "/api/v1/phishing/vips"
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            first = await client.post(path, json={"display_name": "First", "email": "VIP@example.test"})
            retry = await client.post(path, json={"display_name": "Retry", "email": "vip@example.test"})
            assert first.status_code == retry.status_code == 201
            saved = (await client.get(path)).json()
            assert saved == [{"id": first.json()["id"], "display_name": "First", "email": "vip@example.test"}]
            assert retry.json()["id"] == saved[0]["id"]
            removed = await client.delete(f"{path}/{retry.json()['id']}")
            assert removed.status_code == 204
            assert (await client.get(path)).json() == []
    finally:
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM tenant_vips WHERE tenant_id = :t"), {"t": tenant})
            await conn.execute(text("DELETE FROM users WHERE tenant_id = :t AND id = :u"), {"t": tenant, "u": actor})
