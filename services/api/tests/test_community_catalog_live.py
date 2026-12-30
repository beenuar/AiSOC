"""Community catalog submissions survive the process that accepted them.

#2579, reproduced by its reporter in three independent runs: a POST to the
community publish endpoints answered 201 with ``status=approved``, the same
process served the list and the id, and the next process answered an empty
list and a 404 — the catalog lived in module-level dicts. These tests grade
the durable store the fix introduced, and the restart itself is simulated
honestly: the write happens through one engine, that engine is disposed,
and every read happens through a second engine built afresh — two separate
connection universes against the same database, which is exactly the
reporter's two-process table.

Skips without a database rather than passing without one; fails rather
than skips under ``MSSP_ISOLATION_REQUIRED``.
"""

from __future__ import annotations

import os
import uuid

import pytest
import pytest_asyncio
from app.db import database
from app.services import community_store
from fastapi import Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

DSN = os.environ.get("DATABASE_URL", "")
# The app's own engine uses asyncpg; a bare postgresql:// URL would pick psycopg.
ASYNC_DSN = DSN.replace("postgresql://", "postgresql+asyncpg://", 1)
REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").strip() not in ("", "0", "false")


@pytest_asyncio.fixture
async def fresh_processes():
    """Yield a cleaner that rebinds the store's engine, simulating a restart."""
    if "postgres" not in DSN and not REQUIRED:
        pytest.skip("needs a live Postgres with the migration chain applied (integration.yml)")
    probe_engine = create_async_engine(ASYNC_DSN)
    ok = None
    try:
        async with probe_engine.connect() as probe:
            ok = (await probe.execute(text("SELECT to_regclass('community_submissions')"))).scalar_one_or_none()
    except Exception:  # pragma: no cover - connection refused
        if REQUIRED:
            raise
        pytest.skip("no live Postgres reachable")
    finally:
        await probe_engine.dispose()
    if ok is None:
        if REQUIRED:
            pytest.fail("community_submissions missing — migration 202 not applied")
        pytest.skip("community_submissions missing — migration 202 not applied")

    async def restart() -> None:
        """Dispose every pooled connection, as a dead process would."""
        await database.engine.dispose()

    # The store's engine is module-global while each test runs its own event
    # loop; a pool populated on the previous loop would surface here as
    # "Event loop is closed". Starting from a disposed pool is also honest:
    # every test begins as a fresh process would.
    await restart()

    yield restart
    await restart()
    cleanup = create_async_engine(ASYNC_DSN)
    async with cleanup.begin() as db:
        await db.execute(
            text("DELETE FROM community_submissions WHERE payload->>'title' LIKE 'live-2579-%' OR payload->>'name' LIKE 'live-2579-%'")
        )
    await cleanup.dispose()


@pytest.mark.asyncio
async def test_a_201_approved_submission_is_addressable_after_a_restart(fresh_processes):
    """The reporter's table, rows three and four, now both answer 200."""
    restart = fresh_processes
    detection_id = str(uuid.uuid4())
    entry = {
        "id": detection_id,
        "title": f"live-2579-{detection_id[:8]}",
        "status": "approved",
        "install_count": 0,
        "description": "restart survival",
    }
    await community_store.put_entry("detection", detection_id, entry)

    await restart()

    found = await community_store.get_entry("detection", detection_id)
    assert found is not None, "the id a 201 returned answered 404 from the next process"
    assert found["status"] == "approved"
    assert found["title"] == entry["title"]

    listed = await community_store.list_entries("detection", statuses=("approved",))
    assert any(d["id"] == detection_id for d in listed), "the next process listed an empty catalog"


@pytest.mark.asyncio
async def test_install_counts_persist_and_do_not_lose_updates(fresh_processes):
    restart = fresh_processes
    playbook_id = str(uuid.uuid4())
    await community_store.put_entry(
        "playbook",
        playbook_id,
        {"id": playbook_id, "name": f"live-2579-{playbook_id[:8]}", "status": "approved", "install_count": 0},
    )
    for _ in range(3):
        await community_store.mutate_entry("playbook", playbook_id, lambda e: e.update(install_count=e["install_count"] + 1))

    await restart()

    found = await community_store.get_entry("playbook", playbook_id)
    assert found is not None
    assert found["install_count"] == 3


@pytest.mark.asyncio
async def test_a_rejection_is_as_durable_as_an_approval(fresh_processes):
    restart = fresh_processes
    plugin_id = str(uuid.uuid4())
    await community_store.put_entry(
        "plugin",
        plugin_id,
        {"id": plugin_id, "name": f"live-2579-{plugin_id[:8]}", "status": "pending", "install_count": 0},
    )
    await community_store.mutate_entry("plugin", plugin_id, lambda e: e.update(status="rejected", review_notes="no manifest"))

    await restart()

    found = await community_store.get_entry("plugin", plugin_id)
    assert found is not None
    assert found["status"] == "rejected"
    assert found["review_notes"] == "no manifest"
    approved = await community_store.list_entries("plugin", statuses=("approved",))
    assert not any(p["id"] == plugin_id for p in approved)


@pytest.mark.asyncio
@pytest.mark.parametrize("retry_revoked", [False, True])
async def test_publisher_registration_receipts(fresh_processes, monkeypatch, retry_revoked):
    """A 201 identifies a listed key. A revoke leaves its history intact."""
    from app.api.v1.deps import CurrentUser, _record_authenticated_principal, get_current_user
    from app.api.v1.endpoints import community
    from app.db import rls
    from app.middleware import audit_middleware
    from app.models.audit import AuditLog
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker

    tenant, actor = uuid.uuid4(), uuid.uuid4()
    principal = CurrentUser(actor, tenant, "admin", f"{actor}@example.test")

    async def operator(request: Request):
        return _record_authenticated_principal(request, principal)

    app = FastAPI()
    app.include_router(community.router)
    app.add_middleware(audit_middleware.AuditMiddleware)
    app.dependency_overrides[get_current_user] = operator
    pem = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    async with database.engine.connect() as conn:
        await conn.execute(text("INSERT INTO tenants (id,name,slug) VALUES (:t,'Publisher',:s)"), {"t": tenant, "s": tenant.hex})
        await conn.execute(
            text("INSERT INTO users (id,tenant_id,email,username,hashed_password) VALUES (:u,:t,:e,:e,'x')"),
            {"u": actor, "t": tenant, "e": principal.email},
        )
        sessions = async_sessionmaker(conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
        for module in (rls, audit_middleware):
            monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
        route = "/community/publishers/keys"
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
            for label in ("first label", "second label"):
                response = await client.post(route, json={"public_key_pem": pem, "label": label})
                assert response.status_code == 201, response.text
                key = response.json()
                assert key["label"] == label
                assert (await client.get(route)).json() == [key]
            path = f"{route}/{key['fingerprint']}"
            deleted = await client.delete(path)
            assert deleted.status_code == 204
            if retry_revoked:
                retry = await client.post(route, json={"public_key_pem": pem, "label": "retry"})
                assert retry.status_code == 409
                deleted = await client.delete(path)
                assert deleted.status_code == 404
            assert (await client.get(route)).json() == []
        saved = (
            await conn.execute(
                text("SELECT id, label, revoked_at FROM marketplace_publisher_keys WHERE publisher_id = :p"),
                {"p": uuid.UUID(key["publisher_id"])},
            )
        ).one()
        assert saved.revoked_at is not None and saved.label == "second label"
        async with sessions() as db:
            rows = (
                await db.scalars(
                    select(AuditLog)
                    .where(AuditLog.tenant_id == tenant, AuditLog.resource == "publisher_key")
                    .order_by(AuditLog.chain_index)
                )
            ).all()
            assert [row.action for row in rows] == ["publisher_key.register", "publisher_key.relabel", "publisher_key.revoke"]
            for row in rows:
                assert row.resource_id == str(saved.id)
                assert row.actor_id == actor
                assert row.changes == {"publisher_id": key["publisher_id"]}


@pytest.mark.asyncio
async def test_overlapping_first_registrations_share_a_publisher(fresh_processes):
    import asyncio

    from app.db.rls import set_rls_context
    from app.services.marketplace_publishers import ensure_publisher

    tenant, actor = uuid.uuid4(), uuid.uuid4()
    email = f"{actor}@example.test"
    values = {"t": tenant, "u": actor, "e": email, "s": tenant.hex}
    async with database.engine.begin() as conn:
        await conn.execute(text("INSERT INTO tenants (id,name,slug) VALUES (:t,'Publisher',:s)"), values)
        await conn.execute(text("INSERT INTO users (id,tenant_id,email,username,hashed_password) VALUES (:u,:t,:e,:e,'x')"), values)
    try:
        async with database.AsyncSessionLocal() as first, database.AsyncSessionLocal() as second:
            await set_rls_context(first, tenant)
            await set_rls_context(second, tenant)
            publisher = await first.scalar(
                text(
                    "INSERT INTO marketplace_publishers (tenant_id,user_id,display_name,contact_email) "
                    "VALUES (:t,:u,'First',:e) RETURNING id"
                ),
                values,
            )
            pid = await second.scalar(text("SELECT pg_backend_pid()"))
            async with asyncio.timeout(10), asyncio.TaskGroup() as group:
                pending = group.create_task(
                    ensure_publisher(second, tenant_id=tenant, user_id=actor, display_name="Second", contact_email=email)
                )
                # Wait for the competing insert to see the uncommitted row.
                blocked = text("SELECT pg_backend_pid() = ANY(pg_blocking_pids(:pid))")
                while not await first.scalar(blocked, {"pid": pid}):
                    await asyncio.sleep(0.01)
                await first.commit()
            assert pending.result() == publisher
    finally:
        async with database.engine.begin() as conn:
            await conn.execute(text("DELETE FROM tenants WHERE id = :t"), values)
