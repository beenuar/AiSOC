"""MSSP tenant switching through the shipped app and real PostgreSQL.

The console's switcher used to change an ``X-Tenant-Id`` header the API never
reads: an MSSP analyst saw a customer's name in the top bar while every read
and every action ran in the parent tenant. Switching is now a delegated
session minted from an ``mssp_delegations`` row and re-checked on every
request and every refresh. Only the database is real here; nothing is
substituted between the HTTP request and the rows.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def world():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("delegated session proof requires live PostgreSQL with the API migration chain")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await seed.dispose()
        if required:
            pytest.fail(f"delegated session database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no delegated session database: {type(exc).__name__}")

    from app.core.security import create_access_token
    from app.db.database import engine as app_engine
    from app.main import app

    parent, child, stranger = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    analyst, admin = uuid.uuid4(), uuid.uuid4()
    async with seed.begin() as conn:
        await conn.execute(
            text("INSERT INTO tenants (id, name, slug) VALUES (:i, 'MSSP parent', :s)"), {"i": parent, "s": "p-" + parent.hex}
        )
        await conn.execute(
            text("INSERT INTO tenants (id, name, slug, parent_tenant_id) VALUES (:i, 'Customer child', :s, :p)"),
            {"i": child, "s": "c-" + child.hex, "p": parent},
        )
        await conn.execute(
            text("INSERT INTO tenants (id, name, slug) VALUES (:i, 'Unrelated', :s)"), {"i": stranger, "s": "u-" + stranger.hex}
        )
        # One alert in each tenant, so a read says which tenant it ran in.
        for tenant, title in ((parent, "parent-only alert"), (child, "child-only alert")):
            await conn.execute(
                text(
                    "INSERT INTO alerts (id, tenant_id, title, severity, status, is_synthetic, raw_event) "
                    "VALUES (:i, :t, :title, 'medium', 'new', false, '{}')"
                ),
                {"i": uuid.uuid4(), "t": tenant, "title": title},
            )
        for uid, role in ((analyst, "soc_analyst"), (admin, "tenant_admin")):
            await conn.execute(
                text("INSERT INTO users (id, tenant_id, email, username, hashed_password, role) VALUES (:i, :t, :e, :e, 'x', :r)"),
                {"i": uid, "t": parent, "e": f"{role}-{uid.hex}@example.test", "r": role},
            )

    def home_token(uid: uuid.UUID, role: str) -> str:
        return create_access_token({"sub": str(uid), "tenant_id": str(parent), "role": role, "email": "x@example.test"})

    async def delegate(role: str = "soc_analyst", *, to: uuid.UUID | None = None, expires: datetime | None = None) -> uuid.UUID:
        did = uuid.uuid4()
        async with seed.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO mssp_delegations (id, parent_tenant_id, child_tenant_id, granted_role, expires_at, created_at) "
                    "VALUES (:i, :p, :c, :r, :e, now())"
                ),
                {"i": did, "p": parent, "c": to or child, "r": role, "e": expires},
            )
        return did

    async def revoke(did: uuid.UUID) -> None:
        async with seed.begin() as conn:
            await conn.execute(text("UPDATE mssp_delegations SET revoked_at = now() WHERE id = :i"), {"i": did})

    async def audit_count(tenant: uuid.UUID) -> int:
        async with seed.connect() as conn:
            return (
                await conn.execute(
                    text("SELECT count(*) FROM audit_log WHERE tenant_id = :t AND action = 'mssp.delegated_session.start'"),
                    {"t": tenant},
                )
            ).scalar_one()

    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield {
                "client": client,
                "parent": parent,
                "child": child,
                "stranger": stranger,
                "analyst": home_token(analyst, "soc_analyst"),
                "admin": home_token(admin, "tenant_admin"),
                "delegate": delegate,
                "revoke": revoke,
                "audit_count": audit_count,
            }
    finally:
        await app_engine.dispose()
        async with seed.begin() as conn:
            await conn.execute(text("DELETE FROM mssp_delegations WHERE parent_tenant_id = :p"), {"p": parent})
        await seed.dispose()


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _alerts_seen(client: httpx.AsyncClient, token: str, headers: dict[str, str] | None = None) -> set[str]:
    response = await client.get("/api/v1/alerts?page_size=50", headers={**_auth(token), **(headers or {})})
    assert response.status_code == 200, response.text
    return {item["title"] for item in response.json()["items"]}


async def test_a_header_alone_never_moves_the_session(world) -> None:
    client = world["client"]
    seen = await _alerts_seen(client, world["admin"], {"X-Tenant-Id": str(world["child"])})
    assert seen == {"parent-only alert"}, "the tenant comes from the credential, never a header"


async def test_no_delegation_no_session(world) -> None:
    response = await world["client"].post(f"/api/v1/mssp/children/{world['child']}/session", headers=_auth(world["admin"]))
    assert response.status_code == 404


async def test_a_delegated_session_acts_in_the_child_until_the_delegation_is_revoked(world) -> None:
    client, child = world["client"], world["child"]
    did = await world["delegate"]("soc_analyst")

    started = await client.post(f"/api/v1/mssp/children/{child}/session", headers=_auth(world["analyst"]))
    assert started.status_code == 200, started.text
    body = started.json()
    assert (body["tenant_id"], body["role"], body["tenant_name"]) == (str(child), "soc_analyst", "Customer child")
    assert await _alerts_seen(client, body["access_token"]) == {"child-only alert"}
    assert await world["audit_count"](world["parent"]) == 1
    assert await world["audit_count"](child) == 1

    refreshed = await client.post("/api/v1/auth/refresh", json={"refresh_token": body["refresh_token"]})
    assert refreshed.status_code == 200, refreshed.text
    assert await _alerts_seen(client, refreshed.json()["access_token"]) == {"child-only alert"}, "refresh keeps the tenant"

    await world["revoke"](did)
    assert (await client.get("/api/v1/alerts", headers=_auth(body["access_token"]))).status_code == 401
    assert (await client.post("/api/v1/auth/refresh", json={"refresh_token": body["refresh_token"]})).status_code == 401
    # The person's own session is untouched.
    assert await _alerts_seen(client, world["analyst"]) == {"parent-only alert"}


async def test_an_expired_delegation_starts_nothing(world) -> None:
    await world["delegate"]("soc_analyst", expires=datetime.now(UTC) - timedelta(minutes=1))
    response = await world["client"].post(f"/api/v1/mssp/children/{world['child']}/session", headers=_auth(world["admin"]))
    assert response.status_code == 404


async def test_a_delegation_cannot_lift_a_user_above_their_own_role(world) -> None:
    await world["delegate"]("tenant_admin")
    response = await world["client"].post(f"/api/v1/mssp/children/{world['child']}/session", headers=_auth(world["analyst"]))
    assert response.status_code == 404
    assert "does not cover" in response.json()["detail"]


async def test_a_delegation_to_a_tenant_outside_the_portfolio_is_refused(world) -> None:
    await world["delegate"]("soc_analyst", to=world["stranger"])
    response = await world["client"].post(f"/api/v1/mssp/children/{world['stranger']}/session", headers=_auth(world["admin"]))
    assert response.status_code == 404


async def test_a_delegated_session_cannot_start_another(world) -> None:
    await world["delegate"]("soc_analyst")
    first = await world["client"].post(f"/api/v1/mssp/children/{world['child']}/session", headers=_auth(world["admin"]))
    assert first.status_code == 200
    nested = await world["client"].post(f"/api/v1/mssp/children/{world['child']}/session", headers=_auth(first.json()["access_token"]))
    assert nested.status_code in (401, 403)
