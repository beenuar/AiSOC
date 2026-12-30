"""Confirmed playbook changes land in the tenant's audit history, live (#2705).

Drives ``POST /api/v1/playbook-steps/change-history`` through the shipped app
against migrated PostgreSQL, as the agents service delivers to it:

* one audit event per entry, with identifiers only;
* the same entry delivered again, or twice at once, is recorded once;
* create, edit and delete after edit each keep their own event;
* the operator is named only when that user belongs to the tenant;
* a session is refused whatever it holds, and so is a caller without the
  service token;
* one tenant's entries never appear in another tenant's history.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import UTC, datetime

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
SERVICE_TOKEN = "playbook-history-service-token"
SERVICE = {"X-AiSOC-Service-Token": SERVICE_TOKEN}
PATH = "/api/v1/playbook-steps/change-history"


class _Ctx:
    def __init__(self, owner, client, tenant, other, users) -> None:
        self.owner = owner
        self.client = client
        self.tenant = tenant
        self.other = other
        self.users = users


async def _user(conn, tenant: uuid.UUID) -> uuid.UUID:
    user_id = uuid.uuid4()
    await conn.execute(
        text(
            "INSERT INTO users (id, tenant_id, email, username, hashed_password, role, is_active) "
            "VALUES (:id, :t, :email, :username, :pw, 'tenant_admin', TRUE)"
        ),
        {
            "id": user_id,
            "t": tenant,
            "email": f"pb-{user_id.hex[:8]}@example.test",
            "username": f"pb-{user_id.hex[:8]}",
            "pw": "x" * 60,
        },
    )
    return user_id


@pytest_asyncio.fixture
async def ctx(monkeypatch):
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("needs live PostgreSQL with the API migration chain")
        pytest.skip("needs live PostgreSQL with the API migration chain (integration.yml)")
    owner = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with owner.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await owner.dispose()
        if REQUIRED:
            pytest.fail(f"no database answered: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database ({type(exc).__name__})")

    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", SERVICE_TOKEN)
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other = uuid.uuid4(), uuid.uuid4()
    users: dict[uuid.UUID, uuid.UUID] = {}
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'playbook history', :slug)"),
                {"id": t, "slug": f"pbh-{t.hex}"},
            )
            users[t] = await _user(conn, t)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        try:
            yield _Ctx(owner, client, tenant, other, users)
        finally:
            await app_engine.dispose()
            await owner.dispose()


def _entry(tenant: uuid.UUID, **overrides) -> dict:
    body = {
        "entry_id": str(uuid.uuid4()),
        "tenant_id": str(tenant),
        "actor_id": None,
        "playbook_id": "pb-history",
        "operation": "create",
        "revision": 1,
        "request_id": "req-1",
        "occurred_at": datetime.now(UTC).isoformat(),
    }
    body.update(overrides)
    return body


async def _history(c: _Ctx, tenant: uuid.UUID, playbook_id: str = "pb-history") -> list[dict]:
    async with c.owner.connect() as conn:
        rows = await conn.execute(
            text(
                "SELECT action, actor_id, resource_id, changes FROM audit_log "
                "WHERE tenant_id = :t AND resource = 'playbook' AND resource_id = :p ORDER BY chain_index"
            ),
            {"t": tenant, "p": playbook_id},
        )
        return [dict(r._mapping) for r in rows]


async def test_create_edit_and_delete_after_edit_each_keep_one_event(ctx) -> None:
    actor = ctx.users[ctx.tenant]
    for revision, operation in enumerate(("create", "update", "delete"), start=1):
        response = await ctx.client.post(
            PATH,
            headers=SERVICE,
            json=_entry(ctx.tenant, operation=operation, revision=revision, actor_id=str(actor)),
        )
        assert response.status_code == 200, response.text
        assert response.json()["recorded"] is True

    history = await _history(ctx, ctx.tenant)
    assert [h["action"] for h in history] == ["playbook.created", "playbook.updated", "playbook.deleted"]
    assert [h["changes"]["revision"] for h in history] == [1, 2, 3]
    assert {h["actor_id"] for h in history} == {actor}
    assert all(set(h["changes"]) == {"entry_id", "operation", "revision", "request_id", "occurred_at"} for h in history)


async def test_a_repeated_delivery_is_recorded_once(ctx) -> None:
    entry = _entry(ctx.tenant, playbook_id="pb-repeat")
    first = await ctx.client.post(PATH, headers=SERVICE, json=entry)
    again = await ctx.client.post(PATH, headers=SERVICE, json=entry)
    assert first.json()["recorded"] is True
    assert again.status_code == 200 and again.json()["recorded"] is False
    assert len(await _history(ctx, ctx.tenant, "pb-repeat")) == 1


async def test_two_deliveries_of_one_entry_at_once_record_it_once(ctx) -> None:
    entry = _entry(ctx.tenant, playbook_id="pb-race")
    responses = await asyncio.gather(*(ctx.client.post(PATH, headers=SERVICE, json=entry) for _ in range(4)))
    assert all(r.status_code == 200 for r in responses), [r.text for r in responses]
    assert sum(r.json()["recorded"] for r in responses) == 1
    assert len(await _history(ctx, ctx.tenant, "pb-race")) == 1


async def test_a_user_from_another_tenant_is_not_named(ctx) -> None:
    foreign = ctx.users[ctx.other]
    response = await ctx.client.post(PATH, headers=SERVICE, json=_entry(ctx.tenant, playbook_id="pb-foreign", actor_id=str(foreign)))
    assert response.status_code == 200, response.text
    (event,) = await _history(ctx, ctx.tenant, "pb-foreign")
    assert event["actor_id"] is None


async def test_one_tenants_entries_stay_out_of_anothers_history(ctx) -> None:
    await ctx.client.post(PATH, headers=SERVICE, json=_entry(ctx.tenant, playbook_id="pb-mine"))
    assert len(await _history(ctx, ctx.tenant, "pb-mine")) == 1
    assert await _history(ctx, ctx.other, "pb-mine") == []


async def test_without_the_service_token_nothing_is_recorded(ctx) -> None:
    missing = await ctx.client.post(PATH, json=_entry(ctx.tenant, playbook_id="pb-anon"))
    wrong = await ctx.client.post(PATH, headers={"X-AiSOC-Service-Token": "not-the-token"}, json=_entry(ctx.tenant, playbook_id="pb-anon"))
    assert missing.status_code == 401 and wrong.status_code == 401
    assert await _history(ctx, ctx.tenant, "pb-anon") == []


async def test_a_definition_is_refused_rather_than_stored(ctx) -> None:
    body = _entry(ctx.tenant, playbook_id="pb-content")
    body["steps"] = [{"type": "isolate_host"}]
    response = await ctx.client.post(PATH, headers=SERVICE, json=body)
    assert response.status_code == 422
    assert await _history(ctx, ctx.tenant, "pb-content") == []
