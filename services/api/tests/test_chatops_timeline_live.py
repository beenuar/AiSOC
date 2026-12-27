"""The actions service can put a ChatOps reply on the case timeline, and nothing else.

The actions service posts ``chatops.verify.prompted`` and
``chatops.verify.responded`` to ``POST /api/v1/cases/{id}/timeline``. The API
served only ``GET`` there, and the actions container was never given a
credential for the API, so every write failed and the reply was recorded
nowhere an analyst looks.

What runs as shipped: the API app, its authentication of a workload
credential against a real ``workload_identities`` row carrying exactly the
scopes provisioning gives the ``actions`` service, the route, and the case and
comment rows in real PostgreSQL. Nothing about authentication is overridden.
"""

from __future__ import annotations

import os
import uuid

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
            pytest.fail("the ChatOps timeline proof requires live PostgreSQL with the API migration chain")
        pytest.skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await seed.dispose()
        if required:
            pytest.fail(f"database did not answer: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database: {type(exc).__name__}")

    from app.db.database import engine as app_engine
    from app.main import app
    from app.services.workload_identity import mint_workload_secret
    from app.services.workload_provisioning import PROVISIONED_SCOPES

    tenant, other = uuid.uuid4(), uuid.uuid4()
    case_id, other_case = uuid.uuid4(), uuid.uuid4()
    secret, prefix, digest = mint_workload_secret()
    identity = uuid.uuid4()
    async with seed.begin() as conn:
        for t in (tenant, other):
            await conn.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'chatops timeline', :slug)"), {"id": t, "slug": "ct-" + t.hex}
            )
        await conn.execute(
            text("INSERT INTO aisoc_cases (id, tenant_id, title) VALUES (:id, :t, 'Verify the login')"), {"id": case_id, "t": tenant}
        )
        await conn.execute(
            text("INSERT INTO aisoc_cases (id, tenant_id, title) VALUES (:id, :t, 'Not yours')"), {"id": other_case, "t": other}
        )
        await conn.execute(
            text(
                "INSERT INTO workload_identities (id, service, description, scopes, secret_hash, secret_prefix, all_tenants) "
                "VALUES (:id, 'actions', 'chatops timeline test', :scopes, :hash, :prefix, TRUE)"
            ),
            {"id": identity, "scopes": list(PROVISIONED_SCOPES["actions"]), "hash": digest, "prefix": prefix},
        )

    headers = {"Authorization": f"Bearer {secret}", "X-AiSOC-Tenant-ID": str(tenant)}
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, headers, tenant, case_id, other_case, seed
    finally:
        async with seed.begin() as conn:
            await conn.execute(text("DELETE FROM aisoc_case_comments WHERE tenant_id IN (:a, :b)"), {"a": tenant, "b": other})
            await conn.execute(text("DELETE FROM aisoc_cases WHERE tenant_id IN (:a, :b)"), {"a": tenant, "b": other})
            await conn.execute(text("DELETE FROM workload_identities WHERE id = :id"), {"id": identity})
        await seed.dispose()
        await app_engine.dispose()


def _event(event_type: str = "chatops.verify.responded") -> dict:
    return {
        "event_type": event_type,
        "content": "User jordan responded 'confirm' to the ChatOps verification prompt.",
        "metadata": {"choice": "confirm"},
    }


async def test_a_reply_lands_on_the_timeline_as_a_system_note(world) -> None:
    client, headers, tenant, case_id, _other_case, seed = world
    resp = await client.post(f"/api/v1/cases/{case_id}/timeline", json=_event(), headers=headers)
    assert resp.status_code == 201, f"the actions service could not write a ChatOps reply: {resp.status_code} {resp.text[:300]}"
    async with seed.connect() as conn:
        rows = (
            await conn.execute(
                text("SELECT author, body, is_system FROM aisoc_case_comments WHERE case_id = :c AND tenant_id = :t"),
                {"c": case_id, "t": tenant},
            )
        ).all()
    assert len(rows) == 1
    author, body, is_system = rows[0]
    assert is_system is True, "a ChatOps event was recorded as an analyst comment"
    assert author == "service:actions"
    assert "chatops.verify.responded" in body and "responded 'confirm'" in body


async def test_only_chatops_events_are_accepted(world) -> None:
    client, headers, _tenant, case_id, _other, _seed = world
    resp = await client.post(f"/api/v1/cases/{case_id}/timeline", json=_event("case.closed"), headers=headers)
    assert resp.status_code == 422, f"an arbitrary event type was written to the timeline ({resp.status_code})"


async def test_the_credential_cannot_write_an_ordinary_comment(world) -> None:
    client, headers, _tenant, case_id, _other, _seed = world
    resp = await client.post(f"/api/v1/cases/{case_id}/comments", json={"body": "hello"}, headers=headers)
    assert resp.status_code == 403, f"the actions credential could write analyst comments ({resp.status_code})"


async def test_an_analyst_cannot_author_a_system_note_here(world) -> None:
    """GHSA-9mc5-hqgh-j6wf's shape: a system row renders unattributed and leaves the post-mortem.

    An analyst holds cases:note, so the permission alone would let any of them
    write one. The caller here is a real signed-in principal with that
    permission and no workload identity.
    """
    from app.api.v1.deps import CurrentUser, get_current_user
    from app.main import app

    client, _headers, tenant, case_id, _other, seed = world
    analyst = CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=tenant,
        role="infosec",
        email="analyst@example.test",
        resolved_permissions=frozenset({"cases:read", "cases:write", "cases:note"}),
    )
    app.dependency_overrides[get_current_user] = lambda: analyst
    try:
        resp = await client.post(f"/api/v1/cases/{case_id}/timeline", json=_event())
    finally:
        app.dependency_overrides.pop(get_current_user, None)
    assert resp.status_code == 403, f"an analyst wrote a system note through the ChatOps route ({resp.status_code})"
    async with seed.connect() as conn:
        count = (await conn.execute(text("SELECT count(*) FROM aisoc_case_comments WHERE case_id = :c"), {"c": case_id})).scalar_one()
    assert count == 0


async def test_another_tenants_case_is_not_found(world) -> None:
    client, headers, _tenant, _case_id, other_case, seed = world
    resp = await client.post(f"/api/v1/cases/{other_case}/timeline", json=_event(), headers=headers)
    assert resp.status_code == 404, f"a case in another tenant was written to ({resp.status_code})"
    async with seed.connect() as conn:
        count = (await conn.execute(text("SELECT count(*) FROM aisoc_case_comments WHERE case_id = :c"), {"c": other_case})).scalar_one()
    assert count == 0
