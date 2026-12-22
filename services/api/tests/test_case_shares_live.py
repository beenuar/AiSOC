"""Sharing a case with outside responders, through the shipped app and real PostgreSQL.

The recipient's routes are called with no session at all: the link's token
is the only credential, exactly as an outside responder would arrive.
"""

from __future__ import annotations

import os
import uuid
from urllib.parse import urlsplit

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def api():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the case sharing proof requires live PostgreSQL")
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

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other, uid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    perms = {"cases:read", "cases:write"}
    case_id, other_case, alert_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()

    def _user() -> CurrentUser:
        return CurrentUser(
            user_id=uid, tenant_id=tenant, role="admin", email=f"t-{tenant.hex}@example.test", resolved_permissions=frozenset(perms)
        )

    async with seed.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'share', :slug)"), {"id": t, "slug": "sh-" + t.hex})
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": uid, "t": tenant, "e": f"t-{tenant.hex}@example.test"},
        )
        await conn.execute(
            text(
                "INSERT INTO alerts (id, tenant_id, title, severity, status, affected_hosts, iocs) VALUES "
                "(:a, :t, 'Beacon to rare domain', 'high', 'new', '[\"WS-12\"]', '[{\"type\": \"ip\", \"value\": \"45.9.148.99\"}]')"
            ),
            {"a": alert_id, "t": tenant},
        )
        await conn.execute(
            text(
                "INSERT INTO aisoc_cases (id, tenant_id, title, description, severity, status, alert_ids) "
                "VALUES (:id, :t, 'C2 on WS-12', 'Beaconing every 60s', 'high', 'investigating', ARRAY[:a]::uuid[])"
            ),
            {"id": case_id, "t": tenant, "a": alert_id},
        )
        await conn.execute(
            text(
                "INSERT INTO aisoc_case_comments (id, case_id, tenant_id, author, body, is_system) "
                "VALUES (:id, :c, :t, 'analyst', 'Isolated WS-12', false)"
            ),
            {"id": uuid.uuid4(), "c": case_id, "t": tenant},
        )
        await conn.execute(
            text("INSERT INTO aisoc_cases (id, tenant_id, title) VALUES (:id, :t, 'Not ours')"), {"id": other_case, "t": other}
        )

    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, perms, seed, tenant, case_id, other_case, app, get_current_user
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        await seed.dispose()


def _token(url: str) -> str:
    fragment = urlsplit(url).fragment
    assert fragment.startswith("aisoc_share_")
    return fragment


async def _as_recipient(app, get_current_user, method: str, path: str, token: str | None, **kwargs):
    """No session: the dependency override is lifted for the call."""
    saved = app.dependency_overrides.pop(get_current_user)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as anon:
            headers = {"X-AiSOC-Share-Token": token} if token is not None else {}
            return await anon.request(method, path, headers=headers, **kwargs)
    finally:
        app.dependency_overrides[get_current_user] = saved


async def test_a_grant_shows_what_it_names_and_nothing_else(api) -> None:
    client, _perms, seed, tenant, case_id, _other, app, gcu = api
    created = await client.post(
        f"/api/v1/cases/{case_id}/shares",
        json={"recipientEmail": "IR@Partner.example", "recipientOrg": "Partner IR", "scopes": ["alerts", "iocs"]},
    )
    assert created.status_code == 201, created.text
    share = created.json()
    token = _token(share["url"])
    assert "/shared/case#" in share["url"] and share["recipientEmail"] == "ir@partner.example"

    async with seed.connect() as conn:
        stored = (await conn.execute(text("SELECT token_sha256 FROM aisoc_case_shares WHERE id = :id"), {"id": share["id"]})).scalar_one()
    assert token not in stored and len(stored) == 64, "only a digest is kept"
    listed = (await client.get(f"/api/v1/cases/{case_id}/shares")).json()
    assert "url" not in listed[0] and token not in str(listed), "the token is shown once"

    view = (await _as_recipient(app, gcu, "GET", "/api/v1/shared/case", token)).json()
    assert view["case"]["title"] == "C2 on WS-12"
    assert view["alerts"][0]["hosts"] == ["WS-12"]
    assert view["iocs"] == [{"type": "ip", "value": "45.9.148.99"}]
    assert "comments" not in view, "comments were not granted"
    assert view["grant"]["canComment"] is False
    refused = await _as_recipient(app, gcu, "POST", "/api/v1/shared/case/comments", token, json={"body": "hello"})
    assert refused.status_code == 403

    async with seed.connect() as conn:
        audit = (
            await conn.execute(
                text("SELECT action, actor_email FROM audit_log WHERE tenant_id = :t AND resource = 'case_share' ORDER BY created_at"),
                {"t": tenant},
            )
        ).all()
        uses = (await conn.execute(text("SELECT use_count FROM aisoc_case_shares WHERE id = :id"), {"id": share["id"]})).scalar_one()
    assert [a.action for a in audit] == ["case_share.create", "case_share.view"]
    assert audit[1].actor_email == "external:ir@partner.example"
    assert uses == 1


async def test_comments_both_ways_then_revocation_ends_it(api) -> None:
    client, _perms, _seed, _tenant, case_id, _other, app, gcu = api
    share = (
        await client.post(
            f"/api/v1/cases/{case_id}/shares", json={"recipientEmail": "ir@partner.example", "scopes": ["comments", "comment"]}
        )
    ).json()
    token = _token(share["url"])

    view = (await _as_recipient(app, gcu, "GET", "/api/v1/shared/case", token)).json()
    assert [c["body"] for c in view["comments"]] == ["Isolated WS-12"]
    assert "alerts" not in view and "iocs" not in view
    posted = await _as_recipient(
        app, gcu, "POST", "/api/v1/shared/case/comments", token, json={"body": "Seen the same C2 at two other clients."}
    )
    assert posted.status_code == 201
    internal = (await client.get(f"/api/v1/cases/{case_id}/comments")).json()
    assert internal[-1]["author"] == "external:ir@partner.example", "the team sees who wrote it"

    revoked = await client.delete(f"/api/v1/cases/{case_id}/shares/{share['id']}")
    assert revoked.json()["active"] is False
    gone = await _as_recipient(app, gcu, "GET", "/api/v1/shared/case", token)
    assert gone.status_code == 404


async def test_expired_unknown_and_missing_tokens_look_the_same(api) -> None:
    client, _perms, seed, _tenant, case_id, _other, app, gcu = api
    share = (
        await client.post(f"/api/v1/cases/{case_id}/shares", json={"recipientEmail": "ir@partner.example", "expiresInHours": 1})
    ).json()
    token = _token(share["url"])
    assert (await _as_recipient(app, gcu, "GET", "/api/v1/shared/case", token)).status_code == 200
    async with seed.begin() as conn:
        await conn.execute(
            text("UPDATE aisoc_case_shares SET expires_at = now() - interval '1 minute' WHERE id = :id"), {"id": share["id"]}
        )
    answers = [
        await _as_recipient(app, gcu, "GET", "/api/v1/shared/case", t) for t in (token, "aisoc_share_" + "x" * 43, "not-a-token", None)
    ]
    assert {a.status_code for a in answers} == {404}
    assert len({a.json()["detail"] for a in answers}) == 1, "no oracle for which tokens existed"


async def test_grants_are_bounded_and_tenant_scoped(api) -> None:
    client, perms, _seed, _tenant, case_id, other_case, _app, _gcu = api
    assert (await client.post(f"/api/v1/cases/{other_case}/shares", json={"recipientEmail": "a@b.example"})).status_code == 404
    assert (
        await client.post(f"/api/v1/cases/{case_id}/shares", json={"recipientEmail": "a@b.example", "scopes": ["raw_events"]})
    ).status_code == 422
    assert (
        await client.post(f"/api/v1/cases/{case_id}/shares", json={"recipientEmail": "a@b.example", "expiresInHours": 721})
    ).status_code == 422
    assert (await client.post(f"/api/v1/cases/{case_id}/shares", json={"recipientEmail": "not an email"})).status_code == 422
    perms.discard("cases:write")
    assert (await client.post(f"/api/v1/cases/{case_id}/shares", json={"recipientEmail": "a@b.example"})).status_code == 403
