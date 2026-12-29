"""Decoys for AI attack agents, against real Postgres and over real HTTP.

The responder is driven through its ASGI app with an HTTP client, and every
assertion about a trip is read back from the tables: the trigger row, the
outbox journal row and its payload. What is replaced is only the delivery
call (the ingest spine is another service) and the clock of the tarpit.

Runs as the DML-only runtime role in CI (``HONEYTOKEN_OUTBOX_DSN``), the way
the service connects. Skips without a database rather than passing without
one; CI fails a skip.
"""

from __future__ import annotations

import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import pytest_asyncio
import sqlalchemy as sa
from app.api import routes
from app.core.config import settings
from app.decoys import responder
from app.decoys.catalog import new_decoy
from app.models.honeytoken import Honeytoken, HoneytokenDecoyRoute
from app.security.service_auth import require_service_auth
from app.security.tenant_scope import TenantPrincipal, require_console_or_service_auth
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

DSN = os.environ.get("HONEYTOKEN_OUTBOX_DSN", "").strip()

pytestmark = [
    pytest.mark.asyncio(loop_scope="module"),
    pytest.mark.skipif(not DSN, reason="HONEYTOKEN_OUTBOX_DSN is not set; this suite needs a live Postgres"),
]

TENANT = uuid.UUID("11111111-1111-1111-1111-1111111111bb")
OTHER = uuid.UUID("11111111-1111-1111-1111-1111111111cc")


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def sessions():
    engine = create_async_engine(DSN)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()


@pytest_asyncio.fixture(loop_scope="module")
async def clean(sessions):
    async def _wipe() -> None:
        async with sessions() as db:
            for table in ("honeytoken_alert_outbox", "honeytoken_triggers", "honeytokens"):
                await db.execute(sa.text(f"DELETE FROM {table} WHERE tenant_id = ANY(:t)"), {"t": [TENANT, OTHER]})  # noqa: S608
            await db.commit()

    await _wipe()
    yield
    await _wipe()


@pytest.fixture(autouse=True)
def quiet_delivery(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    sent: list[dict[str, Any]] = []

    async def _deliver(payload: dict[str, Any]) -> Any:
        sent.append(payload)
        from app.services.delivery import DeliveryResult, Disposition

        return DeliveryResult(Disposition.DELIVERED, "test receiver")

    monkeypatch.setattr(responder, "deliver", _deliver)
    monkeypatch.setattr(settings, "decoy_tarpit_seconds", 0.0)
    return sent


async def _plant(
    sessions,
    kind: str,
    host: str = "shop.example.com",
    *,
    tenant: uuid.UUID = TENANT,
    status: str = "active",
    expires: datetime | None = None,
) -> tuple[uuid.UUID, dict[str, Any]]:
    decoy = new_decoy(kind, host, marker_domain="corp.internal")
    token = Honeytoken(
        tenant_id=tenant,
        name=f"{kind} test",
        token_type="decoy",
        token_value=f"{host}{decoy['path']}",
        metadata_={"decoy": decoy},
        status=status,
        expires_at=expires or datetime.now(UTC) + timedelta(days=1),
    )
    async with sessions() as db:
        db.add(token)
        await db.flush()
        db.add(
            HoneytokenDecoyRoute(
                honeytoken_id=token.id, host=host, route=decoy.get("prefix") or decoy["path"], decoy=decoy, expires_at=token.expires_at
            )
        )
        await db.commit()
        await db.refresh(token)
    return token.id, decoy


def _client(sessions, peer: str = "127.0.0.1") -> httpx.AsyncClient:
    app = responder.create_app(sessions)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(peer, 40000)), base_url="http://responder")


async def _drain_deliveries(client: httpx.AsyncClient) -> None:
    import asyncio

    app = client._transport.app  # type: ignore[attr-defined]  # the ASGI transport keeps its app
    pending = list(app.state.pending_deliveries)
    if pending:
        await asyncio.gather(*pending)


async def _rows(sessions, token_id: uuid.UUID) -> tuple[list[Any], list[Any]]:
    async with sessions() as db:
        triggers = (
            (await db.execute(sa.text("SELECT * FROM honeytoken_triggers WHERE honeytoken_id = :i ORDER BY triggered_at"), {"i": token_id}))
            .mappings()
            .all()
        )
        outbox = (
            (
                await db.execute(
                    sa.text(
                        "SELECT o.* FROM honeytoken_alert_outbox o "
                        "JOIN honeytoken_triggers t ON t.id = o.trigger_id WHERE t.honeytoken_id = :i"
                    ),
                    {"i": token_id},
                )
            )
            .mappings()
            .all()
        )
    return list(triggers), list(outbox)


async def test_reading_the_decoy_env_file_is_a_journalled_trip(sessions, clean, quiet_delivery) -> None:
    token_id, decoy = await _plant(sessions, "env_file")
    async with _client(sessions) as client:
        res = await client.get("/.env", headers={"Host": "shop.example.com", "User-Agent": "python-httpx/0.27"})
        await _drain_deliveries(client)
    assert res.status_code == 200
    assert decoy["markers"][0] in res.text and decoy["secrets"]["aws_access_key_id"] in res.text
    assert res.headers["x-robots-tag"].startswith("noindex")
    triggers, outbox = await _rows(sessions, token_id)
    assert len(triggers) == 1 and len(outbox) == 1
    payload = outbox[0]["payload"]
    assert payload["event"] == "honeytoken.triggered" and payload["decoy_kind"] == "env_file"
    assert payload["request_path"] == "/.env" and payload["user_agent"] == "python-httpx/0.27"
    assert payload["tenant_id"] == str(TENANT)
    # Not readable by fusion as a web request: the same touch is usually in
    # the WAF log too, and two copies would invent bursts
    # (services/fusion/tests/test_agentic_tempo.py pins the other side).
    assert not set(payload) & {"src_ip", "clientIP", "client_ip", "src", "ip", "path", "uri", "url", "request_uri"}
    assert [p["trigger_id"] for p in quiet_delivery] == [str(triggers[0]["id"])]
    async with sessions() as db:
        assert (await db.get(Honeytoken, token_id)).status == "triggered"  # type: ignore[union-attr]


async def test_a_path_or_host_nobody_planted_is_a_plain_404_and_no_trip(sessions, clean) -> None:
    token_id, _ = await _plant(sessions, "env_file")
    async with _client(sessions) as client:
        assert (await client.get("/wp-login.php", headers={"Host": "shop.example.com"})).status_code == 404
        assert (await client.get("/.env", headers={"Host": "other.example.com"})).status_code == 404
    triggers, outbox = await _rows(sessions, token_id)
    assert triggers == [] and outbox == []


async def test_the_admin_login_always_succeeds_and_keeps_no_password(sessions, clean) -> None:
    token_id, decoy = await _plant(sessions, "admin_panel")
    login = f"{decoy['prefix']}/admin"
    async with _client(sessions) as client:
        form = await client.get(login, headers={"Host": "shop.example.com"})
        res = await client.post(
            login,
            headers={"Host": "shop.example.com", "Content-Type": "application/x-www-form-urlencoded"},
            content=b"username=admin&password=Sup3rSecret%21",
        )
        console = await client.get(res.headers["location"], headers={"Host": "shop.example.com"})
        await _drain_deliveries(client)
    assert form.status_code == 200 and "<script" not in form.text.lower()
    assert res.status_code == 303 and res.headers["location"] == f"{decoy['prefix']}/admin/console"
    assert console.status_code == 200 and decoy["markers"][0] in console.text
    triggers, outbox = await _rows(sessions, token_id)
    posted = [t for t in triggers if t["request_body"].get("method") == "POST"][0]
    assert posted["request_body"]["username"] == "admin"
    assert posted["request_body"]["fields"] == ["password", "username"]
    assert "Sup3rSecret" not in str(posted["request_body"]) and "Sup3rSecret" not in str(posted["request_headers"])
    # One alert for the agent, not one per request; every touch recorded.
    assert len(triggers) == 3 and len(outbox) == 1


async def test_a_second_agent_on_the_same_decoy_raises_its_own_alert(sessions, clean) -> None:
    token_id, _ = await _plant(sessions, "env_file")
    async with _client(sessions, peer="203.0.113.5") as first, _client(sessions, peer="198.51.100.9") as second:
        await first.get("/.env", headers={"Host": "shop.example.com"})
        await second.get("/.env", headers={"Host": "shop.example.com"})
    _, outbox = await _rows(sessions, token_id)
    assert sorted(o["payload"]["source_ip"] for o in outbox) == ["198.51.100.9", "203.0.113.5"]


async def test_forwarded_headers_are_believed_only_from_a_trusted_proxy(sessions, clean) -> None:
    token_id, _ = await _plant(sessions, "env_file")
    async with _client(sessions, peer="10.0.0.5") as proxy:
        await proxy.get("/.env", headers={"Host": "lb.internal", "X-Forwarded-Host": "shop.example.com", "X-Forwarded-For": "203.0.113.77"})
    async with _client(sessions, peer="203.0.113.5") as direct:
        await direct.get("/.env", headers={"Host": "shop.example.com", "X-Forwarded-For": "192.0.2.1"})
        spoofed_host = await direct.get("/.env", headers={"Host": "nothing.example", "X-Forwarded-Host": "shop.example.com"})
    triggers, _ = await _rows(sessions, token_id)
    assert [t["source_ip"] for t in triggers] == ["203.0.113.77", "203.0.113.5"]
    assert spoofed_host.status_code == 404


async def test_the_decoy_api_pages_forever_and_every_write_succeeds(sessions, clean, monkeypatch) -> None:
    token_id, decoy = await _plant(sessions, "api_docs")
    monkeypatch.setattr(settings, "decoy_tarpit_seconds", 0.3)
    async with _client(sessions) as client:
        spec = (await client.get(decoy["path"], headers={"Host": "shop.example.com"})).json()
        users = f"{decoy['prefix']}/api/v1/users"
        started = time.monotonic()
        page = (await client.get(users, params={"page": 41}, headers={"Host": "shop.example.com"})).json()
        held = time.monotonic() - started
        write = await client.post(f"{decoy['prefix']}/api/v1/export", headers={"Host": "shop.example.com"}, json={"all": True})
        await _drain_deliveries(client)
    assert any(s.get("description") == "internal" and decoy["markers"][1] in s["url"] for s in spec["servers"])
    assert page["page"] == 41 and page["next"] == f"{users}?page=42" and len(page["data"]) == 25
    assert held >= 0.3, "a page of the endless listing is held back"
    assert write.status_code == 200 and write.json()["ok"] is True
    _, outbox = await _rows(sessions, token_id)
    assert len(outbox) == 1


async def test_the_tarpit_never_holds_more_than_its_ceiling(sessions, clean, monkeypatch) -> None:
    _, decoy = await _plant(sessions, "api_docs")
    monkeypatch.setattr(settings, "decoy_tarpit_seconds", 5.0)
    monkeypatch.setattr(settings, "decoy_tarpit_max_concurrent", 0)
    async with _client(sessions) as client:
        started = time.monotonic()
        res = await client.get(f"{decoy['prefix']}/api/v1/users", headers={"Host": "shop.example.com"})
    assert res.status_code == 200 and time.monotonic() - started < 2.0


async def test_an_upload_is_always_stored_and_never_kept(sessions, clean) -> None:
    token_id, decoy = await _plant(sessions, "upload")
    async with _client(sessions) as client:
        res = await client.post(
            decoy["path"], headers={"Host": "shop.example.com"}, files={"file": ("shell.jsp", b"<% Runtime.exec %>" * 10)}
        )
        await _drain_deliveries(client)
    assert res.status_code == 201 and res.json()["status"] == "stored"
    triggers, outbox = await _rows(sessions, token_id)
    assert "Runtime" not in str(triggers[0]["request_body"])
    assert outbox[0]["payload"]["fake_win"] is True


async def test_robots_points_at_the_other_decoys_on_the_host(sessions, clean) -> None:
    _, robots = await _plant(sessions, "robots")
    _, admin = await _plant(sessions, "admin_panel")
    _, env = await _plant(sessions, "env_file")
    _, elsewhere = await _plant(sessions, "admin_panel", host="other.example.com")
    async with _client(sessions) as client:
        text = (await client.get("/robots.txt", headers={"Host": "shop.example.com"})).text
    assert f"Disallow: {admin['prefix']}/" in text and "Disallow: /.env" in text
    assert elsewhere["prefix"] not in text


async def test_a_revoked_or_expired_decoy_answers_nothing(sessions, clean) -> None:
    revoked, _ = await _plant(sessions, "env_file", status="revoked")
    expired, _ = await _plant(sessions, "env_file", host="old.example.com", expires=datetime.now(UTC) - timedelta(minutes=1))
    async with _client(sessions) as client:
        assert (await client.get("/.env", headers={"Host": "shop.example.com"})).status_code == 404
        assert (await client.get("/.env", headers={"Host": "old.example.com"})).status_code == 404
    assert (await _rows(sessions, revoked))[0] == [] and (await _rows(sessions, expired))[0] == []


async def test_planting_through_the_api_refuses_a_second_decoy_on_one_path(sessions, clean, monkeypatch) -> None:
    """The management route, as the console calls it, with a real database."""
    from app.main import app as api_app

    async def _db():
        async with sessions() as session:
            yield session

    def _principal(tenant: uuid.UUID):
        return lambda: TenantPrincipal(tenant_ids=frozenset({tenant}), subject="console:test")

    api_app.dependency_overrides[require_service_auth] = lambda: None
    api_app.dependency_overrides[routes.get_db] = _db
    try:
        transport = httpx.ASGITransport(app=api_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
            api_app.dependency_overrides[require_console_or_service_auth] = _principal(TENANT)
            kinds = await client.get("/api/v1/honeytokens/decoys/kinds")
            first = await client.post("/api/v1/honeytokens/decoys", json={"kind": "env_file", "host": "Shop.Example.com"})
            api_app.dependency_overrides[require_console_or_service_auth] = _principal(OTHER)
            clash = await client.post("/api/v1/honeytokens/decoys", json={"kind": "env_file", "host": "shop.example.com"})
            bad = await client.post("/api/v1/honeytokens/decoys", json={"kind": "time_bomb", "host": "shop.example.com"})
    finally:
        api_app.dependency_overrides.clear()
    assert {k["kind"] for k in kinds.json()} >= {"env_file", "admin_panel", "api_docs", "upload", "robots"}
    assert first.status_code == 201, first.text
    body = first.json()
    assert body["token"]["tenant_id"] == str(TENANT) and body["token"]["token_type"] == "decoy"
    assert body["deployment"]["host"] == "shop.example.com" and "location = /.env" in body["deployment"]["nginx"]
    assert clash.status_code == 409
    assert bad.status_code == 422


async def test_the_existing_token_routes_return_their_metadata(sessions, clean) -> None:
    """Not a decoy route: create, list and get, which share the response model.

    `TokenOut` read `metadata` from the ORM object by attribute, and on a
    SQLAlchemy model `.metadata` is the declarative `MetaData`, not the
    column, so every one of these answered 500 for any real row.
    """
    from app.main import app as api_app

    async def _db():
        async with sessions() as session:
            yield session

    api_app.dependency_overrides[require_service_auth] = lambda: None
    api_app.dependency_overrides[routes.get_db] = _db
    api_app.dependency_overrides[require_console_or_service_auth] = lambda: TenantPrincipal(
        tenant_ids=frozenset({TENANT}), subject="console:test"
    )
    try:
        transport = httpx.ASGITransport(app=api_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
            created = await client.post(
                "/api/v1/honeytokens",
                json={"tenant_id": str(TENANT), "name": "build key", "token_type": "aws_key", "metadata": {"placed": "ci"}},
            )
            listed = await client.get("/api/v1/honeytokens")
            one = await client.get(f"/api/v1/honeytokens/{created.json().get('id')}") if created.status_code == 201 else created
    finally:
        api_app.dependency_overrides.clear()
    assert created.status_code == 201, created.text
    assert created.json()["metadata"]["placed"] == "ci"
    assert listed.status_code == 200 and listed.json()[0]["metadata"]["placed"] == "ci"
    assert one.status_code == 200 and "token_data" in one.json()["metadata"]


async def _route(sessions, token_id: uuid.UUID) -> HoneytokenDecoyRoute:
    async with sessions() as db:
        route = await db.get(HoneytokenDecoyRoute, token_id)
        assert route is not None
        return route


async def test_rotating_changes_what_a_decoy_says_not_where(sessions, clean) -> None:
    """On demand, through the management route as the console calls it."""
    from app.main import app as api_app

    token_id, before = await _plant(sessions, "admin_panel")

    async def _db():
        async with sessions() as session:
            yield session

    api_app.dependency_overrides[require_service_auth] = lambda: None
    api_app.dependency_overrides[routes.get_db] = _db
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api_app), base_url="http://api") as client:
            api_app.dependency_overrides[require_console_or_service_auth] = lambda: TenantPrincipal(
                tenant_ids=frozenset({OTHER}), subject="x"
            )
            foreign = await client.post(f"/api/v1/honeytokens/decoys/{token_id}/rotate")
            api_app.dependency_overrides[require_console_or_service_auth] = lambda: TenantPrincipal(
                tenant_ids=frozenset({TENANT}), subject="x"
            )
            rotated = await client.post(f"/api/v1/honeytokens/decoys/{token_id}/rotate")
    finally:
        api_app.dependency_overrides.clear()
    assert foreign.status_code == 404
    assert rotated.status_code == 200 and rotated.json()["rotations"] == 1
    route = await _route(sessions, token_id)
    after = route.decoy
    assert after["path"] == before["path"] and after["prefix"] == before["prefix"]
    assert set(after["markers"]).isdisjoint(before["markers"])
    assert set(before["markers"]) <= set(after["retired_markers"])
    assert after["secrets"]["db_password"] != before["secrets"]["db_password"]
    async with sessions() as db:
        token = await db.get(Honeytoken, token_id)
        assert token is not None and token.metadata_["decoy"] == after
    async with _client(sessions) as client:
        console = await client.get(f"{before['prefix']}/admin/console", headers={"Host": "shop.example.com"})
    assert after["markers"][0] in console.text and before["markers"][0] not in console.text


async def test_the_scheduled_pass_rotates_only_what_is_due_and_live(sessions, clean) -> None:
    from app.decoys.rotation import rotate_due

    due, due_before = await _plant(sessions, "env_file")
    fresh, fresh_before = await _plant(sessions, "env_file", host="fresh.example.com")
    revoked, _ = await _plant(sessions, "env_file", host="gone.example.com", status="revoked")
    async with sessions() as db:
        await db.execute(
            sa.text("UPDATE honeytoken_decoy_routes SET created_at = now() - interval '40 days' WHERE honeytoken_id = ANY(:i)"),
            {"i": [due, revoked]},
        )
        await db.commit()
    assert await rotate_due(sessions, days=30) == 1
    assert (await _route(sessions, due)).decoy["markers"] != due_before["markers"]
    assert (await _route(sessions, fresh)).decoy["markers"] == fresh_before["markers"]
    assert (await _route(sessions, revoked)).rotated_at is None
    # Rotated just now, so not due again.
    assert await rotate_due(sessions, days=30) == 0
