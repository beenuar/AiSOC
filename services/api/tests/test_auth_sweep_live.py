"""The missing-authentication sweep against real listeners, through the shipped app.

Two real Redis servers (one with no password, one with ``requirepass``) and
three small HTTP listeners standing where Ollama, a secured Elasticsearch and
something that is not Jupyter would answer, on loopback addresses the tenant's
external assets name. Results are read back through the API, and the exposure
score is read to show the sweep's answers replacing the by-default guesses.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

REQUIRED = os.environ.get("AUTH_SWEEP_LIVE_REQUIRED", "").lower() not in ("", "0", "false")


def _skip(reason: str) -> None:
    if REQUIRED:
        pytest.fail(reason)
    pytest.skip(reason)


def _answers(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.2):
            return True
    except OSError:
        return False


def _free_port(host: str) -> int:
    with socket.socket() as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _http(host: str, port: int, status: int, body: bytes, content_type: str) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - http.server's name
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            return

    server = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture(scope="module")
def listeners():
    redis = shutil.which("redis-server")
    if not redis:
        _skip("redis-server is not installed")
    # Ollama and Elasticsearch on their own ports, so the exposure score's
    # by-default factor for those ports is what the sweep's answer replaces.
    # Redis and the not-Jupyter listener run on free ports that discovery
    # names, the way a service moved off its default port is found.
    for host, port in (("127.0.0.1", 11434), ("127.0.0.2", 9200)):
        if _answers(host, port):
            _skip(f"{host}:{port} is already in use")
    ports = {"open_redis": _free_port("127.0.0.1"), "locked_redis": _free_port("127.0.0.2"), "html": _free_port("127.0.0.3")}
    procs = [
        subprocess.Popen(  # noqa: S603 - a fixed test command
            [
                redis,
                "--port",
                str(ports["open_redis"]),
                "--bind",
                "127.0.0.1",
                "--save",
                "",
                "--appendonly",
                "no",
                "--protected-mode",
                "no",
            ],
            stdout=subprocess.DEVNULL,
        ),
        subprocess.Popen(  # noqa: S603 - a fixed test command
            [
                redis,
                "--port",
                str(ports["locked_redis"]),
                "--bind",
                "127.0.0.2",
                "--save",
                "",
                "--appendonly",
                "no",
                "--requirepass",
                "sweep-test",
            ],
            stdout=subprocess.DEVNULL,
        ),
    ]
    servers = [
        _http("127.0.0.1", 11434, 200, json.dumps({"models": []}).encode(), "application/json"),
        _http("127.0.0.2", 9200, 401, b'{"error":"security_exception"}', "application/json"),
        _http("127.0.0.3", ports["html"], 200, b"<html>hello</html>", "text/html"),
    ]
    deadline = time.monotonic() + 10
    while not (_answers("127.0.0.1", ports["open_redis"]) and _answers("127.0.0.2", ports["locked_redis"])):
        if time.monotonic() > deadline:
            _skip("redis-server did not start")
        time.sleep(0.1)
    try:
        yield ports
    finally:
        for s in servers:
            s.shutdown()
        for p in procs:
            p.terminate()
            p.wait(timeout=5)


@pytest_asyncio.fixture
async def world(listeners, monkeypatch):
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        _skip("requires live PostgreSQL with the API migration chain")
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        await seed.dispose()
        _skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.core.config import settings
    from app.db.database import engine as app_engine
    from app.main import app

    monkeypatch.setattr(settings, "AISOC_EASM_ACTIVE_SCAN_ENABLED", True)
    monkeypatch.setattr(settings, "AISOC_EASM_ALLOW_PRIVATE_TARGETS", True)

    tenant, other = uuid.uuid4(), uuid.uuid4()
    users: dict[uuid.UUID, uuid.UUID] = {}
    async with seed.begin() as conn:
        for t in (tenant, other):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'sweep', :s)"), {"id": t, "s": "sw-" + t.hex})
            users[t] = uuid.uuid4()
            await conn.execute(
                text(
                    "INSERT INTO users (id, tenant_id, email, username, hashed_password, role, is_active) "
                    "VALUES (:id, :t, :e, :e, :pw, 'admin', true)"
                ),
                {"id": users[t], "t": t, "e": f"sw-{users[t].hex[:8]}@example.test", "pw": "x" * 60},
            )
        p = listeners
        for value, meta in (
            (
                "127.0.0.1",
                {"ports": [p["open_redis"], 11434, 2375, 22], "services": {str(p["open_redis"]): "redis", "22": "ssh"}},
            ),
            ("127.0.0.2", {"ports": [p["locked_redis"], 9200], "services": {str(p["locked_redis"]): "REDIS", "9200": "HTTP"}}),
            ("127.0.0.3", {"ports": [p["html"]], "services": {str(p["html"]): "jupyter"}}),
        ):
            await conn.execute(
                text(
                    "INSERT INTO external_assets (id, tenant_id, asset_type, value, metadata_json) "
                    "VALUES (:id, :t, 'ip', :v, CAST(:m AS jsonb))"
                ),
                {"id": uuid.uuid4(), "t": tenant, "v": value, "m": json.dumps(meta)},
            )

    def as_user(t: uuid.UUID) -> None:
        app.dependency_overrides[get_current_user] = lambda: CurrentUser(
            user_id=users[t],
            tenant_id=t,
            role="admin",
            email="sw@example.test",
            resolved_permissions=frozenset({"alerts:read", "settings:write"}),
        )

    previous = app.dependency_overrides.get(get_current_user)
    as_user(tenant)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, as_user, settings, {"tenant": tenant, "other": other, **listeners}
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with seed.begin() as conn:
            for table in ("auth_sweep_findings", "external_assets"):
                await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id IN (:a, :b)"), {"a": tenant, "b": other})  # noqa: S608
        await seed.dispose()


def _states(findings: list[dict]) -> dict[tuple[str, int], str]:
    return {(f["target"], f["port"]): f["state"] for f in findings}


async def test_each_service_is_asked_once_and_its_answer_recorded(world) -> None:
    client, _as_user, _settings, ids = world
    body = (await client.post("/api/v1/agentic/auth-sweep")).json()
    assert _states(body["findings"]) == {
        ("127.0.0.1", ids["open_redis"]): "no_auth",
        ("127.0.0.2", ids["locked_redis"]): "auth_required",
        ("127.0.0.1", 11434): "no_auth",
        ("127.0.0.2", 9200): "auth_required",  # named HTTP by discovery: falls back to what listens on 9200
        ("127.0.0.1", 2375): "unreachable",
        ("127.0.0.3", ids["html"]): "inconclusive",
    }
    assert body["checked"] == 6  # port 22 is SSH, not a no-login-by-default service, and is never asked
    redis = next(f for f in body["findings"] if f["target"] == "127.0.0.2" and f["port"] == ids["locked_redis"])
    assert redis["evidence"].startswith("PING answered -NOAUTH")

    read = (await client.get("/api/v1/agentic/auth-sweep")).json()
    assert read["enabled"] is True
    assert [f["state"] for f in read["findings"]][:2] == ["no_auth", "no_auth"]
    assert _states(read["findings"]) == _states(body["findings"])


async def test_the_exposure_score_takes_the_sweeps_answer_over_the_default(world) -> None:
    client, _as_user, _settings, ids = world
    await client.post("/api/v1/agentic/auth-sweep")
    assets = {a["value"]: a for a in (await client.get("/api/v1/agentic/exposure")).json()["assets"]}

    open_host = {r["factor"]: r for r in assets["127.0.0.1"]["reasons"]}
    assert open_host["confirmed_no_auth"] == {
        "factor": "confirmed_no_auth",
        "points": 6,
        "detail": f"Ollama on 11434, Redis on {ids['open_redis']} answered without a login"
        if ids["open_redis"] > 11434
        else f"Redis on {ids['open_redis']}, Ollama on 11434 answered without a login",
    }
    assert "ai_service_unauthenticated_by_default" not in open_host  # Ollama was checked, not assumed
    # The Docker API did not answer, so it is still scored by what usually listens there.
    assert open_host["service_unauthenticated_by_default"]["detail"] == "Docker API on 2375 (by default)"

    locked = {r["factor"] for r in assets["127.0.0.2"]["reasons"]}
    # Elasticsearch on 9200 asked for a login, so it earns nothing for being open by default.
    assert "service_unauthenticated_by_default" not in locked


async def test_private_addresses_are_refused_unless_a_lab_allows_them(world) -> None:
    client, _as_user, settings, _ids = world
    settings.AISOC_EASM_ALLOW_PRIVATE_TARGETS = False
    body = (await client.post("/api/v1/agentic/auth-sweep")).json()
    assert set(_states(body["findings"]).values()) == {"refused_target"}
    assert body["findings"][0]["evidence"].endswith("is not a public address")
    assert all(f["address"] is None for f in body["findings"])


async def test_the_sweep_does_not_run_unless_the_deployment_allows_probing(world) -> None:
    client, _as_user, settings, _ids = world
    settings.AISOC_EASM_ACTIVE_SCAN_ENABLED = False
    refused = await client.post("/api/v1/agentic/auth-sweep")
    assert refused.status_code == 409
    assert "AISOC_EASM_ACTIVE_SCAN_ENABLED" in refused.json()["detail"]
    read = (await client.get("/api/v1/agentic/auth-sweep")).json()
    assert read == {"enabled": False, "probed_services": read["probed_services"], "findings": []}


async def test_another_tenant_never_sees_or_triggers_this_tenants_findings(world) -> None:
    client, as_user, _settings, ids = world
    await client.post("/api/v1/agentic/auth-sweep")
    as_user(ids["other"])
    assert (await client.get("/api/v1/agentic/auth-sweep")).json()["findings"] == []
    assert (await client.post("/api/v1/agentic/auth-sweep")).json()["checked"] == 0
