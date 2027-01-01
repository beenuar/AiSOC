"""``/system/components`` and ``/system/support-bundle``: what the About page
shows and what its download button saves.

The components route asks each internal service the API is configured to
call, over real HTTP, and reports what answered. A service that did not
answer reads ``unreachable`` with the reason, and one that answered without
naming a version reads ``version: null``; neither is filled in from the
API's own version, because the point of the page is to show a mismatch.

The bundle is what an operator attaches to an issue, so it must hold the
diagnosis and none of the deployment's secrets.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from app.api.v1.deps import CurrentUser, get_current_user
from app.core.config import settings
from app.main import app
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")


class _Health(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - the stdlib's name
        body = json.dumps({"status": "alive", "version": "9.9.9"} if self.path == "/health" else {}).encode()
        self.send_response(200 if self.path == "/health" else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def service_url():
    server = HTTPServer(("127.0.0.1", 0), _Health)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


async def _probe(dsn: str) -> None:
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    finally:
        await engine.dispose()


@pytest.fixture
def database():
    """The support bundle reads connector health, so it needs a real database."""
    dsn = os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("needs live PostgreSQL")
        pytest.skip("needs live PostgreSQL (integration.yml)")
    try:
        asyncio.run(_probe(dsn))
    except Exception as exc:  # noqa: BLE001 - any failure to connect is "no database here"
        if REQUIRED:
            pytest.fail(f"no database answered: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database ({type(exc).__name__})")


@pytest.fixture
def services(monkeypatch, service_url):
    # One service that answers, one that refuses the connection.
    monkeypatch.setattr(settings, "CONNECTORS_SERVICE_URL", service_url)
    monkeypatch.setattr(settings, "THREATINTEL_SERVICE_URL", "http://127.0.0.1:1")
    principal = CurrentUser(user_id=uuid.uuid4(), tenant_id=uuid.uuid4(), role="tenant_admin", email="admin@example.invalid")
    app.dependency_overrides[get_current_user] = lambda: principal
    yield
    app.dependency_overrides.pop(get_current_user, None)


@pytest.fixture
def client(services):
    """No startup hooks: the components route needs none, and with no database
    they spend minutes retrying migrations. The schema row then reads unknown."""
    yield TestClient(app)


@pytest.fixture
def db_client(database, services):
    """Startup hooks on, because a database answered and pooled connections
    must stay on one event loop across requests."""
    with TestClient(app) as test_client:
        yield test_client


def _by_name(body: dict) -> dict[str, dict]:
    return {c["name"]: c for c in body["components"]}


def test_each_component_reports_what_it_answered(client) -> None:
    response = client.get("/api/v1/system/components")
    assert response.status_code == 200, response.text
    components = _by_name(response.json())
    assert components["api"]["state"] == "running"
    assert components["api"]["version"] == settings.VERSION
    assert components["connectors"] == {
        "name": "connectors",
        "state": "reachable",
        "version": "9.9.9",
        "detail": "answered /health",
    }
    threatintel = components["threatintel"]
    assert threatintel["state"] == "unreachable"
    assert threatintel["version"] is None, "an unreachable service was given a version"
    assert threatintel["detail"]
    assert components["database schema"]["state"] in {"current", "skewed", "unknown"}


def test_the_support_bundle_downloads_with_the_diagnosis_and_no_secrets(db_client) -> None:
    client = db_client
    response = client.get("/api/v1/system/support-bundle")
    assert response.status_code == 200, response.text
    assert response.headers["content-disposition"].startswith('attachment; filename="aisoc-support-bundle-')
    bundle = response.json()
    assert bundle["version"]["version"] == settings.VERSION
    assert "connectors" in _by_name(bundle)
    assert set(bundle) >= {"generated_at", "version", "components", "update", "fleet", "not_included"}
    text = response.text
    for secret in (settings.SECRET_KEY, str(settings.DATABASE_URL), str(settings.REDIS_URL)):
        assert secret not in text


def test_both_routes_need_settings_read(client) -> None:
    app.dependency_overrides[get_current_user] = lambda: CurrentUser(
        user_id=uuid.uuid4(), tenant_id=uuid.uuid4(), role="viewer", email="viewer@example.invalid"
    )
    assert client.get("/api/v1/system/components").status_code == 403
    assert client.get("/api/v1/system/support-bundle").status_code == 403
