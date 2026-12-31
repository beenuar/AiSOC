"""``GET /api/v1/system/update``: is a newer release out, asked only when allowed.

An install never contacts anyone by default, so the check is off until an
operator names a release feed in ``AISOC_UPDATE_CHECK_URL``. When it is on, the API asks
the release feed at most once a day, under the air-gap policy, and the
console shows what it found. Every way the question can go unanswered
(off, air-gapped, unreachable, a feed that does not parse) is reported as
that, never as "up to date".

The feed here is a real HTTP server on loopback, so the request goes through
the same client, transport and parsing as it does against GitHub.
"""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from app.api.v1.deps import CurrentUser, get_current_user
from app.core.config import settings
from app.main import app
from app.services import update_check
from fastapi.testclient import TestClient

ROUTE = "/api/v1/system/update"


class _Feed:
    def __init__(self) -> None:
        self.body: bytes = b"{}"
        self.status = 200
        self.hits = 0


@pytest.fixture
def feed(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Feed]:
    state = _Feed()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the stdlib's name
            state.hits += 1
            self.send_response(state.status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(state.body)

        def log_message(self, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(settings, "AISOC_UPDATE_CHECK_URL", f"http://127.0.0.1:{server.server_port}/latest")
    monkeypatch.setattr(settings, "APP_VERSION", "25.2.0")
    update_check.reset_cache()
    try:
        yield state
    finally:
        server.shutdown()
        update_check.reset_cache()


def _as(role: str) -> None:
    app.dependency_overrides[get_current_user] = lambda: CurrentUser(
        user_id=uuid.uuid4(), tenant_id=uuid.uuid4(), role=role, email=f"{role}@example.invalid"
    )


# One app start for the module: the lifespan is the slow part, and nothing
# here depends on a fresh one.
@pytest.fixture(scope="module")
def _app_client() -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def client(_app_client: TestClient) -> Iterator[TestClient]:
    _as("tenant_admin")
    yield _app_client
    app.dependency_overrides.pop(get_current_user, None)


def _release(tag: str) -> bytes:
    return json.dumps({"tag_name": tag, "html_url": f"https://github.com/beenuar/AiSOC/releases/tag/{tag}"}).encode()


def test_the_shipped_default_is_off() -> None:
    from app.core.config import Settings

    assert Settings.model_fields["AISOC_UPDATE_CHECK_URL"].default == ""


def test_off_and_contacts_nobody(client: TestClient, feed: _Feed, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "AISOC_UPDATE_CHECK_URL", "")
    body = client.get(ROUTE).json()
    assert body["state"] == "disabled"
    assert "AISOC_UPDATE_CHECK_URL" in body["detail"]
    assert feed.hits == 0


def test_a_newer_release_is_reported_with_where_to_read_about_it(client: TestClient, feed: _Feed) -> None:
    feed.body = _release("v25.3.0")
    body = client.get(ROUTE).json()
    assert body["state"] == "available"
    assert body["running"] == "25.2.0"
    assert body["latest"] == "25.3.0"
    assert body["url"].endswith("/v25.3.0")


def test_the_same_release_is_current(client: TestClient, feed: _Feed) -> None:
    feed.body = _release("v25.2.0")
    assert client.get(ROUTE).json()["state"] == "current"


def test_versions_compare_as_numbers_not_text(client: TestClient, feed: _Feed, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "APP_VERSION", "25.10.0")
    feed.body = _release("v25.9.0")
    assert client.get(ROUTE).json()["state"] == "current"


def test_the_feed_is_asked_at_most_once_a_day(client: TestClient, feed: _Feed) -> None:
    feed.body = _release("v25.3.0")
    client.get(ROUTE)
    client.get(ROUTE)
    assert feed.hits == 1


@pytest.mark.parametrize(
    ("status", "body"),
    [(500, b"{}"), (200, b"not json"), (200, b'{"tag_name": "nightly"}'), (200, b"{}")],
)
def test_an_unanswered_question_is_unknown_never_current(client: TestClient, feed: _Feed, status: int, body: bytes) -> None:
    feed.status, feed.body = status, body
    result = client.get(ROUTE).json()
    assert result["state"] == "unknown"
    assert result["detail"]


def test_air_gapped_installs_do_not_ask_a_public_feed(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "AISOC_UPDATE_CHECK_URL", "https://api.github.com/repos/beenuar/AiSOC/releases/latest")
    monkeypatch.setattr(settings, "AISOC_AIRGAPPED", True)
    monkeypatch.setattr(settings, "AISOC_AIRGAP_ALLOWLIST", [])
    update_check.reset_cache()
    body = client.get(ROUTE).json()
    assert body["state"] == "unknown"
    assert "air" in body["detail"].lower()


def test_an_analyst_cannot_read_it(client: TestClient) -> None:
    _as("viewer")
    assert client.get(ROUTE).status_code == 403
