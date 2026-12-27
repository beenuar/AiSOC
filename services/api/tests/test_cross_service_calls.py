"""Calls the API makes to other services reach routes those services serve.

A platform sweep compared every outbound call with the target service's
assembled route table (each app imported and its routes read, hidden ones
included). Three API call sites asked for something the far side does not
serve, and two of them also omitted the credential or tenant the far side
requires. Each test drives the real code path and captures the request at the
HTTP boundary, then asserts the method, path and headers the target accepts:

* ``POST /api/v1/agents/hunt`` proxied to agents ``/hunt``. Agents serves
  ``POST /api/v1/hunt`` behind ``require_console_or_service_auth``, which
  refuses a service token with no ``X-AiSOC-Tenant-ID``. Natural-language
  hunting from the console and the MCP ``aisoc_run_hunt`` tool failed there.
* The live-posture resource fetch posted to ``/connectors/{id}/resource_config``
  on the connectors service, which serves it under ``/api/v1`` behind the same
  dependency, and sent neither credential nor tenant.
* The demo seed's kickoff posted to agents ``/investigate``, which does not
  exist; the route is ``POST /api/v1/cases/{case_id}/investigate`` with an
  ``alert_summary`` body and a declared tenant.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx
import pytest

pytestmark = pytest.mark.asyncio


class Capture:
    def __init__(self, reply: dict[str, Any]) -> None:
        self.requests: list[httpx.Request] = []
        self.reply = reply

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(200, json=self.reply)


def _route_client_through(monkeypatch: pytest.MonkeyPatch, module: Any, capture: Capture) -> type[httpx.AsyncClient]:
    """Send the module's outbound client to ``capture``; return the real class.

    ``module.httpx`` is the shared ``httpx`` module, so a test that also needs
    an ordinary client must build it from the class returned here.
    """
    real = httpx.AsyncClient

    def _client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(capture)
        return real(*args, **kwargs)

    monkeypatch.setattr(module.httpx, "AsyncClient", _client)
    return real


async def test_the_hunt_proxy_reaches_the_agents_hunt_route_for_the_callers_tenant(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.api.v1.deps import CurrentUser, get_current_user
    from app.api.v1.endpoints import cases
    from app.main import app

    capture = Capture({"hypothesis": "rare parent of powershell", "checked": True, "matches": [], "refusals": []})
    real_client = _route_client_through(monkeypatch, cases, capture)
    monkeypatch.setattr(cases, "_AGENTS_URL", "http://agents.test")
    monkeypatch.setattr(cases, "_AGENTS_SERVICE_TOKEN", "svc-token")
    tenant = uuid.uuid4()
    analyst = CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=tenant,
        role="infosec",
        email="analyst@example.test",
        resolved_permissions=frozenset({"hunts:read"}),
    )
    app.dependency_overrides[get_current_user] = lambda: analyst
    try:
        async with real_client(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            await client.post("/api/v1/agents/hunt", json={"hypothesis": "rare parent of powershell"})
    finally:
        app.dependency_overrides.pop(get_current_user, None)

    (sent,) = capture.requests
    assert (sent.method, sent.url.path) == ("POST", "/api/v1/hunt"), f"agents does not serve {sent.method} {sent.url.path}"
    assert sent.headers.get("X-AiSOC-Tenant-ID") == str(tenant), "agents refuses a service token that names no tenant"
    assert sent.headers.get("Authorization") == "Bearer svc-token"
    assert json.loads(sent.content)["tenant_id"] == str(tenant)


async def test_the_posture_fetch_reaches_the_connectors_route_with_credential_and_tenant(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core import connectors_auth
    from app.services.effective_permissions import posture_loader

    capture = Capture({"config": {"policy": "x"}})
    _route_client_through(monkeypatch, posture_loader, capture)
    monkeypatch.setattr(connectors_auth, "service_token", lambda: "svc-token")
    tenant = uuid.uuid4()

    fetcher = posture_loader.HttpResourceConfigFetcher("http://connectors.test", {"api_key": "k"}, {}, tenant_id=tenant)
    await fetcher("okta", "group-1", "2026-12-27T00:00:00Z")

    (sent,) = capture.requests
    assert (sent.method, sent.url.path) == ("POST", "/api/v1/connectors/okta/resource_config")
    assert sent.headers.get("X-AiSOC-Tenant-ID") == str(tenant)
    assert sent.headers.get("Authorization") == "Bearer svc-token"


async def test_the_demo_kickoff_reaches_the_agents_investigate_route(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.api.v1.dev_auth import DEMO_TENANT_ID
    from app.scripts import demo_seed

    capture = Capture({"run_id": "r-2", "case_id": demo_seed.DEMO_CASE_ID, "status": "running", "message": ""})
    monkeypatch.setattr(demo_seed, "AGENTS_API_URL", "http://agents.test")
    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", "svc-token")
    async with httpx.AsyncClient(transport=httpx.MockTransport(capture)) as client:
        run_id = await demo_seed._kickoff_investigation(client)

    (sent,) = capture.requests
    assert (sent.method, sent.url.path) == ("POST", f"/api/v1/cases/{demo_seed.DEMO_CASE_ID}/investigate")
    assert sent.headers.get("X-AiSOC-Tenant-ID") == str(DEMO_TENANT_ID)
    assert sent.headers.get("Authorization") == "Bearer svc-token"
    body = json.loads(sent.content)
    assert set(body) == {"alert_summary", "raw_alert", "tenant_id"}, "agents' InvestigateRequest takes these fields"
    assert body["alert_summary"]
    assert run_id == "r-2"
