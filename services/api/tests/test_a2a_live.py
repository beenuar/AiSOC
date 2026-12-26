"""A2A both ways, through the shipped app and real PostgreSQL.

Inbound: the Agent Card and the JSON-RPC endpoint, driven by AiSOC's own A2A
client builders and parsers, so the two directions are checked against each
other as well as against the protocol. The agents service is the one thing
stood in for: the launch route's call to it is replaced by a function that
records the run the way the agents service does, so the task that comes back
is read from a real ``investigation_runs`` row.

Outbound: two real HTTP servers on loopback play outside agents, one speaking
A2A 1.0 and one 0.3, and the registry, delegation and refresh routes talk to
them over the network.
"""

from __future__ import annotations

import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio
RPC = "/api/v1/a2a"


@pytest_asyncio.fixture
async def api(monkeypatch: pytest.MonkeyPatch):
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("the A2A proof requires live PostgreSQL")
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
    from app.api.v1.endpoints import cases
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, uid = uuid.uuid4(), uuid.uuid4()
    perms = {"alerts:read", "cases:read", "cases:write", "settings:write"}

    def _user() -> CurrentUser:
        return CurrentUser(
            user_id=uid, tenant_id=tenant, role="admin", email=f"t-{tenant.hex}@example.test", resolved_permissions=frozenset(perms)
        )

    async with seed.begin() as conn:
        await conn.execute(
            text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'a2a', :slug)"), {"id": tenant, "slug": "a2a-" + tenant.hex}
        )
        await conn.execute(
            text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:id, :t, :e, :e, 'x')"),
            {"id": uid, "t": tenant, "e": f"t-{tenant.hex}@example.test"},
        )

    launched: list[dict[str, Any]] = []

    async def _agents_service(method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Records the run as the agents service does, and answers as it does."""
        assert method == "POST" and path.endswith("/investigate"), (method, path)
        run_id = uuid.uuid4()
        case_id = path.split("/")[-2]
        async with seed.begin() as conn:
            await conn.execute(
                text("INSERT INTO investigation_runs (id, tenant_id, case_id, status, alert_summary) VALUES (:id, :t, :c, 'running', :s)"),
                {"id": run_id, "t": tenant, "c": case_id, "s": kwargs["json"]["alert_summary"]},
            )
        launched.append({"case_id": case_id, **kwargs["json"]})
        return httpx.Response(200, json={"run_id": str(run_id), "case_id": case_id, "status": "running", "message": "started"})

    monkeypatch.setattr(cases, "_agents_proxy", _agents_service)
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = _user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client, perms, seed, tenant, launched
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        await seed.dispose()


async def _rpc(client: httpx.AsyncClient, method: str, params: dict[str, Any]) -> dict[str, Any]:
    resp = await client.post(RPC, json={"jsonrpc": "2.0", "id": "r1", "method": method, "params": params}, headers={"A2A-Version": "1.0"})
    assert resp.status_code == 200, resp.text
    body: dict[str, Any] = resp.json()
    assert body["jsonrpc"] == "2.0" and body["id"] == "r1"
    return body


async def test_the_card_is_one_aisocs_own_client_can_use(api) -> None:
    from app.services import a2a

    client, *_ = api
    card = (await client.get("/.well-known/agent-card.json")).json()
    for field in (
        "name",
        "description",
        "supportedInterfaces",
        "version",
        "capabilities",
        "defaultInputModes",
        "defaultOutputModes",
        "skills",
    ):
        assert card[field], field
    assert {s["id"] for s in card["skills"]} == {"investigate-case", "alert-verdict"}
    assert all(s["tags"] and s["description"] for s in card["skills"])
    remote = a2a.read_card(card, card_url="http://testserver/.well-known/agent-card.json")
    assert remote.protocol_version == "1.0" and remote.endpoint_url.endswith("/api/v1/a2a")


async def test_a_verdict_comes_back_as_a_message(api) -> None:
    from app.services import a2a

    client, _perms, seed, tenant, _launched = api
    triaged, untriaged = uuid.uuid4(), uuid.uuid4()
    async with seed.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO alerts (id, tenant_id, title, severity, status, ai_summary, confidence) VALUES "
                "(:a, :t, 'Beacon to rare domain', 'high', 'new', 'Likely C2 beaconing from WS-12.', 82), "
                "(:b, :t, 'Odd login', 'low', 'new', NULL, NULL)"
            ),
            {"a": triaged, "b": untriaged, "t": tenant},
        )
    method, params = a2a.build_send(
        protocol_version="1.0", text="verdict please", context_id=None, data={"skill": "alert-verdict", "alertId": str(triaged)}
    )
    outcome = a2a.read_result((await _rpc(client, method, params))["result"])
    assert outcome.kind == "message" and "Likely C2 beaconing" in outcome.text
    data = next(p["data"] for p in outcome.raw["message"]["parts"] if "data" in p)
    assert data["triaged"] is True and data["confidence"] == 82

    _, params = a2a.build_send(protocol_version="1.0", text=f"What was the triage verdict on {untriaged}?", context_id=None)
    outcome = a2a.read_result((await _rpc(client, "SendMessage", params))["result"])
    assert "Nothing has triaged" in outcome.text, "an absent verdict is not reported as benign"


async def test_an_investigation_is_a_task_backed_by_the_run(api) -> None:
    from app.services import a2a

    client, perms, seed, tenant, launched = api
    case_id = uuid.uuid4()
    async with seed.begin() as conn:
        await conn.execute(
            text("INSERT INTO aisoc_cases (id, tenant_id, title) VALUES (:id, :t, 'Suspicious beacon')"), {"id": case_id, "t": tenant}
        )

    _, params = a2a.build_send(protocol_version="1.0", text=f"Investigate case {case_id}, the beacon looks like C2", context_id=None)
    outcome = a2a.read_result((await _rpc(client, "SendMessage", params))["result"])
    assert outcome.kind == "task" and outcome.state == "TASK_STATE_SUBMITTED"
    assert outcome.context_id == str(case_id)
    assert launched[0]["case_id"] == str(case_id) and "beacon looks like C2" in launched[0]["alert_summary"]

    task_id = outcome.task_id
    working = a2a.read_result((await _rpc(client, "GetTask", {"id": task_id}))["result"])
    assert working.state == "TASK_STATE_WORKING"

    async with seed.begin() as conn:
        await conn.execute(text("UPDATE investigation_runs SET status = 'completed', completed_at = now() WHERE id = :id"), {"id": task_id})
        await conn.execute(
            text(
                "INSERT INTO investigation_events (run_id, tenant_id, seq, kind, agent, summary) "
                "VALUES (:r, :t, 1, 'report', 'reporter', :s)"
            ),
            {"r": task_id, "t": tenant, "s": "Confirmed C2 over HTTPS from WS-12; isolate and reset the user's credentials."},
        )
    done = a2a.read_result((await _rpc(client, "GetTask", {"id": task_id}))["result"])
    assert done.state == "TASK_STATE_COMPLETED" and "Confirmed C2" in done.text

    assert (await _rpc(client, "CancelTask", {"id": task_id}))["error"]["code"] == a2a.TASK_NOT_CANCELABLE
    assert (await _rpc(client, "GetTask", {"id": str(uuid.uuid4())}))["error"]["code"] == a2a.TASK_NOT_FOUND
    assert (await _rpc(client, "SendStreamingMessage", params))["error"]["code"] == a2a.UNSUPPORTED_OPERATION
    assert (await _rpc(client, "tasks/send", {}))["error"]["code"] == a2a.METHOD_NOT_FOUND

    async with seed.connect() as conn:
        audited = (
            await conn.execute(
                text("SELECT count(*) FROM audit_log WHERE tenant_id = :t AND action = 'a2a.message.received'"), {"t": tenant}
            )
        ).scalar_one()
    assert audited == 1

    perms.discard("cases:write")
    refused = await client.post(RPC, json={"jsonrpc": "2.0", "id": 2, "method": "SendMessage", "params": params})
    assert refused.status_code == 403, "a key that may only read cannot start an investigation over A2A"


class _RemoteAgent:
    """An outside agent on loopback: serves a card and answers JSON-RPC."""

    def __init__(self, version: str) -> None:
        self.version = version
        self.requests: list[dict[str, Any]] = []
        self.headers: list[dict[str, str]] = []
        self.card_reads = 0
        remote = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                pass

            def do_GET(self) -> None:  # noqa: N802
                remote.card_reads += 1
                self._send(remote.card())

            def do_POST(self) -> None:  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                remote.requests.append(body)
                remote.headers.append({k.lower(): v for k, v in self.headers.items()})
                self._send({"jsonrpc": "2.0", "id": body["id"], "result": remote.answer(body)})

            def _send(self, payload: dict[str, Any]) -> None:
                data = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def card(self) -> dict[str, Any]:
        skills = [{"id": "ioc-lookup", "name": "IOC lookup", "description": "Looks up an indicator.", "tags": ["intel"]}]
        if self.version == "0.3":
            return {
                "name": "Legacy intel agent",
                "description": "d",
                "url": f"{self.url}/rpc",
                "protocolVersion": "0.3.0",
                "preferredTransport": "JSONRPC",
                "skills": skills,
            }
        return {
            "name": "Intel agent",
            "description": "d",
            "version": "1",
            "supportedInterfaces": [{"url": f"{self.url}/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
            "capabilities": {},
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": skills,
        }

    def answer(self, body: dict[str, Any]) -> dict[str, Any]:
        if self.version == "0.3":
            if body["method"] == "message/send":
                return {"kind": "task", "id": "legacy-1", "contextId": "ctx-9", "status": {"state": "working"}}
            return {
                "kind": "task",
                "id": "legacy-1",
                "contextId": "ctx-9",
                "status": {"state": "completed"},
                "artifacts": [{"parts": [{"kind": "text", "text": "seen in 3 feeds"}]}],
            }
        if body["method"] == "SendMessage":
            return {"task": {"id": "remote-1", "contextId": "ctx-1", "status": {"state": "TASK_STATE_WORKING"}}}
        return {
            "task": {
                "id": "remote-1",
                "contextId": "ctx-1",
                "status": {"state": "TASK_STATE_COMPLETED"},
                "artifacts": [{"artifactId": "a", "parts": [{"text": "45.9.148.99 is a known C2 node"}]}],
            }
        }

    def close(self) -> None:
        self.server.shutdown()


async def test_aisoc_delegates_to_outside_agents(api, monkeypatch: pytest.MonkeyPatch) -> None:
    client, perms, seed, tenant, _launched = api
    v1, v03 = _RemoteAgent("1.0"), _RemoteAgent("0.3")
    try:
        refused = await client.post("/api/v1/a2a/remote-agents", json={"cardUrl": f"{v1.url}/.well-known/agent-card.json"})
        assert refused.status_code == 422 and "refused to contact" in refused.json()["detail"], (
            "loopback is refused unless the operator names it"
        )
        assert v1.card_reads == 0, "refused before any request left"

        # The documented way to admit a deliberate loopback target.
        monkeypatch.setenv("AISOC_SSRF_ALLOW_HOSTS", "127.0.0.1")
        token = "remote-secret-token-value"
        created = await client.post("/api/v1/a2a/remote-agents", json={"cardUrl": f"{v1.url}/.well-known/agent-card.json", "token": token})
        assert created.status_code == 201, created.text
        agent = created.json()
        assert agent["name"] == "Intel agent" and agent["protocolVersion"] == "1.0" and agent["hasToken"] is True
        assert token not in created.text
        async with seed.connect() as conn:
            stored = (
                await conn.execute(text("SELECT auth_ciphertext FROM aisoc_a2a_remote_agents WHERE id = :id"), {"id": agent["id"]})
            ).scalar_one()
        assert stored and token not in stored, "the credential is stored encrypted"

        case_id = uuid.uuid4()
        async with seed.begin() as conn:
            await conn.execute(
                text("INSERT INTO aisoc_cases (id, tenant_id, title) VALUES (:id, :t, 'Beacon')"), {"id": case_id, "t": tenant}
            )
        sent = await client.post(
            f"/api/v1/a2a/remote-agents/{agent['id']}/delegations",
            json={"text": "What do you know about 45.9.148.99?", "caseId": str(case_id)},
        )
        assert sent.status_code == 201, sent.text
        delegation = sent.json()
        assert delegation["state"] == "TASK_STATE_WORKING" and delegation["remoteTaskId"] == "remote-1"
        assert v1.requests[0]["method"] == "SendMessage"
        assert v1.requests[0]["params"]["message"]["role"] == "ROLE_USER"
        assert v1.headers[0]["a2a-version"] == "1.0" and v1.headers[0]["authorization"] == f"Bearer {token}"

        refreshed = (await client.post(f"/api/v1/a2a/delegations/{delegation['id']}/refresh")).json()
        assert refreshed["state"] == "TASK_STATE_COMPLETED" and "known C2 node" in refreshed["responseText"]
        assert v1.requests[1] == {"jsonrpc": "2.0", "id": v1.requests[1]["id"], "method": "GetTask", "params": {"id": "remote-1"}}
        listed = (await client.get("/api/v1/a2a/delegations", params={"case_id": str(case_id)})).json()
        assert [d["id"] for d in listed] == [delegation["id"]]

        legacy = (await client.post("/api/v1/a2a/remote-agents", json={"cardUrl": f"{v03.url}/card"})).json()
        assert legacy["protocolVersion"] == "0.3" and legacy["hasToken"] is False
        old = (await client.post(f"/api/v1/a2a/remote-agents/{legacy['id']}/delegations", json={"text": "lookup 45.9.148.99"})).json()
        assert old["state"] == "TASK_STATE_WORKING"
        assert v03.requests[0]["method"] == "message/send" and v03.requests[0]["params"]["message"]["parts"][0]["kind"] == "text"
        done = (await client.post(f"/api/v1/a2a/delegations/{old['id']}/refresh")).json()
        assert done["state"] == "TASK_STATE_COMPLETED" and done["responseText"] == "seen in 3 feeds"
        assert v03.requests[1]["method"] == "tasks/get"

        v03.close()
        broken = (await client.post(f"/api/v1/a2a/remote-agents/{legacy['id']}/delegations", json={"text": "again"})).json()
        assert broken["state"] == "TASK_STATE_FAILED" and "could not reach" in broken["error"], "a failed delegation is recorded, not lost"

        perms.discard("settings:write")
        refused = await client.delete(f"/api/v1/a2a/remote-agents/{agent['id']}")
        assert refused.status_code == 403
        perms.add("settings:write")
        removed = await client.delete(f"/api/v1/a2a/remote-agents/{agent['id']}")
        assert removed.status_code == 204
        assert [a["id"] for a in (await client.get("/api/v1/a2a/remote-agents")).json()] == [legacy["id"]]
    finally:
        v1.close()
        try:
            v03.close()
        except Exception:  # noqa: BLE001 - already closed above
            pass
