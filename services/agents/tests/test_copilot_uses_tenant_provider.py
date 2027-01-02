"""The Copilot answers through the tenant's own model provider when one is set.

A reviewer configured his own endpoint under Settings, then asked the Copilot a
question and got "the configured model did not return a reply". Auto-triage
bound the tenant's provider; the Copilot never did, so it called the
deployment's default route (the bundled local model, busy with triage) and
timed out there.

Two loopback servers stand in for the deployment's gateway and the tenant's
endpoint. Model construction, the HTTP transport, the tool loop and the router
are real; the tenant configuration is a fixture because resolving it needs the
credential vault, which has its own tests.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from app.api import conversation_store, copilot
from app.security import llm_resolver
from app.security.llm_resolver import LlmConfig
from fastapi import FastAPI

from tests.test_copilot_live_reads import SECRET, TENANT, token


def _model_server(answer: str) -> tuple[ThreadingHTTPServer, list[dict]]:
    calls: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            calls.append({"path": self.path, "body": body, "auth": self.headers.get("Authorization")})
            payload = json.dumps(
                {
                    "id": "tenant-provider-regression",
                    "object": "chat.completion",
                    "created": 1,
                    "model": body.get("model"),
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": answer}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, calls


@pytest.fixture
def two_providers() -> Iterator[tuple[str, list[dict], str, list[dict]]]:
    gateway, gateway_calls = _model_server("The deployment default answered.")
    tenant, tenant_calls = _model_server("The tenant's own model answered.")
    try:
        yield (
            f"http://127.0.0.1:{gateway.server_port}",
            gateway_calls,
            f"http://127.0.0.1:{tenant.server_port}",
            tenant_calls,
        )
    finally:
        for server in (gateway, tenant):
            server.shutdown()
            server.server_close()


def _tenant_config(base: str) -> LlmConfig:
    return LlmConfig(
        allowed=True,
        base_url=base + "/v1",
        model="tenant-chosen-model",
        api_key="tenant-own-key",
        source="tenant",
        reason="",
        model_from_tenant=True,
        base_url_from_tenant=True,
        api_key_from_tenant=True,
    )


async def _ask(monkeypatch: pytest.MonkeyPatch, *, stream: bool) -> dict:
    saved: list[dict] = []

    async def append(**kwargs):
        saved.extend(kwargs["new_messages"])
        return conversation_store.Conversation("conversation-1", "test", saved, datetime.now(UTC).isoformat())

    monkeypatch.setattr(conversation_store, "append_messages", append)
    app = FastAPI()
    app.include_router(copilot.router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://console.test") as browser:
        response = await browser.post(
            "/api/v1/copilot/chat" + ("/stream" if stream else ""),
            headers={"Authorization": "Bearer " + token()},
            json={"message": "Summarise critical alerts in the last 24 hours."},
        )
    assert response.status_code == 200, response.text
    payload = json.loads(response.text.splitlines()[0]) if stream else response.json()
    # Streaming sends the reply as NDJSON chunks, split mid-word; join them.
    if stream:
        lines = [json.loads(line) for line in response.text.splitlines() if line.strip()]
        payload["_text"] = "".join(str(line.get("delta") or "") for line in lines)
    else:
        payload["_text"] = payload["reply"]["content"]
    return payload


def _env(monkeypatch: pytest.MonkeyPatch, gateway: str) -> None:
    monkeypatch.setenv("SECRET_KEY", SECRET)
    monkeypatch.setenv("LLM_GATEWAY_URL", gateway + "/v1")
    monkeypatch.setenv("LITELLM_MASTER_KEY", "deployment-gateway-key")
    monkeypatch.setenv("AISOC_API_URL", gateway)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.asyncio
@pytest.mark.parametrize("stream", [False, True])
async def test_copilot_calls_the_tenants_endpoint_not_the_deployment_default(monkeypatch, two_providers, stream):
    gateway, gateway_calls, tenant, tenant_calls = two_providers
    _env(monkeypatch, gateway)

    async def resolve(tenant_ref):
        assert tenant_ref == str(TENANT)
        return _tenant_config(tenant)

    monkeypatch.setattr(llm_resolver, "resolve_llm_config", resolve)

    payload = await _ask(monkeypatch, stream=stream)

    model_calls = [c for c in gateway_calls if c["path"].endswith("/chat/completions")]
    assert model_calls == [], "the Copilot called the deployment default although the tenant set its own provider"
    assert tenant_calls, "the tenant's endpoint was never called"
    assert tenant_calls[0]["path"] == "/v1/chat/completions"
    assert tenant_calls[0]["body"]["model"] == "tenant-chosen-model"
    assert tenant_calls[0]["auth"] == "Bearer tenant-own-key"
    assert payload["source"] == "llm", payload
    assert "tenant's own model answered" in payload["_text"]


@pytest.mark.asyncio
async def test_without_a_tenant_provider_the_deployment_default_still_answers(monkeypatch, two_providers):
    gateway, gateway_calls, _tenant, tenant_calls = two_providers
    _env(monkeypatch, gateway)

    async def resolve(_tenant_ref):
        return LlmConfig(
            allowed=True,
            base_url=gateway + "/v1",
            model="aisoc-copilot",
            api_key="deployment-gateway-key",
            source="environment",
            reason="",
        )

    monkeypatch.setattr(llm_resolver, "resolve_llm_config", resolve)

    payload = await _ask(monkeypatch, stream=False)

    assert tenant_calls == []
    assert [c for c in gateway_calls if c["path"].endswith("/chat/completions")]
    assert gateway_calls[0]["body"]["model"] == "aisoc-copilot"
    assert payload["source"] == "llm", payload


@pytest.mark.asyncio
async def test_a_tenant_provider_that_is_refused_is_reported_not_bypassed(monkeypatch, two_providers):
    """A tenant endpoint blocked by policy must not quietly fall back to the default route."""
    gateway, gateway_calls, tenant, tenant_calls = two_providers
    _env(monkeypatch, gateway)

    async def resolve(_tenant_ref):
        return LlmConfig(
            allowed=False,
            base_url=tenant + "/v1",
            model="tenant-chosen-model",
            api_key=None,
            source="tenant",
            reason="air-gap mode blocks this endpoint",
            base_url_from_tenant=True,
        )

    monkeypatch.setattr(llm_resolver, "resolve_llm_config", resolve)

    payload = await _ask(monkeypatch, stream=False)

    assert gateway_calls == [] and tenant_calls == []
    assert payload["source"] == "template"
    assert "air-gap mode blocks this endpoint" in payload["_text"]
