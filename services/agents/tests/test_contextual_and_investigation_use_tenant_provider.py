"""Contextual actions and investigations go to the tenant's own provider.

The Copilot fix bound the tenant's provider around its model calls. Two more
console features call a model for a tenant and bound nothing: the contextual
buttons ("Explain this alert" and the rest) and case investigations. A tenant
that had set its own provider still had those prompts sent to the default
route.

Contextual actions run through the real router, model construction and HTTP
transport against two loopback model servers. The investigation orchestrator
needs Kafka, tools and a ledger, so its test replaces only the stream and
checks what the runner binds around it.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx
import pytest
from app.api import contextual, investigate
from app.llm.override_context import current_override
from app.security import llm_resolver
from app.security.llm_resolver import LlmConfig
from fastapi import FastAPI

from tests.test_copilot_live_reads import TENANT, token
from tests.test_copilot_uses_tenant_provider import _env, _tenant_config, two_providers  # noqa: F401


def _refused(base: str) -> LlmConfig:
    return LlmConfig(
        allowed=False,
        base_url=base + "/v1",
        model="tenant-chosen-model",
        api_key=None,
        source="tenant",
        reason="air-gap mode blocks this endpoint",
        base_url_from_tenant=True,
    )


def _default(base: str) -> LlmConfig:
    return LlmConfig(
        allowed=True,
        base_url=base + "/v1",
        model="aisoc-copilot",
        api_key="deployment-gateway-key",
        source="environment",
        reason="",
    )


async def _action(stream: bool) -> dict[str, Any]:
    app = FastAPI()
    app.include_router(contextual.router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://console.test") as browser:
        response = await browser.post(
            "/api/v1/contextual/action" + ("/stream" if stream else ""),
            headers={"Authorization": "Bearer " + token()},
            json={"page": "alerts", "action": "explain", "entity_id": "alert-1"},
        )
    assert response.status_code == 200, response.text
    if not stream:
        return response.json()
    lines = [json.loads(line) for line in response.text.splitlines() if line.strip()]
    return {"content": "".join(str(line.get("delta") or "") for line in lines), "lines": lines}


def _model_calls(calls: list[dict]) -> list[dict]:
    return [c for c in calls if c["path"].endswith("/chat/completions")]


@pytest.mark.asyncio
@pytest.mark.parametrize("stream", [False, True])
async def test_contextual_action_calls_the_tenants_endpoint(monkeypatch, two_providers, stream):  # noqa: F811
    gateway, gateway_calls, tenant, tenant_calls = two_providers
    _env(monkeypatch, gateway)

    async def resolve(tenant_ref):
        assert tenant_ref == str(TENANT)
        return _tenant_config(tenant)

    monkeypatch.setattr(llm_resolver, "resolve_llm_config", resolve)

    payload = await _action(stream)

    assert _model_calls(gateway_calls) == [], "the contextual action used the default route"
    assert tenant_calls and tenant_calls[0]["body"]["model"] == "tenant-chosen-model"
    assert tenant_calls[0]["auth"] == "Bearer tenant-own-key"
    if not stream:
        # The loopback server answers in one JSON body, not server-sent events,
        # so only the non-streaming reply can be read back here.
        assert "tenant's own model answered" in payload["content"]


@pytest.mark.asyncio
async def test_contextual_action_without_a_tenant_provider_uses_the_default(monkeypatch, two_providers):  # noqa: F811
    gateway, gateway_calls, _tenant, tenant_calls = two_providers
    _env(monkeypatch, gateway)

    async def resolve(_tenant_ref):
        return _default(gateway)

    monkeypatch.setattr(llm_resolver, "resolve_llm_config", resolve)

    payload = await _action(False)

    assert tenant_calls == []
    assert _model_calls(gateway_calls)
    assert payload["fallback"] is False


@pytest.mark.asyncio
async def test_contextual_action_with_a_refused_provider_is_not_rerouted(monkeypatch, two_providers):  # noqa: F811
    gateway, gateway_calls, tenant, tenant_calls = two_providers
    _env(monkeypatch, gateway)

    async def resolve(_tenant_ref):
        return _refused(tenant)

    monkeypatch.setattr(llm_resolver, "resolve_llm_config", resolve)

    payload = await _action(False)

    assert _model_calls(gateway_calls) == [], "a refused tenant's prompt went to the default route"
    assert tenant_calls == []
    assert payload["fallback"] is True
    assert "air-gap mode blocks this endpoint" in payload["content"]


def _investigation(monkeypatch: pytest.MonkeyPatch, resolve) -> tuple[list[Any], dict[str, Any]]:
    seen: list[Any] = []
    failed: dict[str, Any] = {}

    async def stream(**_kwargs):
        seen.append(current_override())
        yield {"type": "done", "state": {"report_md": "done"}}

    async def emit(*_args, **_kwargs):
        return None

    async def fail(run_id, _run_uuid, _tenant, reason):
        failed["reason"] = reason

    monkeypatch.setattr(llm_resolver, "resolve_llm_config", resolve)
    monkeypatch.setattr(investigate, "_investigate_stream", stream)
    monkeypatch.setattr(investigate, "_emit_event", emit)
    monkeypatch.setattr(investigate, "_fail_run", fail)
    return seen, failed


async def _run(req_tenant: str) -> str:
    run_id = str(uuid.uuid4())
    investigate._runs[run_id] = {"status": "running", "tenant_id": req_tenant}
    req = investigate.InvestigateRequest(alert_summary="x", raw_alert={}, tenant_id=req_tenant)
    await investigate._run_and_store(run_id, "case-1", req)
    return run_id


@pytest.mark.asyncio
async def test_investigation_runs_with_the_tenants_provider_bound(monkeypatch):
    async def resolve(tenant_ref):
        assert tenant_ref == str(TENANT)
        return _tenant_config("http://tenant.example")

    seen, failed = _investigation(monkeypatch, resolve)
    await _run(str(TENANT))

    assert failed == {}
    assert seen and seen[0] is not None, "the investigation ran with no tenant provider bound"
    assert seen[0]["base_url"] == "http://tenant.example/v1"
    assert seen[0]["model"] == "tenant-chosen-model"
    assert seen[0]["api_key"] == "tenant-own-key"


@pytest.mark.asyncio
async def test_investigation_without_a_tenant_provider_binds_nothing(monkeypatch):
    async def resolve(_tenant_ref):
        return _default("http://gateway.example")

    seen, failed = _investigation(monkeypatch, resolve)
    await _run(str(TENANT))

    assert failed == {}
    assert seen == [None]


@pytest.mark.asyncio
async def test_investigation_with_a_refused_provider_fails_without_calling_a_model(monkeypatch):
    async def resolve(_tenant_ref):
        return _refused("http://tenant.example")

    seen, failed = _investigation(monkeypatch, resolve)
    await _run(str(TENANT))

    assert seen == [], "the investigation ran although the tenant's provider was refused"
    assert "air-gap mode blocks this endpoint" in failed["reason"]
