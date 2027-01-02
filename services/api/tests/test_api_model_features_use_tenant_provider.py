"""The API's model features send a tenant's prompts to the tenant's own provider.

Rule translation, knowledge-base answers, phishing triage, hunt query drafting
and detection drafting each built their request from the deployment's default
route alone. A tenant that set its own provider still had every one of those
prompts sent to the bundled model: the same defect a reviewer found in the
Copilot, in five more places.

Real HTTP: two loopback model servers, one standing in for the tenant's
endpoint and one for the default gateway. Only the tenant's configuration
lookup is replaced, because it reads Postgres.
"""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from collections.abc import Callable, Coroutine, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from app.api.v1.endpoints import hunts, knowledge_base, nl_detection, phishing, translation
from app.services import llm_safety, residency, tenant_chat_route
from app.services.llm_resolver import LlmConfig

_CONTENT = json.dumps(
    {
        "sigma": "title: x",
        "kql": "x",
        "spl": "x",
        "esql": "x",
        "verdict": "benign",
        "confidence": 0.5,
        "summary": "x",
        "indicators": [],
    }
)


class _Server:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - stdlib name
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
                payload = json.dumps(
                    {
                        "choices": [{"message": {"role": "assistant", "content": _CONTENT}}],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_: Any) -> None:
                return

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def servers(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[_Server, _Server]]:
    tenant, default = _Server(), _Server()
    # The default route: the gateway every caller resolves through env.
    monkeypatch.setenv("LLM_GATEWAY_URL", default.url)
    monkeypatch.setenv("LITELLM_MASTER_KEY", "gateway-master-key")
    monkeypatch.delenv("LLM_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("LLM_BASE_URL", raising=False)

    async def _no_residency(*_: Any, **__: Any) -> None:
        return None

    monkeypatch.setattr(residency, "check_model_call", _no_residency)
    monkeypatch.setattr(llm_safety.residency, "check_model_call", _no_residency)
    yield tenant, default
    tenant.close()
    default.close()


def _tenant_config(base_url: str, *, allowed: bool = True, reason: str = "") -> LlmConfig:
    return LlmConfig(
        allowed=allowed,
        base_url=f"{base_url}/v1",
        model="tenant-model-7b",
        api_key="tenant-secret",
        source="tenant",
        reason=reason,
        model_from_tenant=True,
        base_url_from_tenant=True,
        api_key_from_tenant=True,
    )


def _use_config(monkeypatch: pytest.MonkeyPatch, cfg: LlmConfig | None) -> None:
    async def _load(_tenant_id: uuid.UUID) -> LlmConfig:
        if cfg is None:
            return LlmConfig(allowed=True, base_url="", model="", api_key=None, source="environment", reason="")
        return cfg

    monkeypatch.setattr(tenant_chat_route, "_load_tenant_config", _load)


TENANT = uuid.uuid4()

_FEATURES: dict[str, Callable[[], Coroutine[Any, Any, Any]]] = {
    "translation": lambda: translation._llm_translate(
        translation.TranslateRequest(source_format="sigma", source_rule="title: rule one", target_formats=["kql"]),
        tenant_id=TENANT,
    ),
    "knowledge_base": lambda: knowledge_base._synthesise(
        "How do we rotate keys?",
        [knowledge_base.KBChunk(doc_id=uuid.uuid4(), title="Runbook", chunk_index=0, content="Rotate quarterly.")],
        tenant_id=TENANT,
    ),
    "phishing": lambda: phishing._triage("email", "Please review the attached invoice.", [], tenant_id=TENANT),
    "hunts": lambda: hunts._generate_queries("Attackers use scheduled tasks for persistence", None, tenant_id=TENANT),
    "nl_detection": lambda: nl_detection._llm_translate(
        nl_detection.NLDetectionRequest(description="A scheduled task created by an unusual parent process"),
        tenant_id=TENANT,
    ),
}


@pytest.mark.parametrize("feature", sorted(_FEATURES))
def test_tenant_provider_receives_the_prompt(feature: str, servers: tuple[_Server, _Server], monkeypatch: pytest.MonkeyPatch) -> None:
    tenant, default = servers
    _use_config(monkeypatch, _tenant_config(tenant.url))

    asyncio.run(_FEATURES[feature]())

    assert default.requests == [], f"{feature} sent the tenant's prompt to the default gateway"
    assert len(tenant.requests) == 1, f"{feature} did not call the tenant's endpoint"
    call = tenant.requests[0]
    assert call["path"] == "/v1/chat/completions"
    assert call["body"]["model"] == "tenant-model-7b"
    assert call["auth"] == "Bearer tenant-secret"


@pytest.mark.parametrize("feature", sorted(_FEATURES))
def test_no_tenant_provider_keeps_the_default_route(
    feature: str, servers: tuple[_Server, _Server], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Negative control: a tenant with nothing set is unchanged."""
    tenant, default = servers
    _use_config(monkeypatch, None)

    asyncio.run(_FEATURES[feature]())

    assert tenant.requests == []
    assert len(default.requests) == 1
    assert default.requests[0]["auth"] == "Bearer gateway-master-key"


@pytest.mark.parametrize("feature", sorted(_FEATURES))
def test_a_refused_tenant_provider_is_not_replaced_by_the_default(
    feature: str, servers: tuple[_Server, _Server], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The tenant chose where its data goes; a refusal must not reroute it."""
    tenant, default = servers
    _use_config(monkeypatch, _tenant_config(tenant.url, allowed=False, reason="air-gap policy blocks this endpoint"))

    if feature == "nl_detection":
        # Detection drafting reports the refusal instead of returning nothing.
        with pytest.raises(nl_detection.ModelUnavailable, match="refused to call it"):
            asyncio.run(_FEATURES[feature]())
    else:
        assert asyncio.run(_FEATURES[feature]()) is None

    assert default.requests == [], f"{feature} rerouted a refused tenant's prompt to the default gateway"
    assert tenant.requests == []
