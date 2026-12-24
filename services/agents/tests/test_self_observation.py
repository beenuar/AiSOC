"""AiSOC's own agents report their AI activity to AiSOC.

Through the real call paths: a model call through ``safe_ainvoke`` inside
``run_with_tools``, and tool calls through ``ToolRegistry.execute``, with
the real HTTP client posting to an ``httpx.MockTransport`` that stands where
the ingest service is. The events are then checked against the ingest
``ai-runtime`` template and the AI SDK's secret shapes, so a renamed field
or pattern fails here rather than silently never matching a rule. The fusion
half (the same events firing the AI runtime rules in the real engine) is
``services/fusion/tests/test_agent_self_observation_rules.py``.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import yaml
from app.agents.tool_loop import run_with_tools
from app.core import self_observation as so
from app.core.cost_telemetry import CostTracker
from app.security.agent_identity import issue_identity
from app.tools.registry import Tool, ToolRegistry

REPO = Path(__file__).resolve().parents[3]
TENANT = "11111111-1111-1111-1111-111111111111"
# AWS's own published example key, assembled so the repository's secret scan
# does not need a line-numbered exception for it.
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


class _Ingest:
    def __init__(self, status: int = 202) -> None:
        self.requests: list[httpx.Request] = []
        self.status = status

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self.status, json={"accepted": 1})

    def events(self) -> list[dict]:
        out = []
        for r in self.requests:
            out.extend(json.loads(r.content)["events"])
        return out


@pytest.fixture
def ingest(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AISOC_AGENT_SELF_OBSERVATION", "1")
    sink = _Ingest()
    so.set_observer(so.SelfObserver("http://ingest-worker:8080", token="svc-token", transport=httpx.MockTransport(sink)))
    yield sink
    so.set_observer(None)


class _FakeLLM:
    aisoc_tenant_id = TENANT
    aisoc_provider = "openai"
    model_name = "gpt-test"

    def __init__(self, script: list, *, pseudonymize: bool = False) -> None:
        # Off here so the key reaches the provider; the case where AiSOC's own
        # egress masking catches it first is the test after this one.
        self.aisoc_pseudonymize = pseudonymize
        self._script = script
        self.calls = 0

    def bind_tools(self, tools):
        return self

    async def ainvoke(self, _messages, **_kw):
        resp = self._script[min(self.calls, len(self._script) - 1)]
        self.calls += 1
        return resp


@pytest.mark.asyncio
async def test_an_agents_model_and_tool_calls_reach_ingest_as_ai_runtime_events(ingest: _Ingest) -> None:
    registry = ToolRegistry()
    registry.register(
        Tool(
            name="extract_iocs",
            description="Extract indicators.",
            parameters={"type": "object", "properties": {"text": {"type": "string"}}},
            fn=lambda text: [text],
        )
    )
    llm = _FakeLLM(
        [
            SimpleNamespace(
                content="",
                tool_calls=[{"name": "extract_iocs", "args": {"text": "hi"}, "id": "c1"}],
                usage_metadata={"input_tokens": 50, "output_tokens": 5},
            ),
            SimpleNamespace(content="done", tool_calls=[], usage_metadata={"input_tokens": 60, "output_tokens": 7}),
        ]
    )
    identity = issue_identity("investigation", run_id="run-7")
    async with CostTracker(run_id="run-7", tenant_id=TENANT, persist=False):
        result = await run_with_tools(
            llm, system="You investigate.", user=f"The alert carried {AWS_KEY}.", registry=registry, identity=identity
        )
    assert result["content"] == "done"
    await so.observer().flush()

    assert {r.url.path for r in ingest.requests} == {"/v1/ingest/batch"}
    request = ingest.requests[0]
    assert request.headers["authorization"] == "Bearer svc-token"
    assert request.headers["x-tenant-id"] == TENANT
    body = json.loads(request.content)
    assert body["connector_type"] == "ai_runtime"
    assert AWS_KEY not in request.content.decode(), "the prompt never leaves the process"

    events = ingest.events()
    model_calls = [e for e in events if e["event_type"] == "ai.model.call"]
    tool_calls = [e for e in events if e["event_type"] == "ai.tool.call"]
    assert len(model_calls) == 2 and len(tool_calls) == 1
    first = model_calls[0]
    assert first["agent_id"] == "aisoc-agents/investigation", "model calls inside the loop are the agent's own"
    assert first["session_id"] == "run-7"
    assert first["prompt_secret_kinds"] == ["aws_access_key"]
    assert first["prompt_tokens"] == 50 and first["completion_tokens"] == 5
    assert tool_calls[0]["tool_name"] == "extract_iocs" and tool_calls[0]["outcome"] == "success"


@pytest.mark.asyncio
async def test_a_secret_masked_before_egress_is_not_reported_as_sent(ingest: _Ingest) -> None:
    """The event describes what left the process, so a key the egress
    pseudonymizer replaced is not a secret sent to a provider."""
    from app.llm.contract import safe_ainvoke
    from langchain_core.messages import HumanMessage

    llm = _FakeLLM([SimpleNamespace(content="ok", tool_calls=[])], pseudonymize=True)
    async with CostTracker(run_id="run-9", tenant_id=TENANT, persist=False):
        await safe_ainvoke(llm, [HumanMessage(content=f"The alert carried {AWS_KEY}.")])
    await so.observer().flush()
    (event,) = ingest.events()
    assert event["prompt_secret_kinds"] == []
    assert event["agent_id"] == "aisoc-agents/llm", "a call outside an agent's loop is not credited to one"
    assert "prompt_tokens" not in event, "usage the provider did not report is left out, not sent as 0"


@pytest.mark.asyncio
async def test_a_refused_tool_call_is_reported_as_denied(ingest: _Ingest) -> None:
    registry = ToolRegistry()
    registry.register(Tool(name="isolate", description="Isolate a host.", parameters={"type": "object", "properties": {}}, fn=lambda: "ok"))
    identity = issue_identity("triage", run_id="run-8")
    async with CostTracker(run_id="run-8", tenant_id=TENANT, persist=False):
        result = await registry.execute("isolate", {}, identity=identity)
        broken = await registry.execute("nope", {}, identity=identity)
    assert "error" in result and "error" in broken
    await so.observer().flush()
    outcomes = [(e["tool_name"], e["outcome"]) for e in ingest.events()]
    assert outcomes == [("isolate", "denied"), ("nope", "denied")]


@pytest.mark.asyncio
async def test_an_unreachable_ingest_is_counted_and_never_breaks_the_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISOC_AGENT_SELF_OBSERVATION", "1")
    down = _Ingest(status=503)
    so.set_observer(so.SelfObserver("http://ingest-worker:8080", token="svc-token", transport=httpx.MockTransport(down)))
    try:
        registry = ToolRegistry()
        registry.register(
            Tool(name="extract_iocs", description="Extract indicators.", parameters={"type": "object", "properties": {}}, fn=lambda: "ok")
        )
        async with CostTracker(run_id="r", tenant_id=TENANT, persist=False):
            assert await registry.execute("extract_iocs", {}, identity=issue_identity("triage", run_id="r")) == "ok"
        await so.observer().flush()
        assert so.observer().stats["failed"] == 1 and so.observer().stats["delivered"] == 0
    finally:
        so.set_observer(None)


def test_switched_off_or_unconfigured_emits_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISOC_AGENT_SELF_OBSERVATION", "0")
    observer = so.SelfObserver("http://ingest-worker:8080", token="t")
    observer.emit(TENANT, so.tool_event(agent="a", session_id="s", tool="t", outcome="success", latency_ms=1))
    assert observer.stats["emitted"] == 0
    monkeypatch.setenv("AISOC_AGENT_SELF_OBSERVATION", "1")
    assert not so.SelfObserver("", token="t").configured


def test_every_field_is_one_the_ai_runtime_template_maps() -> None:
    template = yaml.safe_load((REPO / "services/ingest/internal/normalizer/templates/ai-runtime.yaml").read_text())
    mapped = set(template["field_map"])
    envelope = {"event_type", "title", "severity", "timestamp", "reason"}
    for event in (
        so.model_event(
            agent="a",
            session_id="s",
            model="m",
            provider="p",
            prompt_text="x",
            outcome="success",
            latency_ms=1,
            prompt_tokens=1,
            completion_tokens=1,
        ),
        so.tool_event(agent="a", session_id="s", tool="t", outcome="denied", latency_ms=1, reason="r"),
    ):
        assert set(event) - envelope <= mapped, set(event) - envelope - mapped


def test_secret_shapes_match_the_sdks() -> None:
    path = REPO / "packages/aisoc-ai-sdk/aisoc_ai/redaction.py"
    spec = importlib.util.spec_from_file_location("sdk_redaction", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["sdk_redaction"] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop("sdk_redaction", None)
    sdk = dict(module._SECRET_PATTERNS)
    # Built from parts so no key-shaped literal sits in the repository.
    armour = "-" * 5
    header = f"{armour}BEGIN RSA {'PRIVATE'} KEY{armour}"
    footer = f"{armour}END RSA {'PRIVATE'} KEY{armour}"
    for name, pattern in so.SECRET_PATTERNS:
        if name == "private_key":
            assert sdk[name].search(f"{header}\nabc\n{footer}") and pattern.search(header)
            continue
        assert isinstance(sdk[name], re.Pattern) and sdk[name].pattern == pattern.pattern, name


#: The events the next two links in the chain replay: the ingest normalizer
#: test turns these into OCSF, and the fusion test runs that OCSF through the
#: real detection engine. Set UPDATE_SELF_OBSERVATION_FIXTURES=1 to rewrite.
FIXTURE_DIR = REPO / "services/ingest/internal/normalizer/testdata/agent_self_observation"
FIXED_TIME = "2026-12-22T00:00:00+00:00"


def _fixture_events() -> dict[str, dict]:
    def at_fixed_time(event: dict) -> dict:
        return {**event, "timestamp": FIXED_TIME}

    sid, ms = "run-fixture", 12.0
    return {
        "model_call_secret_sent": at_fixed_time(
            so.model_event(
                agent="investigation",
                model="gpt-4o",
                provider="openai",
                prompt_text=f"The alert carried {AWS_KEY}.",
                outcome="success",
                prompt_tokens=50,
                completion_tokens=5,
                session_id=sid,
                latency_ms=ms,
            )
        ),
        "model_call_secret_masked": at_fixed_time(
            so.model_event(
                agent="investigation",
                model="gpt-4o",
                provider="openai",
                prompt_text="The alert carried SECRET_1.",
                outcome="success",
                prompt_tokens=50,
                completion_tokens=5,
                session_id=sid,
                latency_ms=ms,
            )
        ),
        "tool_call_denied": at_fixed_time(
            so.tool_event(
                agent="triage",
                tool="isolate_host",
                outcome="denied",
                reason="outside the scope of agent 'triage'",
                session_id=sid,
                latency_ms=ms,
            )
        ),
        "tool_call_success": at_fixed_time(
            so.tool_event(agent="triage", tool="extract_iocs", outcome="success", session_id=sid, latency_ms=ms)
        ),
    }


def test_fixtures_are_what_the_builders_produce() -> None:
    events = _fixture_events()
    if os.getenv("UPDATE_SELF_OBSERVATION_FIXTURES") == "1":
        FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
        for name, event in events.items():
            (FIXTURE_DIR / f"{name}.json").write_text(json.dumps(event, indent=2, sort_keys=True) + "\n")
    for name, event in events.items():
        stored = json.loads((FIXTURE_DIR / f"{name}.json").read_text())
        assert stored == event, f"{name}.json is stale: rerun with UPDATE_SELF_OBSERVATION_FIXTURES=1"


@pytest.mark.asyncio
async def test_each_model_call_is_one_genai_client_span(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.llm import contract
    from langchain_core.messages import HumanMessage
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(contract._otel_trace, "get_tracer", lambda name: provider.get_tracer(name))
    monkeypatch.setenv("AISOC_AGENT_SELF_OBSERVATION", "0")

    llm = _FakeLLM([SimpleNamespace(content="ok", tool_calls=[], usage_metadata={"input_tokens": 50, "output_tokens": 5})])
    async with CostTracker(run_id="run-s", tenant_id=TENANT, persist=False):
        await contract.safe_ainvoke(llm, [HumanMessage(content="hello")])
    (span,) = exporter.get_finished_spans()
    assert span.kind == trace.SpanKind.CLIENT
    assert span.attributes["gen_ai.operation.name"] == "chat"
    assert span.attributes["gen_ai.provider.name"] == "openai"
    assert span.attributes["gen_ai.usage.input_tokens"] == 50
    assert span.attributes["gen_ai.usage.output_tokens"] == 5
