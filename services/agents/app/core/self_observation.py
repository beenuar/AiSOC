"""AiSOC's own agents, observed by AiSOC.

AiSOC watches a customer's AI estate through ``ai_runtime`` telemetry: every
model call and tool call an agent makes, scored by the AI runtime rules
(credential in a prompt, a new high-risk tool for the agent, token spend far
above the agent's baseline, repeated refused tool calls). Its own agents
make exactly those calls, on the customer's data, and nothing watched them.

This module emits one ``ai_runtime`` event per model call and per tool call
the agents make, to the tenant whose work the call was for, through the
same ingest path and the same ``ai-runtime`` field names as a customer's
SDK. The same rules then run over AiSOC's agents as over anyone else's.
Nothing is special-cased: an agent named ``aisoc-agents/triage`` that
suddenly calls a tool it never calls is the same finding as a customer agent
doing it.

The same span, as OpenTelemetry GenAI
-------------------------------------
Each model call is also an OpenTelemetry span with the GenAI semantic
convention attributes (``gen_ai.operation.name``, ``gen_ai.provider.name``,
``gen_ai.request.model``, ``gen_ai.usage.input_tokens``,
``gen_ai.usage.output_tokens``), for whatever trace backend the deployment
exports to. The ingest event is what the detection rules read; the span is
what a trace viewer reads. One call, two consumers.

What leaves the process
-----------------------
The prompt never does. Like the SDK, the event carries the prompt's SHA-256
and the names of the secret shapes it contained (``aws_access_key``,
``github_token`` and so on), computed here. A prompt that carried a key is
recorded as having carried one.

Delivery never blocks or breaks an agent. Events are buffered and pushed in
the background; a full buffer drops the newest and counts it, and an
unreachable ingest service is logged and counted. Self-observation that can
stall triage would be worse than none.

Switched off with ``AISOC_AGENT_SELF_OBSERVATION=0``; it also does nothing
without ``AISOC_INGEST_BASE_URL`` and a service token, and says so once.
"""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import os
import re
import time
import uuid
from collections import defaultdict
from contextlib import suppress
from datetime import UTC, datetime
from typing import Any

#: The connector the events arrive as. ``ai_runtime`` is the ingest profile
#: (and the rule product) for routine AI activity.
CONNECTOR_TYPE = "ai_runtime"
#: Stable per deployment, so the lake can tell AiSOC's own agents from a
#: customer's ai_runtime source.
CONNECTOR_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "aisoc://agents/self-observation"))
AGENT_PREFIX = "aisoc-agents"

#: Secret shapes, by the names the SDK reports and the rules match. Kept in
#: step with ``packages/aisoc-ai-sdk/aisoc_ai/redaction.py`` by a test.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

#: The agent whose work is running, for model calls made outside a tool loop's
#: identity. ``run_with_tools`` sets it from the agent's identity.
_CURRENT_AGENT: contextvars.ContextVar[str] = contextvars.ContextVar("aisoc_self_observed_agent", default="llm")


def current_agent() -> str:
    return _CURRENT_AGENT.get()


def set_agent(name: str) -> contextvars.Token[str]:
    return _CURRENT_AGENT.set(name or "llm")


def reset_agent(token: contextvars.Token[str]) -> None:
    _CURRENT_AGENT.reset(token)


MAX_BUFFER = 5000
FLUSH_EVERY_SECONDS = 2.0
FLUSH_AT = 200


def secret_kinds(text: str) -> list[str]:
    return [name for name, pattern in SECRET_PATTERNS if pattern.search(text or "")]


def _now() -> str:
    return datetime.now(UTC).isoformat()


def model_event(
    *,
    agent: str,
    session_id: str,
    model: str,
    provider: str,
    prompt_text: str,
    outcome: str,
    latency_ms: float,
    prompt_tokens: int | None = None,
    completion_tokens: int | None = None,
) -> dict[str, Any]:
    """One model call, in ``ai-runtime`` template field names."""
    event: dict[str, Any] = {
        "event_type": "ai.model.call",
        "title": f"{AGENT_PREFIX}/{agent} called {model or 'a model'}",
        "agent_id": f"{AGENT_PREFIX}/{agent}",
        "agent_name": f"{AGENT_PREFIX}/{agent}",
        "session_id": session_id,
        "tool_name": "chat",
        "model": model,
        "provider": provider,
        "outcome": outcome,
        "latency_ms": round(latency_ms, 1),
        "prompt_sha256": hashlib.sha256((prompt_text or "").encode()).hexdigest(),
        "prompt_secret_kinds": secret_kinds(prompt_text),
        "severity": "info",
        "timestamp": _now(),
    }
    if prompt_tokens is not None:
        event["prompt_tokens"] = int(prompt_tokens)
    if completion_tokens is not None:
        event["completion_tokens"] = int(completion_tokens)
    return event


def tool_event(*, agent: str, session_id: str, tool: str, outcome: str, latency_ms: float, reason: str = "") -> dict[str, Any]:
    """One tool call, in ``ai-runtime`` template field names."""
    event: dict[str, Any] = {
        "event_type": "ai.tool.call",
        "title": f"{AGENT_PREFIX}/{agent} called tool {tool}",
        "agent_id": f"{AGENT_PREFIX}/{agent}",
        "agent_name": f"{AGENT_PREFIX}/{agent}",
        "session_id": session_id,
        "tool_name": tool,
        "outcome": outcome,
        "latency_ms": round(latency_ms, 1),
        "severity": "info",
        "timestamp": _now(),
    }
    if reason:
        event["reason"] = reason[:300]
    return event


def _enabled() -> bool:
    return os.getenv("AISOC_AGENT_SELF_OBSERVATION", "1").strip().lower() not in ("0", "false", "no", "off")


def _service_token() -> str:
    return (os.getenv("AISOC_INGEST_SERVICE_TOKEN") or os.getenv("AISOC_SERVICE_TOKEN") or "").strip()


class SelfObserver:
    """Buffers events per tenant and pushes them to ingest in the background."""

    def __init__(self, base_url: str | None = None, *, token: str | None = None, transport: Any = None) -> None:
        self.base_url = (base_url if base_url is not None else os.getenv("AISOC_INGEST_BASE_URL", "")).rstrip("/")
        self.token = token if token is not None else _service_token()
        self._transport = transport
        self._buffer: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._size = 0
        self._task: asyncio.Task[None] | None = None
        self._warned = False
        self.stats = {"emitted": 0, "delivered": 0, "dropped_full": 0, "failed": 0, "unattributed": 0}

    @property
    def configured(self) -> bool:
        return bool(_enabled() and self.base_url and self.token)

    def emit(self, tenant_id: str | None, event: dict[str, Any]) -> None:
        """Queue one event. Never raises, never blocks."""
        if not self.configured:
            if not self._warned and _enabled():
                self._warned = True
                _log("self_observation.not_configured", base_url=bool(self.base_url), token=bool(self.token))
            return
        if not tenant_id:
            # A call with no tenant has nowhere to be watched. Counted so
            # that a code path that loses the tenant shows up.
            self.stats["unattributed"] += 1
            return
        if self._size >= MAX_BUFFER:
            self.stats["dropped_full"] += 1
            return
        self._buffer[str(tenant_id)].append(event)
        self._size += 1
        self.stats["emitted"] += 1
        self._schedule()

    def _schedule(self) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        if self._task is None or self._task.done():
            self._task = loop.create_task(self._drain())

    async def _drain(self) -> None:
        deadline = time.monotonic() + FLUSH_EVERY_SECONDS
        while self._size < FLUSH_AT and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
        await self.flush()

    async def flush(self) -> None:
        """Push everything buffered, one request per tenant."""
        if not self._size:
            return
        batches, self._buffer, self._size = dict(self._buffer), defaultdict(list), 0
        import httpx

        async with httpx.AsyncClient(timeout=5.0, transport=self._transport) as client:
            for tenant, events in batches.items():
                try:
                    resp = await client.post(
                        f"{self.base_url}/v1/ingest/batch",
                        headers={"Authorization": f"Bearer {self.token}", "X-Tenant-ID": tenant},
                        json={"connector_id": CONNECTOR_ID, "connector_type": CONNECTOR_TYPE, "source_format": "json", "events": events},
                    )
                    if resp.status_code >= 400:
                        raise RuntimeError(f"ingest answered {resp.status_code}")
                    self.stats["delivered"] += len(events)
                except Exception as exc:  # noqa: BLE001 - telemetry never breaks an agent
                    self.stats["failed"] += len(events)
                    _log("self_observation.push_failed", tenant_id=tenant, events=len(events), error=str(exc)[:200])

    async def aclose(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
            with suppress(asyncio.CancelledError):
                await self._task
        await self.flush()


def _log(event: str, **kw: Any) -> None:
    try:
        import structlog

        structlog.get_logger(__name__).warning(event, **kw)
    except Exception:  # noqa: BLE001 - logging must not break the caller
        pass


_OBSERVER: SelfObserver | None = None


def observer() -> SelfObserver:
    global _OBSERVER
    if _OBSERVER is None:
        _OBSERVER = SelfObserver()
    return _OBSERVER


def set_observer(value: SelfObserver | None) -> None:
    """For tests and shutdown: replace the process observer."""
    global _OBSERVER
    _OBSERVER = value


def genai_span_attributes(*, model: str, provider: str, prompt_tokens: int | None, completion_tokens: int | None) -> dict[str, Any]:
    """OpenTelemetry GenAI semantic convention attributes for one chat call."""
    attrs: dict[str, Any] = {
        "gen_ai.operation.name": "chat",
        "gen_ai.provider.name": provider or "unknown",
        "gen_ai.request.model": model or "unknown",
    }
    if prompt_tokens is not None:
        attrs["gen_ai.usage.input_tokens"] = int(prompt_tokens)
    if completion_tokens is not None:
        attrs["gen_ai.usage.output_tokens"] = int(completion_tokens)
    return attrs
