"""LLMInputContract — fail-closed validator for every LLM call (T2.3).

The contract enforces a minimum-leak policy on every prompt that leaves
``services/agents`` for a third-party LLM. Allowed inputs:

* ``ContextBundle.summary_for_llm`` outputs (summary fields, scores,
  small lists),
* analyst-authored alert summaries / titles / descriptions,
* RAG snippets retrieved via the doc store,
* numerical scores (severity, risk, confidence),
* MITRE technique IDs and short categorical strings.

Forbidden inputs (the call MUST be aborted with
:class:`LLMContractViolation` if any are detected):

* raw OCSF JSON (objects with ``activity_id`` / ``class_uid`` /
  ``time_dt`` keys, ``metadata.product`` blocks, etc.),
* raw vendor log lines (Splunk events, Sentinel JSON arrays, EDR
  process events, Sysmon XML, m365 audit blobs, …),
* serialised PII payloads (passwords, tokens, full credit-card numbers).

The validator is intentionally heuristic — false positives are far less
costly than false negatives. Operators who need to disable the gate for
a debugging session can flip ``AISOC_AGENTS_LLM_CONTRACT_ENFORCED=0``;
in production this stays on by default.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Iterable, Mapping
from typing import Any

from langchain_core.messages import AIMessage

from app.core.cost_telemetry import record_llm_call
from app.llm.cloud_auth import resolve_request_headers
from app.llm.credential_transport import OPENAI_RESPONSES_URL, auth_headers, daybreak_blue_payload, normalize_completion_token_limit
from app.llm.response_cache import ResponseCache

# Wave 1 — content-addressed response cache in the LLM hot path. Identical
# (model + prompt + input) calls are served from cache instead of paid for
# again. Byte-identical to what the model returned, so it's determinism-safe.
# Disable with AISOC_LLM_RESPONSE_CACHE=0.
_RESPONSE_CACHE = ResponseCache()
_RESPONSE_CACHE_ENABLED = os.getenv("AISOC_LLM_RESPONSE_CACHE", "1").lower() not in ("0", "false", "no")


def _model_name(llm: Any) -> str:
    return str(getattr(llm, "model", None) or getattr(llm, "model_name", None) or "")


def _cache_parts(messages: list[Any]) -> tuple[str, str]:
    """Split messages into (system prompt, user input) for the cache key."""
    prompt_parts: list[str] = []
    input_parts: list[str] = []
    for m in messages:
        content = getattr(m, "content", m)
        if not isinstance(content, str):
            content = str(content)
        mtype = (getattr(m, "type", "") or m.__class__.__name__).lower()
        (prompt_parts if "system" in mtype else input_parts).append(content)
    return "\n".join(prompt_parts), "\n".join(input_parts)


# The contract's rules live in ``contract_rules.py``, which imports nothing
# beyond the stdlib so ``services/api`` can vendor the identical file. Keeping
# them here meant the API had no contract at all, because this module imports
# LangChain and the response cache. Re-exported so existing callers and tests
# are unaffected by the split.
from opentelemetry import trace as _otel_trace  # noqa: E402

from app.llm import egress_privacy  # noqa: E402
from app.llm.contract_rules import (  # noqa: E402,F401 — re-exported
    AGENTS_LLM_CONTRACT_ENFORCED_ENV,
    CONTRACT_DICT_KEY_BLOCKLIST,
    LLMContractViolation,
    LLMInputContract,
    classify_message,
    is_contract_enforced,
    set_contract_enforcement,
    validate_messages,
)

# Named here because they are re-exports, not incidental imports. Without
# this a reader — and CodeQL — sees an import nothing in this file uses.
__all__ = [
    "AGENTS_LLM_CONTRACT_ENFORCED_ENV",
    "CONTRACT_DICT_KEY_BLOCKLIST",
    "LLMContractViolation",
    "LLMInputContract",
    "classify_message",
    "is_contract_enforced",
    "set_contract_enforcement",
    "validate_messages",
]

# ---------------------------------------------------------------------------
# Safe LLM invocation wrapper
# ---------------------------------------------------------------------------


# ── Prompt byte cap (egress safety valve) ────────────────────────────────────
#: Max total bytes of message content allowed to leave toward the inference
#: gateway. The cap is a ceiling against runaway growth (tool output
#: accumulating across loop iterations), not a normal-path limit: ordinary
#: prompts land two orders of magnitude below it. A prompt over the backend's
#: own limit is rejected wholesale and deterministically, and the retry
#: storm behind such a rejection burns inference capacity without ever
#: succeeding — so we truncate the largest contributor here, honestly
#: marking what was cut, and let the request be answered.
_MAX_PROMPT_BYTES = int(os.getenv("AISOC_LLM_MAX_PROMPT_BYTES", "240000"))
_TRUNCATION_MARKER = "\n\n[... truncated: AiSOC prompt byte cap ...]"


def _msg_bytes(msg: Any) -> int:
    content = getattr(msg, "content", msg)
    if isinstance(content, str):
        return len(content.encode("utf-8"))
    if isinstance(content, list):
        return sum(len(str(p.get("text", "")).encode("utf-8")) for p in content if isinstance(p, dict))
    return 0


def _cap_prompt_bytes(messages: list[Any]) -> list[Any]:
    """Truncate oversized non-system messages to a fair share until fitting.

    Water-filling rather than greedy: clipping one message to zero while its
    neighbours stay whole punishes whichever tool happened to answer first.
    Processing messages largest-first, every message still above the even
    share of the remaining budget is clipped down to that share, so the cut
    is spread proportionally across the contributors that are actually big.
    """
    if _MAX_PROMPT_BYTES <= 0:
        return messages
    sizes = [_msg_bytes(m) for m in messages]
    total = sum(sizes)
    if total <= _MAX_PROMPT_BYTES:
        return messages
    marker_bytes = len(_TRUNCATION_MARKER.encode("utf-8"))
    out = list(messages)
    budget = _MAX_PROMPT_BYTES
    order: list[int] = []
    for i, m in enumerate(messages):
        if getattr(m, "type", "") == "system":
            budget -= sizes[i]
        else:
            order.append(i)
    order.sort(key=lambda i: (-sizes[i], i))
    for pos, i in enumerate(order):
        if not order:
            break
        n = len(order) - pos
        fair = max(0, budget // n)
        if sizes[i] <= fair:
            break  # everything remaining fits within the even share
        keep = max(0, fair - marker_bytes)
        content = getattr(out[i], "content", None)
        if not isinstance(content, str):
            continue
        clipped = content.encode("utf-8")[:keep].decode("utf-8", errors="ignore") + _TRUNCATION_MARKER
        try:
            out[i] = out[i].model_copy(update={"content": clipped})
        except Exception:  # noqa: BLE001 — non-pydantic stand-in
            import copy as _copy

            clone = _copy.copy(out[i])
            clone.content = clipped
            out[i] = clone
        sizes[i] = len(clipped.encode("utf-8"))
        budget -= sizes[i]
    return out


async def _residency_gate(base_url: str | None, tenant_hint: str | None = None) -> None:
    """Refuse a model call that would take a tenant's data out of its region.

    The tenant is the one the call is made for: named by the caller, or the
    one the active cost tracker was opened for (auto-triage, investigations).
    The endpoint is the tenant's own when a BYOK override is bound for it,
    carrying the region the resolver determined; otherwise it is this
    deployment's model, whose region the operator declares. See
    :mod:`app.security.residency`. A call with no tenant is not tenant data.
    """
    from app.core.cost_telemetry import current_cost_tracker  # noqa: PLC0415
    from app.llm.override_context import current_override  # noqa: PLC0415
    from app.security import residency  # noqa: PLC0415

    tracker = current_cost_tracker()
    tenant = tenant_hint or (tracker.tenant_id if tracker is not None else None)
    if not tenant:
        return
    override = current_override() or {}
    from_tenant = bool(override.get("base_url"))
    declared = override.get("data_region")
    await residency.check_model_call(
        str(tenant), base_url=base_url, from_tenant=from_tenant, settings={"data_region": declared} if declared else None
    )


async def safe_ainvoke(llm: Any, messages: Iterable[Any], *, cache_response: bool = True, **kwargs: Any) -> Any:
    """Validate ``messages`` against the contract, then call ``llm.ainvoke``.

    All callsites in ``services/agents`` MUST route through this function
    (or :func:`safe_astream` for streaming) so the contract is uniformly
    enforced. Raises :class:`LLMContractViolation` on contract breach.
    Callers that validate provider metadata (such as the finish reason) must
    bypass the text-only cache with ``cache_response=False``.
    """
    materialised = list(messages)
    LLMInputContract.validate(materialised)
    materialised = _cap_prompt_bytes(materialised)

    model = _model_name(llm)
    prompt, user_input = _cache_parts(materialised)
    # Only cache plain calls (no per-call kwargs like temperature overrides).
    # The text cache cannot replay tool calls or Responses status/content
    # blocks. A cached Chat Completions answer also cannot stand in for an
    # explicitly selected Responses access program.
    bound_tools = (getattr(llm, "kwargs", None) or {}).get("tools")
    use_cache = (
        cache_response
        and _RESPONSE_CACHE_ENABLED
        and bool(model)
        and bool(user_input)
        and not kwargs
        and not bound_tools
        and getattr(llm, "use_responses_api", None) is not True
    )
    if use_cache:
        cached = _RESPONSE_CACHE.lookup(model=model, prompt=prompt, user_input=user_input)
        if cached is not None:
            return AIMessage(content=cached, response_metadata={"aisoc_response_cache_hit": True})

    # Residency before anything leaves. A cached answer above never left the
    # process, so the gate sits here, in front of the outbound call.
    await _residency_gate(
        getattr(llm, "base_url", None) or getattr(llm, "openai_api_base", None),
        str(getattr(llm, "aisoc_tenant_id", "") or "") or None,
    )

    # Pseudonymize before egress, restore after. Here rather than at each
    # of the sixteen call sites, because this is the one place they all
    # already pass through, and sixteen call sites is sixteen chances to
    # forget. On by default for hosted providers, off for local ones.
    egress = egress_privacy.open_session(
        model=model,
        base_url=getattr(llm, "base_url", None) or getattr(llm, "openai_api_base", None),
        tenant_id=str(getattr(llm, "aisoc_tenant_id", "") or ""),
        tenant_setting=getattr(llm, "aisoc_pseudonymize", None),
    )
    outbound = egress.redact_messages(materialised)

    t0 = time.monotonic()
    # One OpenTelemetry GenAI client span per model call; _self_observe fills
    # in the usage attributes once the provider has answered.
    with _otel_trace.get_tracer("aisoc-agents").start_as_current_span(f"chat {model or 'model'}", kind=_otel_trace.SpanKind.CLIENT):
        try:
            result = await llm.ainvoke(outbound, **kwargs)
        except Exception:
            _self_observe(llm, model, outbound, "error", (time.monotonic() - t0) * 1000.0, None)
            raise
        latency_ms = (time.monotonic() - t0) * 1000.0
        _self_observe(llm, model, outbound, "success", latency_ms, result)
    result = egress.restore(result)
    # Record token/cost against the active CostTracker (no-op if none bound), so
    # the high-volume auto-triage path is finally visible in the cost dashboard.
    try:
        record_llm_call(result, model=model, latency_ms=latency_ms)
    except Exception:  # noqa: BLE001 — telemetry must never break an LLM call
        pass

    if use_cache:
        content = getattr(result, "content", None)
        # A reply cut by the token cap must not be replayed to the next identical call.
        finish = (getattr(result, "response_metadata", None) or {}).get("finish_reason")
        if isinstance(content, str) and content and finish != "length":
            _RESPONSE_CACHE.store(model=model, prompt=prompt, user_input=user_input, response=content)
    return result


def _self_observe(llm: Any, model: str, outbound: list[Any], outcome: str, latency_ms: float, result: Any) -> None:
    """Report this call as AiSOC's own AI activity. Never raises."""
    try:
        from app.core import self_observation as so
        from app.core.cost_telemetry import current_cost_tracker
        from app.core.token_usage import extract_token_usage

        tracker = current_cost_tracker()
        tenant = str(getattr(llm, "aisoc_tenant_id", "") or (tracker.tenant_id if tracker else "") or "")
        usage = extract_token_usage(result) if result is not None else None
        prompt_text = "\n".join(str(getattr(m, "content", m) or "") for m in outbound)
        provider = str(getattr(llm, "aisoc_provider", "") or type(llm).__name__)
        # Counts the provider did not report are left out, not sent as 0.
        measured = bool(usage and usage.supports_estimate)
        prompt_tokens = usage.prompt_tokens if measured and usage else None
        completion_tokens = usage.completion_tokens if measured and usage else None
        so.observer().emit(
            tenant,
            so.model_event(
                agent=so.current_agent(),
                session_id=str(tracker.run_id) if tracker else "",
                model=model,
                provider=provider,
                prompt_text=prompt_text,
                outcome=outcome,
                latency_ms=latency_ms,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
            ),
        )
        span = _otel_trace.get_current_span()
        if span.is_recording():
            span.set_attributes(
                so.genai_span_attributes(model=model, provider=provider, prompt_tokens=prompt_tokens, completion_tokens=completion_tokens)
            )
    except Exception:  # noqa: BLE001 - self-observation must never break an LLM call
        pass


async def safe_astream(llm: Any, messages: Iterable[Any], **kwargs: Any):
    """Streaming variant of :func:`safe_ainvoke` that yields chunks."""
    materialised = list(messages)
    LLMInputContract.validate(materialised)
    materialised = _cap_prompt_bytes(materialised)
    await _residency_gate(
        getattr(llm, "base_url", None) or getattr(llm, "openai_api_base", None),
        str(getattr(llm, "aisoc_tenant_id", "") or "") or None,
    )
    egress = egress_privacy.open_session(
        model=_model_name(llm),
        base_url=getattr(llm, "base_url", None) or getattr(llm, "openai_api_base", None),
        tenant_id=str(getattr(llm, "aisoc_tenant_id", "") or ""),
        tenant_setting=getattr(llm, "aisoc_pseudonymize", None),
    )
    async for chunk in llm.astream(egress.redact_messages(materialised), **kwargs):
        # Restored per chunk. A token-by-token stream can split a token
        # across chunks, so this restores what it can see and the rest
        # arrives pseudonymized rather than corrupted.
        yield egress.restore(chunk)


def make_safe_chat_model(llm: Any) -> Any:
    """Wrap a chat model so its ``ainvoke``/``astream`` enforce the contract.

    Useful when an existing function holds an ``llm`` reference and we
    want to upgrade it without rewriting every call site. The wrapper
    delegates everything else to the underlying model unchanged.
    """

    class _ContractGuardedChatModel:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

        async def ainvoke(self, messages: Iterable[Any], **kwargs: Any) -> Any:
            return await safe_ainvoke(self._inner, messages, **kwargs)

        def astream(self, messages: Iterable[Any], **kwargs: Any):
            return safe_astream(self._inner, messages, **kwargs)

    return _ContractGuardedChatModel(llm)


# ---------------------------------------------------------------------------
# Raw OpenAI-compatible chat-completions HTTP wrapper
# ---------------------------------------------------------------------------

DEFAULT_OPENAI_CHAT_COMPLETIONS_URL = "https://api.openai.com/v1/chat/completions"


async def safe_chat_completions_request(
    *,
    api_key: str,
    model: str,
    messages: Iterable[Any],
    url: str = DEFAULT_OPENAI_CHAT_COMPLETIONS_URL,
    timeout: float = 30.0,
    provider: str = "openai",
    credential_settings: Mapping[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
    daybreak_blue: bool = False,
    tenant_id: str | None = None,
    **extra_body: Any,
) -> dict[str, Any]:
    """Validate ``messages`` against the contract, then issue a generation request.

    Use this for call sites in ``services/agents`` that talk to an
    OpenAI-compatible chat-completions endpoint over raw HTTP (e.g.
    ``api/copilot.py``, ``nl_query/translator.py``) instead of LangChain.
    The contract is enforced **before** the network request, so a
    violation never leaks log data on the wire.

    Returns the parsed JSON response. Raises:

    * :class:`LLMContractViolation` if any message fails the contract.
    * ``ValueError`` if ``api_key`` is empty.
    * ``httpx.HTTPError`` for transport / non-2xx responses (callers
      decide whether to fall back).
    """
    if not api_key:
        raise ValueError("api_key is required for safe_chat_completions_request")

    materialised = list(messages)
    LLMInputContract.validate(materialised)
    materialised = _cap_prompt_bytes(materialised)
    await _residency_gate(url, tenant_id)

    try:
        import httpx
    except ImportError as exc:  # pragma: no cover - httpx is a hard dep
        raise RuntimeError("httpx is required for safe_chat_completions_request") from exc

    if daybreak_blue:
        if provider != "openai" or url != OPENAI_RESPONSES_URL:
            raise ValueError("Daybreak Blue requires the direct OpenAI Responses endpoint")
        body = daybreak_blue_payload(model, materialised, **extra_body)
    else:
        body = {"model": model, "messages": materialised, **extra_body}
        normalize_completion_token_limit(url, body)

    # Serialised here rather than handed to httpx as `json=`, because one
    # family signs these exact bytes. A signature over a body that is then
    # re-serialised differently is invalid, and AWS's rejection does not say
    # that is why. Every family sends the same bytes, so there is one thing
    # to reason about rather than two paths.
    raw = json.dumps(body, separators=(",", ":")).encode("utf-8")

    # The family decides how its credential is carried, in one place shared
    # with the API service, so no call site has to remember that Azure names
    # the header differently or that Vertex needs a token exchange first.
    resolved = await resolve_request_headers(
        provider=provider,
        api_key=api_key,
        url=url,
        body=raw,
        default_headers=auth_headers(provider, api_key),
        settings=credential_settings,
    )
    headers: dict[str, str] = {**resolved, "Content-Type": "application/json"}
    if extra_headers:
        headers.update(extra_headers)

    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(url, headers=headers, content=raw)
        resp.raise_for_status()
        return resp.json()
