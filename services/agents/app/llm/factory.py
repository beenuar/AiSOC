"""LLM factory — turn a task role into a ready chat model / model alias (#478).

Every live LLM call in ``services/agents`` asks for a **logical task alias**
(``aisoc-triage``, ``aisoc-recon``, …) rather than a concrete model. The LiteLLM
gateway (``infra/litellm/config.yaml``) owns the alias → real-model mapping and
any model-level fallback, so operators re-point models without touching code.
This module is the single place that resolves a role to ``(alias, base_url)`` and
hands back a configured chat model.

Since #478 there is **no hardcoded default model**. The alias comes from
:func:`app.llm.model_pins.get_pin`, which is env-overridable per role
(``AISOC_MODEL_PIN_<ROLE>``) so a deployment that calls a provider directly
instead of through the gateway can pin a concrete model. When no live LLM is
reachable, callers fall back to their deterministic path exactly as before — the
factory never forces a live call.

Which URL a model goes to, and which bearer goes with it, is
:mod:`app.llm.routing` — shared with the BYOK resolver and mirrored in the API
service. The short version: the compose-provided ``LLM_GATEWAY_URL`` is adopted
for an ``aisoc-<role>`` alias (it can resolve nowhere else) and left alone for a
concrete pinned model (which the gateway would not define), and an explicit
``OPENAI_BASE_URL`` always wins.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import weakref
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from langchain_openai import ChatOpenAI

from app.core.gateway_cost import INCLUDE_HEADERS_PARAM
from app.llm.contract import DEFAULT_OPENAI_CHAT_COMPLETIONS_URL
from app.llm.credential_transport import DAYBREAK_BLUE, DAYBREAK_BLUE_MODELS, OPENAI_API_BASE, is_direct_openai_base, is_openai_api
from app.llm.model_pins import get_pin
from app.llm.override_context import llm_override_var

# The routing rule (which URL, which bearer, and when an alias has nowhere to
# go) lives in one stdlib-only module because the BYOK resolver needs it too
# and cannot import this one. Re-exported so existing call sites and tests keep
# importing these names from the factory.
from app.llm.routing import (
    BYOK_MODEL_ENV_VARS,
    GATEWAY_ALIAS_PREFIX,
    UnroutableModelError,
    adopted_gateway,
    assert_routable,
    at_bundled_gateway,
    gateway_url,
    is_gateway_alias,
    resolve_api_key,
    resolve_base_url,
)
from app.llm.routing import explicit_base_url as _explicit_base_url

__all__ = [
    "BYOK_MODEL_ENV_VARS",
    "GATEWAY_ALIAS_PREFIX",
    "UnroutableModelError",
    "adopted_gateway",
    "assert_routable",
    "at_bundled_gateway",
    "chat_completions_url",
    "gateway_url",
    "is_gateway_alias",
    "llm_override",
    "make_chat_model",
    "preflight_llm",
    "resolve_api_key",
    "resolve_base_url",
    "resolve_model_alias",
]

# Wave 1 — per-tenant BYOK override. The auto-triage / investigation paths
# resolve a tenant's own (base_url, model, api_key) via
# app.security.llm_resolver and bind it here so make_chat_model actually routes
# the agent LLM calls to the tenant's key/model — previously BYOK reached only
# the explain path. A contextvar keeps it request-scoped without threading the
# config through every agent signature.
_llm_override = llm_override_var


@contextlib.contextmanager
def llm_override(
    *,
    api_key: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    daybreak_blue: bool = False,
    data_region: str | None = None,
) -> Iterator[None]:
    """Bind a per-tenant BYOK override for the duration of the block.

    ``data_region`` is where the tenant's endpoint processes prompts, as the
    resolver determined it; the model-call chokepoint reads it for residency.
    """
    override = {k: v for k, v in (("api_key", api_key), ("base_url", base_url), ("model", model), ("data_region", data_region)) if v}
    if daybreak_blue:
        override["access_program"] = DAYBREAK_BLUE
    token = _llm_override.set(override or None)
    try:
        yield
    finally:
        _llm_override.reset(token)


def resolve_model_alias(role: str) -> str:
    """Return the logical model alias AiSOC sends for a task ``role``.

    ``aisoc-<role>`` by default; ``AISOC_MODEL_PIN_<ROLE>`` overrides it with a
    concrete provider model for deployments that bypass the gateway.
    """
    return get_pin(role).primary_model


def chat_completions_url(model: str | None = None) -> str:
    """Full chat-completions URL for the raw-HTTP path (:func:`safe_chat_completions_request`).

    ``model`` is what the caller is about to send. Passing it lets the same
    routing rule as :func:`resolve_base_url` apply, and turns an alias with no
    gateway into :class:`UnroutableModelError` here rather than a 404 later.
    """
    base = resolve_base_url(model)
    if model is not None:
        assert_routable(model, base)
    if base:
        return base.rstrip("/") + "/chat/completions"
    return DEFAULT_OPENAI_CHAT_COMPLETIONS_URL


#: A trailing OpenAI-compatible API version segment — `/v1`, and `/v2` etc. so
#: the rule does not have to be revisited for a provider that moves on.
_VERSION_SUFFIX = re.compile(r"/v\d+$")


def completions_url_for_base(base_url: str) -> str:
    """Chat-completions URL for a base the *caller* resolved.

    Mirrors :func:`services.api.app.services.model_aliases.completions_url_for_base`;
    see it for why the suffix is decided rather than assumed.

    :func:`chat_completions_url` above reads the base out of the environment,
    which `/explain` cannot use — its config is layered per tenant, so a BYOK
    base wins over the process one and only the caller knows which applied. It
    built the URL by hand as ``f"{base}/v1/chat/completions"``, and since
    compose sets ``LLM_GATEWAY_URL=http://litellm:4000/v1`` that resolved to
    ``http://litellm:4000/v1/v1/chat/completions`` and 404'd against the
    gateway running beside it.
    """
    base = (base_url or "").strip().rstrip("/")
    if not base:
        return DEFAULT_OPENAI_CHAT_COMPLETIONS_URL
    if base.endswith("/chat/completions"):
        return base
    if _VERSION_SUFFIX.search(base):
        return f"{base}/chat/completions"
    return f"{base}/v1/chat/completions"


def _needs_legacy_max_tokens(base_url: str | None) -> bool:
    """True when the endpoint reads ``max_tokens`` rather than its newer name.

    Anything that is not OpenAI's own API. OpenAI rejects ``max_tokens`` for
    its newer models and wants ``max_completion_tokens``; every
    OpenAI-compatible server in this project's path — Ollama, vLLM, LiteLLM —
    still reads the legacy name, and Ollama ignores the new one in silence.
    """
    if not base_url:
        return False
    return not is_openai_api(base_url)


#: One async HTTP client per running event loop, shared by every model the
#: factory builds on that loop. ``ChatOpenAI`` otherwise builds its own client
#: per instance and the factory builds an instance per call, so every call left
#: an unclosed client for the garbage collector. Collecting one closes its
#: socket without taking it out of the loop's selector; the next connection
#: that is handed the same descriptor and asks for the same events is then never
#: registered with epoll, and waits for good. Keyed by loop because an async
#: client's connections belong to the loop that opened them; the entry goes
#: with its loop.
_LOOP_HTTP_CLIENTS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, Any] = weakref.WeakKeyDictionary()


def _loop_async_http_client() -> Any | None:
    """The running loop's shared async HTTP client, or ``None`` outside a loop."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return None
    client = _LOOP_HTTP_CLIENTS.get(loop)
    if client is None or client.is_closed:
        import openai

        client = openai.DefaultAsyncHttpxClient()
        _LOOP_HTTP_CLIENTS[loop] = client
    return client


def make_chat_model(
    role: str,
    *,
    temperature: float = 0.0,
    max_tokens: int | None = None,
    json_output: bool = False,
    **kwargs: Any,
) -> ChatOpenAI:
    """Build a :class:`ChatOpenAI` for a task ``role`` (alias + gateway base URL).

    The returned model is **not** contract-guarded — every caller still routes the
    invocation through :func:`app.llm.safe_ainvoke`, which enforces the input
    contract. Extra ``kwargs`` pass straight through to ``ChatOpenAI``.

    Set ``json_output`` when the caller parses the reply as JSON. It asks the
    provider to constrain generation to a valid JSON object instead of leaving
    the model free to emit prose that merely looks like one.

    This is worth more than it sounds on a small local model. Measured over 50
    alerts through the gateway against the bundled
    ``llama3.2:3b-instruct-q4_K_M``, replies the triage parser could use went
    from 44/50 to 50/50. Every one of the six failures had a correct verdict and
    confidence and a malformed ``rationale`` — an unquoted value, or an invalid
    ``\\'`` escape. None was truncated. Constraining the grammar removes that
    class outright, which no amount of parsing after the fact can.

    Safe on providers that do not support it: the gateway ships
    ``drop_params: true`` (``infra/litellm/config.yaml``), so the parameter is
    dropped rather than erroring, and the caller degrades to today's behaviour.
    """
    override = _llm_override.get() or {}
    model = override.get("model") or resolve_model_alias(role)
    base_url = override.get("base_url") or resolve_base_url(model)
    daybreak_blue = override.get("access_program") == DAYBREAK_BLUE
    if daybreak_blue:
        if not is_direct_openai_base(base_url) or not override.get("api_key"):
            raise ValueError("Daybreak Blue requires the direct OpenAI endpoint and a project API key")
        if model not in DAYBREAK_BLUE_MODELS:
            raise ValueError("Model is not supported with Daybreak Blue")
        base_url = OPENAI_API_BASE
    direct_anthropic = base_url is not None and (urlsplit(base_url).hostname or "").lower().rstrip(".") == "api.anthropic.com"
    # The direct compatibility API rejects json_object, and newer Claude
    # models reject non-default temperature. Gateway routes retain their
    # provider translation/drop_params behavior.
    params: dict[str, Any] = {"model": model, "temperature": None if direct_anthropic or daybreak_blue else temperature}
    if max_tokens is not None:
        params["max_tokens"] = max_tokens
    # Thinking-tier models (e.g. Qwen3.6-35B-A3B) stream chain-of-thought into
    # ``reasoning_content`` and it counts against max_tokens. Measured live on
    # the bundled gateway: a forensic-shaped call burned 4093 of its 4096-token
    # budget on reasoning and returned finish_reason=length with content="" — the
    # whole answer silently lost. The gateway ignores ``thinking`` /
    # ``thinking_budget``; only ``enable_thinking: false`` in extra_body works.
    #
    # Opt-in: unset AISOC_LLM_THINKING changes nothing (deep-investigation roles
    # arguably want reasoning on). Set AISOC_LLM_THINKING=0|off|false to spend
    # the full token ceiling on answer tokens instead. Composed via setdefault so
    # a caller's explicit enable_thinking wins and the legacy max_tokens merge
    # below is untouched. Gateway runs drop_params:true, so providers without the
    # knob ignore it.
    thinking = os.environ.get("AISOC_LLM_THINKING", "").strip().lower()
    if thinking in ("0", "off", "false") and not daybreak_blue:
        params.setdefault("extra_body", {}).setdefault("enable_thinking", False)
    if json_output and not direct_anthropic:
        # Via ``model_kwargs`` rather than as a top-level argument. ChatOpenAI
        # does not declare ``response_format`` as a field, so passing it
        # directly still works but warns "response_format is not default
        # parameter" on every single construction — noise on a hot path, for a
        # parameter we are deliberately setting.
        params["model_kwargs"] = {
            **kwargs.pop("model_kwargs", {}),
            "response_format": {"type": "json_object"},
        }
    assert_routable(model, base_url)
    if base_url:
        params["base_url"] = base_url
    # Direct Anthropic supports max_completion_tokens without a legacy duplicate.
    if max_tokens is not None and not direct_anthropic and _needs_legacy_max_tokens(base_url):
        # langchain-openai 1.x renders the typed `max_tokens` field onto the
        # wire as `max_completion_tokens`, OpenAI's newer name for it. Ollama
        # reads only `max_tokens` and ignores the new name silently, so a
        # bound set here reached the bundled local model as no bound at all.
        # Measured directly against Ollama with qwen2.5:0.5b, asking for 500
        # numbered lines with a limit of 64:
        #
        #     max_tokens            -> 64 tokens,   finish_reason "length"
        #     max_completion_tokens -> 72 tokens,   finish_reason "stop"
        #
        # `extra_body` puts the legacy name back on the request beside the
        # new one. It is added only for a non-OpenAI endpoint because OpenAI
        # itself rejects `max_tokens` outright for its newer models, and the
        # bundled gateway drops what a provider does not support anyway.
        # Spread any extra_body already on params (the thinking knob above
        # writes `enable_thinking` there) rather than replacing it — a plain
        # assignment here silently dropped the knob on exactly the
        # non-OpenAI endpoints it exists for. Caller kwargs still win last.
        params["extra_body"] = {**params.get("extra_body", {}), "max_tokens": max_tokens, **(kwargs.pop("extra_body", None) or {})}
    api_key = override.get("api_key") or resolve_api_key(model)
    if api_key:
        params["api_key"] = api_key
    # Keep the response headers. The gateway reports what it resolved the
    # alias to and what the call actually cost on them, and without this flag
    # `response_metadata` has no `headers` key at all — so the cost tracker
    # had nothing to read and priced the *alias* against a hosted price table,
    # billing a free local run. See app/core/gateway_cost.py.
    if INCLUDE_HEADERS_PARAM in getattr(ChatOpenAI, "model_fields", {}):
        params.setdefault(INCLUDE_HEADERS_PARAM, True)
    params.update(kwargs)
    # A caller's own client or proxy wins: ChatOpenAI builds a proxied client
    # only when it was handed none.
    if not any(key in params for key in ("http_async_client", "http_client", "openai_proxy")):
        shared = _loop_async_http_client()
        if shared is not None:
            params["http_async_client"] = shared
    if daybreak_blue:
        params.update(
            use_responses_api=True,
            store=False,
            reasoning={"effort": "low"},
            extra_body={"access_programs": {"cyber": DAYBREAK_BLUE}},
        )
    return ChatOpenAI(**params)


def preflight_llm(roles: tuple[str, ...] = ("triage", "recon", "investigation", "report", "summary", "copilot", "nl")) -> list[str]:
    """Return startup warnings about LLM config that cannot reach a model.

    Checked in both directions, because each one shipped broken:

    * **alias with no gateway** — an ``aisoc-<role>`` alias sent to a provider
      default 404s, and the caller's ``except`` renders that as a deterministic
      fallback. This condition was already reported here, correctly, while
      nothing read the variable that would have fixed it.
    * **concrete model at the gateway** — the reverse. A BYOK model name
      (``OPENAI_MODEL``) or a role pin naming something the gateway does not
      define 400s with "Invalid model name" once traffic is routed through it.

    Empty list => every role has somewhere to send its model.
    """
    warnings: list[str] = []
    aliases = {r: resolve_model_alias(r) for r in roles}

    unrouted = sorted({m for m in aliases.values() if is_gateway_alias(m) and not resolve_base_url(m)})
    if unrouted:
        warnings.append(
            f"No LLM gateway is configured, so LiteLLM aliases ({', '.join(unrouted)}) have "
            "nowhere to resolve and every live call will fail. Set LLM_GATEWAY_URL "
            "(docker-compose.yml already does) or OPENAI_BASE_URL to the gateway, or pin "
            "concrete models via AISOC_MODEL_PIN_<ROLE>. Agents run deterministic-only until then."
        )

    concrete_at_gateway = sorted({m for m in aliases.values() if not is_gateway_alias(m) and at_bundled_gateway(resolve_base_url(m))})
    if concrete_at_gateway:
        warnings.append(
            f"AISOC_MODEL_PIN_<ROLE> names concrete models ({', '.join(concrete_at_gateway)}) while traffic "
            "is routed at the bundled LiteLLM gateway, which 400s any model it does not define. Either add "
            "them to infra/litellm/config.yaml or drop the pins so the aisoc-<role> aliases apply."
        )

    byok = sorted({v for name in BYOK_MODEL_ENV_VARS if (v := os.getenv(name, "").strip()) and not is_gateway_alias(v)})
    if byok and at_bundled_gateway(_explicit_base_url() or gateway_url()):
        warnings.append(
            f"{'/'.join(BYOK_MODEL_ENV_VARS)} names a concrete model ({', '.join(byok)}) the bundled gateway "
            "does not define, so the BYOK / explain path will 400. These never apply to a task role — "
            "set one of them to an aisoc-<role> alias, or add the model to infra/litellm/config.yaml."
        )
    return warnings
