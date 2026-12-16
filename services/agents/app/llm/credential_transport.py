"""How each provider family authenticates, and where it accepts a request.

One answer, shared by every outbound LLM call. The alternative is each call
site deciding for itself, which is how ``Authorization: Bearer`` came to be
hardcoded in three separate places -- and how ``azure-openai`` came to be
offered in the console while being unable to reach an Azure deployment at
all. That provider passed migration 038's CHECK, was given no endpoint of
its own, and then had an OpenAI-shaped request sent to whatever endpoint the
deployment was using, with the tenant's Azure key on it.

A family earns an entry here by having a distinct wire protocol or
authentication mechanism, never by being a vendor somebody would like to see
listed. Everything that speaks OpenAI Chat Completions over a bearer token is
one family however many companies sell it, which is why the only entry below
is Azure: it names its credential header differently, puts the deployment in
the path, and requires a dated ``api-version`` that is not optional.

Mirrored byte-identically in the other Python service, which ships in a
separate image and cannot import this one. ``tests/test_llm_credential_transport.py``
asserts the two copies have not drifted, the same way the tenant-routing
rules beside them are pinned.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

#: Where a request goes when the caller resolved no base at all. Both services
#: already fell back to this; it is restated here so the module stays
#: self-contained enough to be vendored.
DEFAULT_OPENAI_CHAT_COMPLETIONS_URL = "https://api.openai.com/v1/chat/completions"
OPENAI_API_BASE = "https://api.openai.com/v1"
OPENAI_RESPONSES_URL = f"{OPENAI_API_BASE}/responses"
DAYBREAK_BLUE = "daybreak_blue"
# Models available to projects with Blue approval alone.
DAYBREAK_BLUE_MODELS = frozenset({"gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna", "gpt-6-sol", "gpt-6-luna"})

#: A base that already names an API version takes ``/chat/completions``; a bare
#: host takes ``/v1/chat/completions``. Deciding from what the base carries
#: rather than assuming is what stopped ``http://litellm:4000/v1`` becoming
#: ``http://litellm:4000/v1/v1/chat/completions`` and 404ing on every call.
_VERSION_SUFFIX = re.compile(r"/v\d+$")

#: Azure publishes a dated REST contract rather than a rolling one, and the
#: version is a required query parameter -- omitting it is an error from the
#: service, not a default. This is the GA version current when the family was
#: added. A tenant pinning a different one sets ``api_version`` in its
#: credential settings rather than waiting for this constant to move.
DEFAULT_AZURE_API_VERSION = "2024-10-21"

#: Families whose endpoint is per-deployment or per-host and therefore has no
#: universal default anyone could supply for them.
#:
#: The consequence of getting this wrong is not a failed request, which is why
#: it is a named set rather than an ``if``. A row of one of these families with
#: no base URL used to fall through to the deployment's own endpoint, so the
#: tenant's provider key was sent to a destination they never chose. Refusing
#: is the only safe reading of "configured for a provider, pointed nowhere".
PROVIDERS_REQUIRING_ENDPOINT = frozenset(
    {
        "azure-openai",
        "google-vertex",
        "aws-bedrock",
        "local-ollama",
        "local-vllm",
        "local-litellm",
        "custom",
    }
)

#: Google's own OpenAI-compatible surface. Named for the reason ``anthropic``
#: is named: a first-party model provider with one canonical endpoint, so a
#: tenant pastes a key and nothing else. A reseller of other people's models
#: speaking the same protocol does not earn an entry -- ``custom`` has served
#: that case since migration 038, and naming one would be a positioning
#: decision rather than a capability.
GEMINI_OPENAI_BASE = "https://generativelanguage.googleapis.com/v1beta/openai"


def is_direct_openai_base(base_url: str | None) -> bool:
    return (base_url or "").strip().rstrip("/") in {"", "https://api.openai.com", OPENAI_API_BASE}


def daybreak_blue_payload(model: str, messages: list[Any], *, max_tokens: int, reasoning_effort: str = "low") -> dict[str, Any]:
    """Build a stateless, text-only Responses request from validated messages."""
    if model not in DAYBREAK_BLUE_MODELS:
        raise ValueError("Model is not supported with Daybreak Blue")
    return {
        "model": model,
        "input": messages,
        "max_output_tokens": max_tokens,
        "reasoning": {"effort": reasoning_effort},
        "store": False,
        "access_programs": {"cyber": DAYBREAK_BLUE},
    }


def responses_text(response: Mapping[str, Any]) -> str:
    """Take completed assistant text, ignoring reasoning and refusals."""
    if response.get("status") != "completed":
        return ""
    return "".join(
        part["text"]
        for item in response.get("output") or []
        if isinstance(item, dict) and item.get("type") == "message" and item.get("role") == "assistant"
        for part in item.get("content") or []
        if isinstance(part, dict) and part.get("type") == "output_text" and isinstance(part.get("text"), str)
    ).strip()


def is_unroutable(provider: str, base_url: str | None) -> bool:
    """True when this family needs an endpoint and the row does not carry one.

    Callers must refuse rather than substitute a default. There is no default
    that is correct here: the deployment's own base sends the tenant's key to
    the wrong place, and the OpenAI default sends it somewhere worse.
    """
    return provider in PROVIDERS_REQUIRING_ENDPOINT and not (base_url or "").strip()


def auth_headers(provider: str, api_key: str | None) -> dict[str, str]:
    """The credential headers for one family, and only that family's.

    Returned rather than merged into a bearer default on purpose. Adding
    ``api-key`` beside an ``Authorization`` header does not make a request more
    likely to succeed; it puts the same secret in two places and leaves a
    bearer token on the wire for a service that was never going to read it
    as one.
    """
    key = api_key or ""
    if provider == "azure-openai":
        return {"api-key": key}
    # Vertex and Bedrock arrive here already resolved: `llm_cloud_auth` has
    # exchanged the service account for an access token, or minted a Bedrock
    # bearer. Both carry it the ordinary way. SigV4 is the exception and does
    # not pass through this function at all -- it signs a whole request,
    # headers and body together, so it cannot be expressed as a header map
    # computed from the key alone.
    return {"Authorization": f"Bearer {key}"}


def is_openai_api(url: str) -> bool:
    """Match the OpenAI API host, including its regional endpoints."""
    host = (urlsplit(url).hostname or "").rstrip(".")
    return host == "api.openai.com" or host.endswith(".api.openai.com")


def normalize_completion_token_limit(url: str, body: dict[str, Any]) -> None:
    """Translate the legacy token limit for OpenAI; keep it for compatible servers."""
    if "max_tokens" in body and is_openai_api(url):
        body.setdefault("max_completion_tokens", body.pop("max_tokens"))


def _setting(settings: Mapping[str, Any] | None, name: str) -> str:
    """One non-secret string field, or ``""``.

    Anything that is not a non-empty string reads as absent. These values are
    interpolated into URLs, and a number or a ``None`` that survived as far as
    the path would produce a destination nobody configured.
    """
    if not settings:
        return ""
    value = settings.get(name)
    return value.strip() if isinstance(value, str) and value.strip() else ""


def _azure_api_version(settings: Mapping[str, Any] | None) -> str:
    """The tenant's pinned ``api-version``, or the GA default."""
    return _setting(settings, "api_version") or DEFAULT_AZURE_API_VERSION


def _with_query(url: str, params: dict[str, str]) -> str:
    """Add query parameters without discarding any the base already carried."""
    parts = urlsplit(url)
    existing = parts.query
    added = urlencode(params)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, f"{existing}&{added}" if existing else added, parts.fragment))


def completions_url(
    provider: str,
    base_url: str,
    model: str,
    *,
    settings: Mapping[str, Any] | None = None,
) -> str:
    """The chat-completions URL this family accepts for ``model``.

    ``model`` is only consulted for families that address the deployment
    through the path. For everyone else it rides in the request body and this
    returns the same URL whatever it is set to.
    """
    base = (base_url or "").strip().rstrip("/")
    if not base and provider == "google-gemini":
        # One canonical endpoint, so a key on its own is a complete
        # configuration. A tenant pointing somewhere else sets a base URL and
        # that wins, exactly as it does for `openai` and `anthropic`.
        base = GEMINI_OPENAI_BASE
    if not base:
        return DEFAULT_OPENAI_CHAT_COMPLETIONS_URL

    if provider == "aws-bedrock":
        # Bedrock's OpenAI-compatible surface lives under `/openai/v1` on the
        # regional runtime host. Accept the bare runtime root, the `/openai`
        # prefix, the full compatible base, or the completions URL itself --
        # all four are things an operator reasonably pastes, and guessing
        # wrong produces a 404 they cannot diagnose from the console.
        #
        # Bedrock's *native* Converse protocol is a different request shape
        # and is deliberately not reachable from here; a deployment wanting
        # it configures the gateway, which speaks it.
        if base.endswith("/chat/completions"):
            return base
        if base.endswith("/openai"):
            return f"{base}/v1/chat/completions"
        if _VERSION_SUFFIX.search(base):
            return f"{base}/chat/completions"
        return f"{base}/openai/v1/chat/completions"

    if provider == "google-gemini" and base.endswith("/openai"):
        # Google's compatible root carries its version *mid*-path
        # (`/v1beta/openai`), so the generic "no version suffix" rule would
        # append another one and produce `/v1beta/openai/v1/chat/completions`.
        # The root is already complete; only the verb is missing.
        return f"{base}/chat/completions"

    if provider == "google-vertex":
        # Vertex addresses a project and a region, and its OpenAI-compatible
        # route is a long path under both. Build it when the tenant gave the
        # regional host and named the pieces in settings; honour a full path
        # when they pasted one, because a tenant on a private endpoint or a
        # newer route shape should not be overridden by this function's idea
        # of the URL.
        if base.endswith("/chat/completions"):
            return base
        project = _setting(settings, "project_id")
        location = _setting(settings, "region") or "global"
        if project:
            return f"{base}/v1/projects/{quote(project, safe='')}/locations/{quote(location, safe='')}/endpoints/openapi/chat/completions"
        # No project: fall through to the ordinary convention rather than
        # inventing one. The row is refused at save time for exactly this,
        # so reaching here means something bypassed validation.
        return f"{base}/chat/completions" if _VERSION_SUFFIX.search(base) else f"{base}/v1/chat/completions"

    if provider == "azure-openai":
        # Azure addresses the *deployment*, which is a name the tenant chose
        # when they created it and is not necessarily the model id. The BYOK
        # form's "model" field is that name -- the console says so -- so it is
        # quoted into the path rather than sent in the body.
        if "/chat/completions" in base:
            # An operator who pasted the full endpoint out of the portal has
            # already addressed a deployment. Re-deriving it from `model`
            # would silently retarget their request.
            return _with_query(base, {"api-version": _azure_api_version(settings)})
        root = base[: -len("/openai")] if base.endswith("/openai") else base
        deployment = quote(model.strip(), safe="")
        return _with_query(
            f"{root}/openai/deployments/{deployment}/chat/completions",
            {"api-version": _azure_api_version(settings)},
        )

    if base.endswith("/chat/completions"):
        return base
    if _VERSION_SUFFIX.search(base):
        return f"{base}/chat/completions"
    return f"{base}/v1/chat/completions"


def models_url(
    provider: str,
    base_url: str,
    *,
    settings: Mapping[str, Any] | None = None,
) -> str | None:
    """Where this family lists what it can serve, or ``None`` if it cannot.

    ``None`` is a real answer and must be surfaced as one. Azure's data plane
    lists *models* while what a request needs is a *deployment name* the
    tenant chose, so a list fetched there would be confidently wrong rather
    than merely empty -- and an empty selector that looks like a failed fetch
    is worse than a field that says to type the name in.
    """
    base = (base_url or "").strip().rstrip("/")
    if not base and provider == "google-gemini":
        base = GEMINI_OPENAI_BASE
    if not base:
        return None
    # Three families publish no list this console can read, each for its own
    # reason, and all three must say so rather than return an empty one:
    #
    #   azure-openai   lists models; a request needs the deployment name.
    #   google-vertex  publishes models through a separate Model Garden API
    #                  that is not this endpoint and is shaped differently.
    #   aws-bedrock    enumerates foundation models on the control plane,
    #                  under different credentials from the runtime call.
    if provider in {"azure-openai", "google-vertex", "aws-bedrock"}:
        return None

    completions = completions_url(provider, base, "")
    suffix = "/chat/completions"
    if not completions.endswith(suffix):
        return None
    return completions[: -len(suffix)] + "/models"


__all__ = [
    "DAYBREAK_BLUE",
    "DAYBREAK_BLUE_MODELS",
    "DEFAULT_AZURE_API_VERSION",
    "DEFAULT_OPENAI_CHAT_COMPLETIONS_URL",
    "OPENAI_API_BASE",
    "OPENAI_RESPONSES_URL",
    "PROVIDERS_REQUIRING_ENDPOINT",
    "auth_headers",
    "completions_url",
    "daybreak_blue_payload",
    "is_direct_openai_base",
    "is_openai_api",
    "is_unroutable",
    "models_url",
    "normalize_completion_token_limit",
    "responses_text",
]
