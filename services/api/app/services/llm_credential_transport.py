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
    {"azure-openai", "local-ollama", "local-vllm", "local-litellm", "custom"}
)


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
    return {"Authorization": f"Bearer {key}"}


def _azure_api_version(settings: Mapping[str, Any] | None) -> str:
    """The tenant's pinned ``api-version``, or the GA default."""
    if settings:
        value = settings.get("api_version")
        if isinstance(value, str) and value.strip():
            return value.strip()
    return DEFAULT_AZURE_API_VERSION


def _with_query(url: str, params: dict[str, str]) -> str:
    """Add query parameters without discarding any the base already carried."""
    parts = urlsplit(url)
    existing = parts.query
    added = urlencode(params)
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, f"{existing}&{added}" if existing else added, parts.fragment)
    )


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
    if not base:
        return DEFAULT_OPENAI_CHAT_COMPLETIONS_URL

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
    if not base:
        return None
    if provider == "azure-openai":
        return None

    completions = completions_url(provider, base, "")
    suffix = "/chat/completions"
    if not completions.endswith(suffix):
        return None
    return completions[: -len(suffix)] + "/models"


__all__ = [
    "DEFAULT_AZURE_API_VERSION",
    "DEFAULT_OPENAI_CHAT_COMPLETIONS_URL",
    "PROVIDERS_REQUIRING_ENDPOINT",
    "auth_headers",
    "completions_url",
    "is_unroutable",
    "models_url",
]
