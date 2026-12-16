"""Place one real call with a tenant's BYOK credential, and report what happened.

Why this exists
---------------
`GET`/`PUT`/`DELETE /api/v1/llm/credentials` validate *shape*: that the URL
parses, that the provider/key/base-URL combination is internally consistent.
None of them talks to the provider. So an operator who pasted a revoked key,
or pointed at a host that is not running, found out when triage silently fell
back to the deterministic path -- a failure that is quiet by design, which is
precisely what makes it hard to attribute to the key.

The guard, and why it is not the webhook one
--------------------------------------------
This makes an outbound request to a URL the tenant supplied, so it needs an
SSRF guard. The API already has one and it is the wrong shape:
`destinations.py::_guard_url` rejects every private and loopback address
outright. That is correct for a webhook and would refuse `local-ollama`,
`local-vllm` and `local-litellm` -- three of the ten families migration 038 and 183
explicitly allow, and the ones most likely to be on a private address.

`validate_outbound_url(url, allow_private=True)` is the shape that fits: a
private host is permitted while loopback and link-local are still rejected, so
the cloud-metadata endpoint at 169.254.169.254 stays blocked *even though*
private addresses are allowed. Vendored from the agents service and held
byte-identical by `scripts/sync_vendored_ssrf_guard.py`.

Air-gap
-------
Checked before anything is dialled, and reported as `unverified` rather than
as a failure: an air-gapped deployment refusing egress is the posture working,
not a broken credential.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

import httpx
import structlog

from app._vendor.ssrf_guard import SSRFError, validate_outbound_url
from app.core.airgap import AirgapViolation, enforce_airgap_for_url
from app.services.llm_cloud_auth import external_dependencies
from app.services.llm_credential_transport import (
    DAYBREAK_BLUE,
    DAYBREAK_BLUE_MODELS,
    OPENAI_API_BASE,
    OPENAI_RESPONSES_URL,
    completions_url,
    is_direct_openai_base,
    is_openai_api,
    responses_text,
)
from app.services.llm_safety import safe_chat_completions_request
from app.services.llm_tenant_routing import PROVIDER_DEFAULTS

logger = structlog.get_logger(__name__)

Outcome = Literal["ok", "refused", "unreachable", "unverified"]

#: Keep the wait short for an operator testing a credential in Settings.
PROBE_TIMEOUT_SECONDS = 15.0

#: Allow room for reasoning tokens as well as the short reply.
_OPENAI_PROBE_TOKEN_LIMIT = 1024

#: Where each provider's chat-completions endpoint lives when the tenant did
#: not give a base URL. Only the hosted ones have a default; the local and
#: custom providers are required to supply one (migration 038's CHECK and
#: `_enforce_provider_invariants` both say so).
_DEFAULT_BASE: dict[str, str] = {provider: defaults[0] for provider, defaults in PROVIDER_DEFAULTS.items()}

#: A model has to be named to complete anything. These are the cheapest
#: generally-available model per provider, used only when the tenant left the
#: field blank -- the probe says which one it used so the result is readable.
_FALLBACK_MODEL: dict[str, str] = {
    **{provider: defaults[1] for provider, defaults in PROVIDER_DEFAULTS.items()},
    "azure-openai": "gpt-4o-mini",
    # No default for the two per-project families: a model id there is
    # account-specific, and guessing one produces a 404 that reads as a
    # broken credential.
    "google-vertex": "google/gemini-3.5-flash-lite",
    "aws-bedrock": "openai.gpt-oss-20b-1:0",
    "local-ollama": "llama3.2:3b-instruct-q4_K_M",
    "local-vllm": "default",
    "local-litellm": "aisoc-triage",
    "custom": "default",
}


@dataclass
class ProbeResult:
    outcome: Outcome
    detail: str
    model: str | None = None
    latency_ms: int | None = None


def _base_url_for(provider: str, base_url: str | None) -> str | None:
    return (base_url or _DEFAULT_BASE.get(provider) or "").rstrip("/") or None


def _from_status(response: httpx.Response, model: str, latency_ms: int) -> ProbeResult:
    """Turn the provider's refusal into something an operator can act on."""
    code = response.status_code

    if code == 401:
        return ProbeResult(
            outcome="refused",
            detail=f"The provider rejected the credential (HTTP {code}). Check the key.",
            model=model,
            latency_ms=latency_ms,
        )
    if code == 403:
        return ProbeResult(
            outcome="refused",
            detail=(
                "The provider denied access (HTTP 403). Check the key's permissions "
                "for Chat Completions and whether the selected model is enabled for its project."
            ),
            model=model,
            latency_ms=latency_ms,
        )
    if code == 404:
        return ProbeResult(
            outcome="refused",
            detail=(
                f"The provider answered 404 for model '{model}'. The key may be fine and the "
                "model name wrong, or not available to this account."
            ),
            model=model,
            latency_ms=latency_ms,
        )
    if code == 429:
        # Reached it, and authenticated enough to be counted against a quota,
        # which answers the question being asked.
        return ProbeResult(
            outcome="ok",
            detail="Reached the provider and was rate-limited, so the credential works.",
            model=model,
            latency_ms=latency_ms,
        )
    body = (response.text or "")[:200].replace("\n", " ")
    return ProbeResult(
        outcome="refused",
        detail=f"The provider answered HTTP {code}: {body}",
        model=model,
        latency_ms=latency_ms,
    )


def _daybreak_failure(response: httpx.Response, model: str, latency_ms: int) -> ProbeResult:
    code = response.status_code
    if code == 429:
        return ProbeResult("unverified", "OpenAI rate-limited the request before Daybreak Blue could be verified.", model, latency_ms)
    if code in (401, 403):
        detail = "Check that the key belongs to a named OpenAI API project with Daybreak Blue enabled."
    elif code in (400, 404):
        detail = "Check that this model supports Daybreak Blue and is available to the API project."
    else:
        detail = "OpenAI did not complete the Daybreak Blue request."
    return ProbeResult("refused", f"{detail} (HTTP {code})", model, latency_ms)


async def probe_credential(
    *,
    provider: str,
    base_url: str | None,
    model: str | None,
    api_key: str | None,
    settings: Mapping[str, Any] | None = None,
    daybreak_blue: bool = False,
) -> ProbeResult:
    """One minimal completion. Never raises; every failure is a reported state."""
    if daybreak_blue:
        if provider != "openai" or not is_direct_openai_base(base_url) or not api_key:
            return ProbeResult("refused", "Daybreak Blue requires a project API key and the direct OpenAI endpoint.", model)
        if model not in DAYBREAK_BLUE_MODELS:
            return ProbeResult("refused", "Select a model available with Daybreak Blue.", model)
    resolved_base = OPENAI_API_BASE if daybreak_blue else _base_url_for(provider, base_url)
    if not resolved_base:
        return ProbeResult(
            outcome="refused",
            detail=f"provider '{provider}' has no base URL configured and no default for it.",
        )

    resolved_model = model or _FALLBACK_MODEL.get(provider) or "default"

    # Air-gap first, before anything is dialled, and through the same function
    # every other outbound call uses -- so this cannot drift from what the
    # deployment would actually permit, and it is a no-op when the flag is off.
    #
    # Called rather than reading `settings.AISOC_AIRGAPPED` here: a module-level
    # reference to the settings object goes stale the moment anything reloads
    # `app.core.config`, and a security check that silently stops applying is
    # the worst kind. `enforce_airgap_for_url` reads the flag at call time.
    try:
        enforce_airgap_for_url(resolved_base)
        # A family can need a second host. Vertex cannot be used at all
        # without Google's token endpoint, so an air-gapped deployment that
        # allowlisted the inference host and not this one would otherwise
        # find out at triage time rather than here.
        for dependency in external_dependencies(provider):
            enforce_airgap_for_url(dependency)
    except AirgapViolation as exc:
        return ProbeResult(
            outcome="unverified",
            detail=(
                f"This deployment is air-gapped, so the call was not attempted: {exc} That is the policy working, not a bad credential."
            ),
            model=resolved_model,
        )

    try:
        # `allow_private=True` on purpose: see the module docstring. Loopback
        # and link-local are still rejected, so metadata stays unreachable.
        validate_outbound_url(resolved_base, allow_private=True)
    except SSRFError as exc:
        return ProbeResult(
            outcome="refused",
            detail=f"The base URL was refused: {exc}",
            model=resolved_model,
        )

    # Exercise the same transport used by explain and the agent factory, for
    # this family specifically. A probe that is OpenAI-shaped for everyone can
    # succeed while runtime fails -- and for Azure it could not even succeed,
    # because the deployment lives in the path and `api-version` is required.
    url = OPENAI_RESPONSES_URL if daybreak_blue else completions_url(provider, resolved_base, resolved_model, settings=settings)

    started = time.monotonic()
    options: dict[str, Any] = {"reasoning_effort": "none"} if daybreak_blue else {}
    try:
        # Through `safe_chat_completions_request`, not a raw `client.post`.
        #
        # The prompt here is a constant carrying no untrusted input, so the
        # contract has nothing to reject -- but the rule is that *every* call
        # to a completions endpoint goes through it, and a call site that
        # argues its way out is how the next one, with a real prompt, gets
        # written the same way. `services/agents/tests/test_llm_contract_no_bypass.py`
        # enforces this and caught the first version of this function.
        #
        # OpenAI counts reasoning against the completion limit; one token can
        # be exhausted before the model starts its reply.
        openai_api = is_openai_api(url)
        max_tokens = _OPENAI_PROBE_TOKEN_LIMIT if openai_api else 1
        payload = await safe_chat_completions_request(
            provider=provider,
            credential_settings=settings,
            api_key=api_key or "aisoc-no-auth",
            model=resolved_model,
            messages=[{"role": "user", "content": "Reply with OK." if openai_api else "ping"}],
            url=url,
            timeout=PROBE_TIMEOUT_SECONDS,
            max_tokens=32 if daybreak_blue else max_tokens,
            daybreak_blue=daybreak_blue,
            **options,
        )
    except httpx.HTTPStatusError as exc:
        # A rate limit can confirm reachability without confirming Daybreak.
        classify = _daybreak_failure if daybreak_blue else _from_status
        return classify(exc.response, resolved_model, int((time.monotonic() - started) * 1000))
    except httpx.TimeoutException:
        return ProbeResult(
            outcome="unreachable",
            detail=f"{resolved_base} did not answer within {PROBE_TIMEOUT_SECONDS:.0f}s.",
            model=resolved_model,
        )
    except Exception as exc:  # noqa: BLE001 - every failure is a state
        logger.info("llm_probe.unreachable", provider=provider, error=type(exc).__name__)
        return ProbeResult(
            outcome="unreachable",
            detail=f"Could not reach {resolved_base} ({type(exc).__name__}).",
            model=resolved_model,
        )

    latency_ms = int((time.monotonic() - started) * 1000)
    if daybreak_blue:
        programs = payload.get("access_programs")
        serving_model = payload.get("model") or resolved_model
        if not isinstance(programs, dict) or programs.get("cyber") != DAYBREAK_BLUE:
            return ProbeResult("unverified", "OpenAI did not confirm Daybreak Blue in its response.", serving_model, latency_ms)
        if not responses_text(payload):
            return ProbeResult("refused", "OpenAI confirmed Daybreak Blue but returned no completed text.", serving_model, latency_ms)
        return ProbeResult("ok", "OpenAI confirmed Daybreak Blue through the Responses API.", serving_model, latency_ms)
    return ProbeResult(
        outcome="ok",
        detail=f"Completed a test request against '{resolved_model}' in {latency_ms} ms.",
        model=resolved_model,
        latency_ms=latency_ms,
    )


__all__ = ["Outcome", "ProbeResult", "probe_credential"]
