"""LLM provider status endpoint — Tier 3.1 (operator visibility).

Exposes a redacted snapshot of the active LLM configuration so operators
and auditors can verify the runtime LLM provider, model, and air-gap
compliance without shelling into a pod or grepping ``.env``. The
endpoint mirrors the shape of ``/api/v1/airgap/status`` and is paired
with the "Deployment & AI" Settings panel in the web app
(WS-H2 BYOK / WS-H4 air-gap operator UX).

Contract
--------

* **Read-only.** No knobs to flip, no secrets returned. The API key
  itself is never serialized — only ``key_set: bool``.
* **Best-effort.** When the operator hasn't set ``OPENAI_API_KEY`` /
  ``OPENAI_BASE_URL`` (and the tenant hasn't BYOK'd a row in
  ``tenant_llm_credentials``), the endpoint reports ``provider="none"``
  and ``effective_path="fallback"`` so the UI can clearly say
  "running on deterministic fallback".
* **Air-gap aware.** Reuses ``app.core.airgap.is_host_allowed_for_airgap``
  so the answer to "would my LLM call actually leave the pod under the
  current air-gap policy?" comes from the *same* code path that gates
  egress at request time. No drift between the indicator and reality.

Two views: env-only vs tenant-resolved
--------------------------------------

* :func:`llm_status` returns the *environment-only* baseline — what the
  pod would do if no tenant context were involved. Legacy callers like
  ``cost_dashboard`` consume this baseline.
* :func:`tenant_llm_status` layers per-tenant BYOK overrides from
  ``tenant_llm_credentials`` on top of the env baseline. The authenticated
  ``GET /api/v1/llm/status`` endpoint uses this path, as do callers
  that already have an authenticated tenant context. The ``source``
  field on the returned snapshot says where each value came from
  (``"environment"`` / ``"tenant"`` / ``"mixed"``) so the UI can surface
  the layering honestly.

The agents service performs the equivalent resolution over its raw
``asyncpg`` connection (see ``services/agents/app/api/explain.py``)
using the vendored credential vault, so the indicator and the
runtime path stay in lockstep.

Why we don't reuse ``deployment.get_airgap_status``
---------------------------------------------------

``app.api.v1.endpoints.deployment.get_airgap_status`` is an in-memory
mock for a legacy UI. This module deliberately reads the *real*
env-var-driven config (and ``tenant_llm_credentials``) so the
indicator the operator sees in Settings matches the policy the
gateway enforces.
"""

from __future__ import annotations

import os
import uuid
from urllib.parse import urlparse, urlsplit

from fastapi import APIRouter
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import AuthUser
from app.core.airgap import is_host_allowed_for_airgap
from app.core.config import settings
from app.db.rls import TenantDBSession
from app.models.llm_credential import TenantLlmCredential
from app.security.credential_vault import CredentialVaultError, get_vault
from app.services import llm_health
from app.services.llm_runtime import probe as probe_runtime
from app.services.llm_tenant_routing import allows_unauthenticated, tenant_route
from app.services.model_aliases import gateway_url, is_gateway_alias, resolve_api_key

router = APIRouter(prefix="/llm", tags=["llm"])

# Map known hostnames → human-readable provider names so the UI doesn't
# have to do its own substring matching. Order matters only for the
# substring tier (entries earlier in the tuple win).
_HOSTED_PROVIDERS: dict[str, str] = {
    "api.openai.com": "openai",
    "api.anthropic.com": "anthropic",
}

_HOSTED_SUBSTRINGS: tuple[tuple[str, str], ...] = (
    (".openai.azure.com", "azure-openai"),
    (".azureapi.net", "azure-openai"),
    (".anthropic.com", "anthropic"),
    ("ollama", "local-ollama"),
    ("vllm", "local-vllm"),
    ("litellm", "local-litellm"),
)


def _classify_provider(base_url: str) -> str:
    """Return a stable provider id for the given base URL.

    Returns ``"none"`` when the operator hasn't configured a base URL
    *and* hasn't set ``OPENAI_API_KEY`` (i.e. the explain path is
    forced onto the deterministic fallback).
    """
    if not base_url:
        # No explicit base — treat as the OpenAI default, unless the
        # caller has also blanked the API key (handled by ``provider``
        # logic below).
        return "openai"

    host = (urlparse(base_url).hostname or "").lower()
    if not host:
        return "custom"

    if host in _HOSTED_PROVIDERS:
        return _HOSTED_PROVIDERS[host]

    for needle, provider in _HOSTED_SUBSTRINGS:
        if needle in host:
            return provider

    return "custom"


def _is_loopback_or_private_host(host: str) -> bool:
    """Cheap "is this clearly a local LLM" classifier for the UI badge.

    We don't want to claim "running locally" for a host the operator
    just happened to put in ``AISOC_AIRGAP_ALLOWLIST`` (e.g. an internal
    SaaS gateway), so this is intentionally narrower than the full
    air-gap host classifier.
    """
    if not host:
        return False
    host = host.lower().strip()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    # Bare service name with no dots (docker-compose: "ollama") is local.
    if "." not in host:
        return True
    if host.endswith(".local") or host.endswith(".internal") or host.endswith(".lan"):
        return True
    return False


def _env_baseline() -> tuple[str, str, bool]:
    """Resolve the ``(base_url, model, key_set)`` triple from env vars.

    Pulled out of :func:`llm_status` so both the env-only path and the
    tenant-resolved path start from exactly the same baseline. Returns
    a tuple rather than a dict so callers can immediately layer
    overrides on top by name.
    """
    base_url = os.getenv("OPENAI_BASE_URL", "").strip() or os.getenv("LLM_BASE_URL", "").strip()
    model = os.getenv("OPENAI_MODEL", "").strip() or os.getenv("LLM_MODEL", "").strip() or os.getenv("AISOC_LLM_MODEL", "").strip()
    if not base_url and gateway_url() and is_gateway_alias(model or "aisoc-summary"):
        # The indicator has to describe the route the explain path will
        # actually take, and that path now adopts the compose-provided gateway
        # for an alias-shaped model. Reporting "no LLM configured" while the
        # request goes to the gateway would be the same class of defect one
        # level up.
        base_url = gateway_url() or ""
        model = model or "aisoc-summary"
    key_set = bool(resolve_api_key(model))
    return base_url, model, key_set


def _redact_base_url(base_url: str) -> str:
    """Keep routing context without exposing URL-carried credentials."""
    try:
        parsed = urlsplit(base_url)
        return parsed._replace(netloc=parsed.netloc.rsplit("@", 1)[-1], query="", fragment="").geturl()
    except ValueError:
        return ""


def _compute_status(
    *,
    base_url: str,
    model: str,
    key_set: bool,
    source: str,
    allows_no_auth: bool = False,
) -> dict[str, object]:
    """Compute the redacted status snapshot for a resolved config triple.

    All classification (``provider``, ``airgap_compliant``, ``is_local``,
    ``effective_path``, ``policy_note``) happens here so env-only and
    tenant-resolved paths produce identical-shaped payloads. The
    ``source`` argument is threaded through to the response so callers
    can tell where each value came from without re-doing the merge.
    """
    airgap_enabled = bool(settings.AISOC_AIRGAPPED)

    # If neither base_url nor key are set, the operator is running on
    # the deterministic fallback. Surface that explicitly so the
    # Settings UI can say "no LLM configured" rather than implying the
    # default OpenAI path is wired up.
    if not base_url and not key_set:
        provider = "none"
    else:
        provider = _classify_provider(base_url)

    host = (urlparse(base_url).hostname or "").lower() if base_url else ""

    # Air-gap compliance: when air-gap is OFF this is always True (the
    # check is moot). When ON, we ask the same classifier the egress
    # gate uses so the answer matches what would actually happen at
    # request time.
    if not airgap_enabled:
        airgap_compliant = True
    elif provider == "none":
        # No outbound call would happen anyway — fallback path is
        # always air-gap compliant.
        airgap_compliant = True
    else:
        # An unset URL with a key uses the OpenAI default. It obeys the same
        # explicit allowlist as a tenant-supplied provider URL.
        airgap_compliant = is_host_allowed_for_airgap(host or "api.openai.com", settings.AISOC_AIRGAP_ALLOWLIST)

    is_local = _is_loopback_or_private_host(host)

    # Effective path tells the UI which branch the explain endpoint
    # would actually take right now. Mirrors ``_llm_allowed`` in
    # ``services/agents/app/api/explain.py`` semantics so the indicator
    # cannot drift from runtime behaviour.
    if not key_set and not allows_no_auth:
        effective_path = "fallback"
    elif airgap_enabled and not airgap_compliant:
        effective_path = "fallback"
    else:
        effective_path = "live"

    if provider == "none":
        policy_note = (
            "No LLM is configured. The Explain endpoint will return "
            "deterministic OCSF + MITRE summaries and skip natural-language "
            "narration. Set OPENAI_BASE_URL + OPENAI_API_KEY (or LLM_BASE_URL "
            "+ LLM_API_KEY) to enable LLM-backed summaries."
        )
    elif airgap_enabled and not airgap_compliant:
        policy_note = (
            f"Air-gapped mode is ON and host '{host or 'api.openai.com'}' is "
            "not allowed by the egress policy. The Explain endpoint will "
            "fall back to deterministic summaries until the LLM points at a "
            "host in AISOC_AIRGAP_ALLOWLIST or a private/internal endpoint."
        )
    elif effective_path == "fallback":
        # key_set is False but base_url may be set — uncommon but possible.
        policy_note = (
            "No usable credential is configured for this endpoint. Re-enter the tenant key or use a matching deployment route; "
            "Explain currently falls back to deterministic summaries."
        )
    elif is_local:
        policy_note = f"LLM calls are routed to a local provider ({provider}). No external network egress is required for the Explain path."
    else:
        policy_note = f"LLM calls are routed to {provider} at {host}. Outbound HTTP is required."

    return {
        "provider": provider,
        "model": model,
        "base_url": _redact_base_url(base_url),
        "host": host,
        "key_set": key_set,
        "airgap_enabled": airgap_enabled,
        "airgap_compliant": airgap_compliant,
        "is_local": is_local,
        "effective_path": effective_path,
        "policy_note": policy_note,
        "source": source,
        # Everything above describes *configuration*: which provider this pod
        # would call and whether the policy would let it. Whether the provider
        # answers is a different question, and nothing here used to ask it — so
        # a deployment timing out on every call rendered the emerald Live pill
        # (issue #1241). These three come from the outcomes of the calls the
        # product already made; see app/services/llm_health.py for why they are
        # not a probe, not a latency figure, and why `unknown` is a real answer.
        **llm_health.snapshot(),
    }


def llm_status() -> dict[str, object]:
    """Return the env-only LLM provider snapshot.

    Shape::

        {
            "provider": "local-ollama",
            "model": "llama3.1:8b",
            "base_url": "http://ollama:11434/v1",
            "host": "ollama",
            "key_set": false,
            "airgap_enabled": true,
            "airgap_compliant": true,
            "is_local": true,
            "effective_path": "live",
            "policy_note": "...",
            "source": "environment",
        }

    Notes:
        * ``base_url`` retains the endpoint path, but removes userinfo,
          query and fragment components that can carry credentials.
          Runtime routing continues to use the full configured URL.
        * ``key_set`` is the *only* signal we expose for the API key.
          We never return the key itself, even partially redacted.
        * For tenant-resolved snapshots that layer
          ``tenant_llm_credentials`` overrides on top of the env
          baseline, see :func:`tenant_llm_status`.
    """
    base_url, model, key_set = _env_baseline()
    return _compute_status(
        base_url=base_url,
        model=model,
        key_set=key_set,
        source="environment",
    )


async def tenant_llm_status(
    db: AsyncSession,
    tenant_id: uuid.UUID,
) -> dict[str, object]:
    """Return the LLM snapshot with per-tenant BYOK overrides applied.

    Layers values from ``tenant_llm_credentials`` on top of the env
    baseline. Resolution rules per field:

    * ``base_url`` / ``model`` → tenant values, then the selected hosted
      provider's defaults, then the environment baseline.
    * ``key_set`` → a decryptable tenant key, or an environment key for
      this same endpoint. A deployment credential never follows a tenant
      override to a different destination. Plaintext is never returned.
      Local/custom endpoints with no stored key may run without authentication;
      they remain ``key_set=False`` while their effective path is live.

    The returned ``source`` field reports the layering result:

    * ``"environment"`` — no tenant row (or row disabled) and at least
      one env-level value resolved.
    * ``"tenant"``      — every populated field came from the tenant row.
    * ``"mixed"``       — the tenant row contributed at least one value
      but at least one other value still came from the env baseline.

    A disabled tenant row (``enabled = false``) is treated as if it did
    not exist, matching the behaviour of the agents service.
    """
    env_base_url, env_model, env_key_set = _env_baseline()

    row = await db.execute(select(TenantLlmCredential).where(TenantLlmCredential.tenant_id == tenant_id))
    cred = row.scalar_one_or_none()

    if cred is None or not cred.enabled:
        return _compute_status(
            base_url=env_base_url,
            model=env_model,
            key_set=env_key_set,
            source="environment",
        )

    # Layer tenant overrides on top of env baseline. Track which fields
    # the tenant actually contributed so the ``source`` field can
    # reflect the merge honestly (full tenant vs partial overlay).
    tenant_contributed = False
    env_contributed = False

    base_url, model, tenant_base, tenant_model, inherit_env_key = tenant_route(
        provider=cred.provider,
        base_url=cred.base_url,
        model=cred.model,
        env_base=env_base_url,
        env_model=env_model,
    )
    tenant_contributed = tenant_base or tenant_model
    env_contributed = (not tenant_base and bool(env_base_url)) or (not tenant_model and bool(env_model))
    daybreak_blue = cred.provider == "openai" and (cred.settings or {}).get("daybreak_blue") is True
    env_key_set = env_key_set and inherit_env_key and not daybreak_blue

    tenant_key_set = False
    if cred.api_key_vault:
        # Validate the vault token decrypts cleanly so we don't claim
        # ``key_set=True`` for a row whose ciphertext is corrupt or
        # written under a key we no longer hold. Plaintext is dropped
        # immediately — never returned, never logged.
        try:
            get_vault().decrypt(cred.api_key_vault)
            tenant_key_set = True
            tenant_contributed = True
        except CredentialVaultError:
            tenant_key_set = False

    if tenant_key_set:
        key_set = True
    else:
        key_set = env_key_set
        if env_key_set:
            env_contributed = True

    if tenant_contributed and env_contributed:
        source = "mixed"
    elif tenant_contributed:
        source = "tenant"
    else:
        source = "environment"

    return _compute_status(
        base_url=base_url,
        model=model,
        key_set=key_set,
        source=source,
        allows_no_auth=allows_unauthenticated(cred.provider, cred.base_url, bool(cred.api_key_vault)),
    )


@router.get("/status", summary="Current LLM provider configuration")
async def get_llm_status(user: AuthUser, db: TenantDBSession) -> dict[str, object]:
    """Return the authenticated tenant's effective route, without secrets.

    Settings consumes this response directly. Returning the environment-only
    baseline hid an enabled BYOK override behind the deployment's gateway.
    The database dependency also applies the authenticated tenant's RLS scope.
    """
    return await tenant_llm_status(db, user.tenant_id)


@router.get("/runtime", summary="Where the local model is actually running")
async def get_llm_runtime(user: AuthUser) -> dict[str, object]:
    """Ask Ollama whether the model is on a GPU or a CPU, and say so.

    Separate from ``/status`` deliberately. That route reports *configuration*
    -- which provider and model this pod is pointed at. This one reports
    *outcome*, which can differ: a GPU reservation is a request, and a model
    can still land on the CPU for want of VRAM or a usable driver. Reading the
    compose file back would report the intent and call it the result.

    Carries the commands that would change the answer, because the console
    cannot change it: switching the bundled Ollama onto a GPU means restarting
    that container with different compose arguments, which a web service must
    not be able to do.
    """
    report = await probe_runtime()
    report.options = _placement_options(report.placement)
    return report.as_dict()


def _placement_options(placement: str) -> list[str]:
    """What an operator can do about the answer.

    Deliberately not host-specific: this runs inside a container and cannot see
    whether the *host* has an NVIDIA card. `make doctor` runs on the host and
    does know, so it gives the targeted recommendation; this lists what exists
    and lets the reader pick.
    """
    hosted = "Use a hosted provider instead: Settings -> Deployment & AI, or the setup wizard."
    if placement == "no_model":
        # Where it runs is not the question here; whether it exists is. These
        # options used to be the GPU list, which answered a question the
        # operator had not reached yet.
        return [
            "Retry the download: `docker compose run --rm ollama-pull`.",
            "See why it failed: `docker compose logs ollama-pull`.",
            "Use an Ollama you already run, which needs no download: `make up-host-llm`.",
            hosted,
        ]
    if placement in {"cpu", "partial", "unknown"}:
        return [
            "NVIDIA GPU: `make up-gpu` (run `make doctor` to see whether this host has one).",
            "Apple Silicon: containers get no GPU; run Ollama natively and use `make up-host-llm`.",
            hosted,
        ]
    if placement == "unreachable":
        return [
            "If you use a hosted provider, this is expected and nothing is wrong.",
            "Otherwise check the model container: `docker compose ps ollama`.",
            hosted,
        ]
    if placement == "gpu":
        return [hosted]
    return [hosted]
