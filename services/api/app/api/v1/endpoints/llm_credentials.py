"""Per-tenant BYOK LLM credentials — WS-H2 (buyer-value plan).

Endpoint contract
-----------------

* ``GET    /api/v1/llm/credentials``
    Read-only projection of the tenant's stored credential. Never returns
    the API key; only ``has_api_key: bool`` so the UI can render a
    "credential present, last rotated N days ago" badge.

* ``PUT    /api/v1/llm/credentials``
    Upsert (provider + base_url + model + api_key + settings + enabled).
    The plaintext key is encrypted via :class:`CredentialVault` and only
    the ``vault:v1:<base64>`` ciphertext touches the database. Pass
    ``api_key=null`` to keep the existing ciphertext (rotation-only PUT
    that updates provider/base_url/model without re-typing the key).

* ``DELETE /api/v1/llm/credentials``
    Hard-delete the row. The platform falls back to env-var configuration
    on the next request (the existing v1 behaviour).

* ``POST   /api/v1/llm/credentials/test``
    Place one minimal completion with the stored credential.

* ``POST   /api/v1/llm/credentials/models``
    List the chat models a ``custom`` endpoint serves, so the console can
    offer them instead of requiring a hand-typed id. See
    :mod:`app.services.llm_model_discovery`.

Why this lives in services/api
------------------------------

The agents service handles the actual LLM call but doesn't own
Postgres write paths — the explain endpoint reads the resolved
credential at request time via a vendored read-path vault (same
pattern as ``services/connectors/app/security/credential_vault.py``).
Keeping the write path here means we have one place that holds the
encrypt key authority, matches connector + OAuth credential management,
and audit rows for credential changes land in the same ``audit_log``
table as the rest of the platform.

Security rules
--------------

* ``settings:read`` to view, ``settings:write`` to mutate. Tenant admin
  only by default (see ``app.core.security.ROLE_PERMISSIONS``).
* The plaintext API key is never logged (we only log fact-of-rotation +
  provider + actor) and never round-tripped to the UI.
* Every PUT/DELETE emits an immutable ``audit_log`` row via
  :func:`emit_audit` so a buyer's compliance team has a paper trail of
  who put which provider where, and when keys rotated.
* The provider whitelist mirrors the DB ``CHECK`` constraint and
  :mod:`app.api.v1.endpoints.llm_status`. Adding a provider is a
  three-way change (migration + Pydantic enum + classifier).
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Annotated, Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, select

from app.api.v1.deps import AuthUser, DBSession, require_permission
from app.models.llm_credential import TenantLlmCredential
from app.security.credential_vault import CredentialVaultError, get_vault
from app.services import residency
from app.services.audit import emit_audit
from app.services.llm_credential_probe import ProbeResult, probe_credential
from app.services.llm_credential_transport import DAYBREAK_BLUE_MODELS, PROVIDERS_REQUIRING_ENDPOINT, is_direct_openai_base, models_url
from app.services.llm_model_discovery import Discovery, discover_chat_models
from app.services.llm_resolver import _env_baseline
from app.services.llm_tenant_routing import tenant_route
from app.services.residency_regions import endpoint_region

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/llm/credentials", tags=["llm"])


# --------------------------------------------------------------- constants

# Mirror of the ``CHECK`` constraint in
# ``services/api/migrations/038_tenant_llm_credentials.sql`` and the
# classifier in :mod:`app.api.v1.endpoints.llm_status`. Keep in sync.
LlmProvider = Literal[
    "openai",
    "anthropic",
    "azure-openai",
    "google-gemini",
    "google-vertex",
    "aws-bedrock",
    "local-ollama",
    "local-vllm",
    "local-litellm",
    "custom",
]

# Providers that *require* a non-NULL ``base_url``. Hosted SaaS providers
# default to a canonical endpoint and reject base-URL spoofing; local +
# custom providers must tell us where to point.
#
# ``azure-openai`` belongs here even though it is hosted, because its endpoint
# is per-resource: `https://<your-resource>.openai.azure.com` is not something
# anyone else can default for you. It was absent from this set and from
# `PROVIDER_DEFAULTS` at the same time, so a row saved with a key and a blank
# URL validated, resolved to the *deployment's* endpoint, and sent the
# tenant's Azure key there. Kept in step with
# `llm_credential_transport.PROVIDERS_REQUIRING_ENDPOINT`, which is what the
# resolvers refuse on; a test asserts the two sets agree.
_PROVIDERS_REQUIRING_BASE_URL: frozenset[str] = PROVIDERS_REQUIRING_ENDPOINT

# Providers that require a non-NULL API key. Local providers without
# auth (Ollama default install, vLLM behind an internal LB) legitimately
# have no key. ``custom`` is permissive — operators run all sorts of
# proxies behind it (LiteLLM with org auth, internal API gateways, etc.).
_PROVIDERS_REQUIRING_KEY: frozenset[str] = frozenset(
    {"openai", "anthropic", "azure-openai", "google-gemini", "google-vertex", "aws-bedrock"}
)


# --------------------------------------------------------------- request / response models


def _check_base_url(v: str | None) -> str | None:
    if v is None:
        return v
    v = v.strip()
    if not v:
        return None
    # Light shape check — we don't want to over-validate (operators
    # legitimately run weird proxies on weird ports inside private
    # networks) but we should reject obvious garbage so the UI gets
    # a useful 422 instead of a 500 at request time.
    parsed = urlparse(v)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("base_url must be an http(s) URL")
    if not parsed.hostname:
        raise ValueError("base_url must include a hostname")
    return v


def _blank_to_none(v: str | None) -> str | None:
    if v is None:
        return v
    v = v.strip()
    return v or None


class LlmCredentialUpsert(BaseModel):
    """Payload for ``PUT /api/v1/llm/credentials``.

    ``api_key`` is intentionally optional. Sending ``null`` (or omitting
    it) on an *existing* row keeps the stored ciphertext untouched — that
    lets operators flip ``enabled``, swap ``model``, or change the
    ``base_url`` without re-typing a 100-character secret. On a *new*
    row, ``api_key`` is required when the chosen provider mandates one
    (we surface a 422 in that case rather than silently storing NULL).
    """

    provider: LlmProvider
    base_url: str | None = Field(default=None, max_length=512)
    model: str | None = Field(default=None, max_length=120)
    api_key: str | None = Field(default=None, max_length=4096)
    settings: dict | None = Field(default=None)
    enabled: bool = Field(default=True)

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, v: str | None) -> str | None:
        return _check_base_url(v)

    @field_validator("api_key")
    @classmethod
    def _validate_api_key(cls, v: str | None) -> str | None:
        return _blank_to_none(v)


class LlmCredentialView(BaseModel):
    """Read-only projection of :class:`TenantLlmCredential`.

    The plaintext key is intentionally absent. ``has_api_key`` is the
    only signal we expose — same convention the OAuth credential view
    uses (``has_secret``).
    """

    provider: LlmProvider
    base_url: str | None
    model: str | None
    has_api_key: bool
    settings: dict
    enabled: bool
    created_at: datetime
    updated_at: datetime
    last_rotated_at: datetime | None


# --------------------------------------------------------------- helpers


def _project(row: TenantLlmCredential) -> LlmCredentialView:
    """Build the read-only view from an ORM row."""
    return LlmCredentialView(
        provider=row.provider,  # type: ignore[arg-type]
        base_url=row.base_url,
        model=row.model,
        has_api_key=bool(row.api_key_vault),
        settings=dict(row.settings or {}),
        enabled=row.enabled,
        created_at=row.created_at,
        updated_at=row.updated_at,
        last_rotated_at=row.last_rotated_at,
    )


def _enforce_provider_invariants(
    payload: LlmCredentialUpsert,
    *,
    existing: TenantLlmCredential | None,
) -> dict:
    """Raise 422 if the payload is internally inconsistent.

    Cross-field rules can't be expressed in a single ``field_validator``
    so they live here. Mirrors the contract documented at the top of the
    module: hosted SaaS providers need a key, local + custom providers
    need a base_url. On rotation-only PUTs we check the *resolved* state
    (``payload`` ⊕ ``existing``), so a PUT with ``api_key=null`` on an
    existing row passes as long as the row already has a key.
    """
    if payload.provider in _PROVIDERS_REQUIRING_BASE_URL and not payload.base_url:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"provider '{payload.provider}' requires base_url",
        )

    requires_key = payload.provider in _PROVIDERS_REQUIRING_KEY
    if requires_key:
        # Either the payload supplies a fresh key, or the existing row
        # already has one we're keeping. Otherwise refuse.
        has_existing_key = bool(existing and existing.api_key_vault)
        if not payload.api_key and not has_existing_key:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"provider '{payload.provider}' requires api_key",
            )

    return _enforce_settings_invariants(payload, existing=existing)


#: What may be stored in `settings`, per family.
#:
#: An allowlist rather than free-form, for one reason that is not stylistic:
#: the credential projection returns `settings` to the console **verbatim**.
#: A field pasted in here is a field published back out, so an operator who
#: put a key in it would have stored a secret in the one column that is not
#: encrypted and not redacted. Refusing an unknown key is how that stops
#: being possible rather than merely discouraged.
_ALLOWED_SETTINGS: dict[str, frozenset[str]] = {
    "openai": frozenset({"daybreak_blue"}),
    "azure-openai": frozenset({"api_version"}),
    "google-vertex": frozenset({"project_id", "region"}),
    "aws-bedrock": frozenset({"region"}),
}

#: Settings `google-vertex` cannot work without. Its OpenAI-compatible route
#: is a path under the project and location, so there is no request to make
#: without a project id -- and no default anyone could supply.
_REQUIRED_SETTINGS: dict[str, frozenset[str]] = {"google-vertex": frozenset({"project_id"})}


def _enforce_settings_invariants(
    payload: LlmCredentialUpsert,
    *,
    existing: TenantLlmCredential | None,
) -> dict:
    """Resolve and validate the non-secret settings that will be stored."""
    if payload.settings is None:
        resolved = dict(existing.settings or {}) if existing is not None and existing.provider == payload.provider else {}
    else:
        resolved = dict(payload.settings)

    # Every family may declare where it processes data, for residency.
    family = _ALLOWED_SETTINGS.get(payload.provider, frozenset())
    allowed = family | {"data_region"}
    unknown = sorted(set(resolved) - allowed)
    if unknown:
        detail = (
            f"provider '{payload.provider}' does not take settings: {', '.join(unknown)}"
            if family
            else f"provider '{payload.provider}' takes no settings other than data_region (got {', '.join(unknown)})"
        )
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=detail)

    for name, value in resolved.items():
        if name == "daybreak_blue":
            if not isinstance(value, bool):
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="setting 'daybreak_blue' must be a boolean")
            continue
        if not isinstance(value, str) or not value.strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"setting '{name}' must be a non-empty string",
            )
        if len(value) > 200:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"setting '{name}' is too long for a {name}",
            )

    missing = sorted(_REQUIRED_SETTINGS.get(payload.provider, frozenset()) - set(resolved))
    if missing:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"provider '{payload.provider}' requires settings: {', '.join(missing)}",
        )

    daybreak_blue = resolved.get("daybreak_blue") is True
    if daybreak_blue:
        if not is_direct_openai_base(payload.base_url):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Daybreak Blue requires the direct OpenAI endpoint. Leave Base URL blank or use https://api.openai.com/v1.",
            )
        if payload.model not in DAYBREAK_BLUE_MODELS:
            models = ", ".join(sorted(DAYBREAK_BLUE_MODELS))
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Select a model available with Daybreak Blue: {models}.",
            )

    # Keep the saved project key only when it is staying at the direct
    # OpenAI endpoint. A new endpoint must come with its own credential.
    was_daybreak = existing is not None and (existing.settings or {}).get("daybreak_blue") is True
    if (was_daybreak or daybreak_blue) and not payload.api_key and existing is not None:
        if (
            existing.provider != "openai"
            or payload.provider != "openai"
            or not is_direct_openai_base(existing.base_url)
            or not is_direct_openai_base(payload.base_url)
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Enter an API key for the new endpoint when switching to or from Daybreak Blue.",
            )
    return resolved


# --------------------------------------------------------------- endpoints


@router.get(
    "",
    response_model=LlmCredentialView | None,
    summary="Read the tenant's BYOK LLM credential",
)
async def get_llm_credential(
    current_user: Annotated[AuthUser, Depends(require_permission("settings:read"))],
    db: DBSession,
) -> LlmCredentialView | None:
    """Return the per-tenant LLM credential, or ``null`` if none stored.

    Returning ``null`` (rather than 404) on the empty case lets the UI
    render a single "Configure your LLM" CTA without dispatching on
    error codes. The Settings panel renders a "no credential set —
    falling back to platform defaults" hint when this is null.
    """
    res = await db.execute(
        select(TenantLlmCredential).where(
            TenantLlmCredential.tenant_id == current_user.tenant_id,
        )
    )
    row = res.scalar_one_or_none()
    if row is None:
        return None
    return _project(row)


@router.put(
    "",
    response_model=LlmCredentialView,
    summary="Upsert the tenant's BYOK LLM credential",
)
async def upsert_llm_credential(
    payload: LlmCredentialUpsert,
    request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
    db: DBSession,
) -> LlmCredentialView:
    """Create or update the tenant's BYOK credential.

    Behaviour notes:

    * ``api_key`` is required for hosted SaaS providers on first write.
      A subsequent PUT with ``api_key=null`` keeps the stored
      ciphertext (useful when toggling ``enabled`` or changing
      ``model`` without re-typing the secret).
    * Whenever ``api_key`` is provided we bump ``last_rotated_at`` so
      the UI can render "rotated 3 days ago".
    * The audit row's ``changes`` payload includes the *fact* of a
      rotation but never the key itself — we only record whether the
      key was changed, the previous + new providers, and whether the
      row is enabled.
    """
    # A change to the access program and a concurrent provider or key change
    # must validate against the same saved credential they will update.
    res = await db.execute(select(TenantLlmCredential).where(TenantLlmCredential.tenant_id == current_user.tenant_id).with_for_update())
    existing: TenantLlmCredential | None = res.scalar_one_or_none()
    resolved_settings = _enforce_provider_invariants(payload, existing=existing)

    # Per-tenant residency: an enabled credential is where this tenant's
    # prompts will go, so one outside the region the tenant enforces is
    # refused here rather than at the first call.
    if payload.enabled:
        destination, _model, _b, _m, _inherit = tenant_route(
            provider=payload.provider, base_url=payload.base_url, model=payload.model, env_base="", env_model=""
        )
        decision = await residency.enforce(
            db,
            current_user.tenant_id,
            target_region=endpoint_region(payload.provider, destination, resolved_settings),
            operation="BYOK model endpoint",
            detail={"provider": payload.provider, "base_url": destination},
        )
        if not decision.allowed:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"{decision.reason}. Declare the endpoint's region in settings.data_region if it is in region.",
            )

    # Encrypt the new key if one was supplied. We do this *before* the
    # upsert so a vault failure short-circuits without partial writes.
    new_ciphertext: str | None
    if payload.api_key is not None:
        try:
            new_ciphertext = get_vault().encrypt(payload.api_key)
        except CredentialVaultError as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to encrypt LLM API key",
            ) from exc
    else:
        new_ciphertext = None  # marker: keep existing

    now = datetime.now(UTC)
    rotated = False
    previous_provider: str | None = None
    if existing is None:
        row = TenantLlmCredential(
            tenant_id=current_user.tenant_id,
            provider=payload.provider,
            base_url=payload.base_url,
            model=payload.model,
            api_key_vault=new_ciphertext,
            settings=resolved_settings,
            enabled=payload.enabled,
            created_at=now,
            updated_at=now,
            last_rotated_at=now if new_ciphertext else None,
        )
        db.add(row)
        rotated = bool(new_ciphertext)
    else:
        previous_provider = existing.provider
        existing.provider = payload.provider
        existing.base_url = payload.base_url
        existing.model = payload.model
        if new_ciphertext is not None:
            existing.api_key_vault = new_ciphertext
            existing.last_rotated_at = now
            rotated = True
        existing.settings = resolved_settings
        existing.enabled = payload.enabled
        existing.updated_at = now
        row = existing

    await db.commit()
    await db.refresh(row)

    # Audit row. We deliberately keep this tight — provider transitions,
    # rotation flag, enabled state. No URL / model leakage either, since
    # the next call to GET /llm/credentials returns those fields if the
    # auditor needs them.
    try:
        await emit_audit(
            db=db,
            tenant_id=current_user.tenant_id,
            actor_id=current_user.user_id,
            actor_email=current_user.email,
            action="settings.llm.upsert",
            resource="llm_credential",
            resource_id=str(current_user.tenant_id),
            changes={
                "provider": payload.provider,
                "previous_provider": previous_provider,
                "rotated": rotated,
                "enabled": payload.enabled,
                "daybreak_blue": resolved_settings.get("daybreak_blue") is True,
                "created": existing is None,
            },
            request=request,
            api_key_prefix=getattr(current_user, "api_key_prefix", None),
        )
    except Exception as exc:  # noqa: BLE001 — audit must not fail the call
        logger.error(
            "settings.llm.audit.failed tenant_id=%r error=%s",
            str(current_user.tenant_id),
            type(exc).__name__,
        )

    # ``payload.provider`` is a Pydantic ``LlmProvider`` Literal, so it can only
    # ever be one of a small fixed set of strings. Sanitize defensively at the
    # log boundary to satisfy CodeQL's ``py/log-injection`` rule, which flags
    # any user-supplied attribute reaching ``logger.*``.
    safe_provider = str(payload.provider).replace("\n", " ").replace("\r", " ")[:32]
    logger.info(
        "settings.llm.upsert",
        extra={
            "tenant": str(current_user.tenant_id),
            "provider": safe_provider,
            "rotated": rotated,
            "created": existing is None,
        },
    )
    return _project(row)


@router.delete(
    "",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
    summary="Remove the tenant's BYOK LLM credential",
)
async def delete_llm_credential(
    request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
    db: DBSession,
) -> None:
    """Hard-delete the credential. Platform falls back to env-var config."""
    res = await db.execute(
        select(TenantLlmCredential).where(
            TenantLlmCredential.tenant_id == current_user.tenant_id,
        )
    )
    existing: TenantLlmCredential | None = res.scalar_one_or_none()

    await db.execute(
        delete(TenantLlmCredential).where(
            TenantLlmCredential.tenant_id == current_user.tenant_id,
        )
    )
    await db.commit()

    if existing is None:
        # Idempotent — DELETE on an empty row is a no-op, no audit needed.
        return

    try:
        await emit_audit(
            db=db,
            tenant_id=current_user.tenant_id,
            actor_id=current_user.user_id,
            actor_email=current_user.email,
            action="settings.llm.delete",
            resource="llm_credential",
            resource_id=str(current_user.tenant_id),
            changes={
                "provider": existing.provider,
            },
            request=request,
            api_key_prefix=getattr(current_user, "api_key_prefix", None),
        )
    except Exception as exc:  # noqa: BLE001
        logger.error(
            "settings.llm.audit.failed tenant_id=%s error=%s",
            current_user.tenant_id,
            exc,
        )

    logger.info(
        "settings.llm.delete",
        extra={
            "tenant": str(current_user.tenant_id),
            "provider": existing.provider,
        },
    )


# --------------------------------------------------------- test connection


class LlmCredentialTestResult(BaseModel):
    """What a real call to the configured provider did.

    Four outcomes, and `unverified` is one of them on purpose: an air-gapped
    deployment refuses the egress rather than attempting it, and reporting that
    as a failure would send an operator to debug a credential that is fine.
    """

    outcome: Literal["ok", "refused", "unreachable", "unverified"]
    detail: str
    provider: str
    model: str | None = None
    latency_ms: int | None = None


@router.post(
    # The router already carries `prefix="/llm/credentials"`, so this is the
    # bare suffix. It read "/credentials/test" and published
    # `/api/v1/llm/credentials/credentials/test` -- an endpoint reachable at
    # no URL anything calls. Thirteen tests passed throughout, because every
    # one of them called the probe function rather than the route.
    "/test",
    response_model=LlmCredentialTestResult,
    summary="Make one real call with this tenant's credential",
)
async def test_llm_credential(
    current_user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
    db: DBSession,
) -> LlmCredentialTestResult:
    """Place one minimal completion and report what happened.

    There was no way to find out whether a saved key worked. The three routes
    above validate *shape* -- that the URL parses, that the provider/key/base
    combination is internally consistent -- and none of them talks to the
    provider, so an operator who pasted a revoked key learned about it when
    triage silently fell back to the deterministic path. That failure is quiet
    by design, which is exactly what makes it hard to attribute.

    `settings:write` rather than `settings:read`: this spends the tenant's
    money and touches an external service, which is not a read.
    """
    res = await db.execute(select(TenantLlmCredential).where(TenantLlmCredential.tenant_id == current_user.tenant_id))
    existing: TenantLlmCredential | None = res.scalar_one_or_none()

    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                "No credential is configured for this tenant, so there is nothing to test. The platform is using its environment defaults."
            ),
        )

    api_key: str | None = None
    if existing.api_key_vault:
        try:
            api_key = get_vault().decrypt(existing.api_key_vault)
        except CredentialVaultError:
            # A key that cannot be decrypted is a real finding and not an
            # outage: it means the vault key rotated without this row being
            # re-encrypted, and triage is already falling back.
            return LlmCredentialTestResult(
                outcome="refused",
                detail=(
                    "The stored key could not be decrypted. It was encrypted with a vault key "
                    "this deployment no longer has; re-enter it to fix."
                ),
                provider=existing.provider,
            )

    env_base, env_model, env_key = _env_baseline()
    base_url, model, _, _, inherit_env_key = tenant_route(
        provider=existing.provider,
        base_url=existing.base_url,
        model=existing.model,
        env_base=env_base,
        env_model=env_model,
    )
    daybreak_blue = (existing.settings or {}).get("daybreak_blue") is True
    if api_key is None and inherit_env_key and not daybreak_blue:
        api_key = env_key

    result: ProbeResult = await probe_credential(
        provider=existing.provider,
        base_url=base_url,
        model=model,
        api_key=api_key,
        daybreak_blue=daybreak_blue,
    )
    return LlmCredentialTestResult(
        outcome=result.outcome,
        detail=result.detail,
        provider=existing.provider,
        model=result.model,
        latency_ms=result.latency_ms,
    )


# --------------------------------------------------------- model discovery


class LlmModelDiscoveryRequest(BaseModel):
    """Where to list models from, for a form that may not be saved yet.

    Both fields are optional. ``base_url`` falls back to the stored ``custom``
    credential's. ``api_key`` is used for this one request and never stored;
    when it is omitted the stored key is used, but only if the target is the
    stored base URL -- see :func:`discover_llm_models`.
    """

    base_url: str | None = Field(default=None, max_length=512)
    api_key: str | None = Field(default=None, max_length=4096)
    #: Which family's listing convention to use. Defaults to the saved row's,
    #: so an unsaved form that has not chosen yet behaves as it always did.
    provider: LlmProvider | None = Field(default=None)

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, v: str | None) -> str | None:
        return _check_base_url(v)

    @field_validator("api_key")
    @classmethod
    def _validate_api_key(cls, v: str | None) -> str | None:
        return _blank_to_none(v)


class DiscoveredModelView(BaseModel):
    id: str
    name: str | None = None


class LlmModelDiscoveryResult(BaseModel):
    """The chat models an endpoint listed, or why there are none.

    ``outcome`` uses the Test button's vocabulary. Anything other than ``ok``
    leaves ``models`` empty and the console falls back to the hand-typed id,
    which is the path that always worked; nothing is invented to fill the gap.
    """

    outcome: Literal["ok", "refused", "unreachable", "unverified", "not_discoverable"]
    detail: str
    models: list[DiscoveredModelView]
    listed: int
    excluded: int
    truncated: bool


def _same_endpoint(a: str | None, b: str | None) -> bool:
    return bool(a and b) and (a or "").strip().rstrip("/") == (b or "").strip().rstrip("/")


@router.post(
    "/models",
    response_model=LlmModelDiscoveryResult,
    summary="List the chat models an endpoint serves",
)
async def discover_llm_models(
    payload: LlmModelDiscoveryRequest,
    current_user: Annotated[AuthUser, Depends(require_permission("settings:write"))],
    db: DBSession,
) -> LlmModelDiscoveryResult:
    """Ask ``GET {base_url}/models`` and return the chat-capable entries.

    Offered for every family that has a listing convention, not only
    ``custom``. The transport was always vendor-neutral -- it reads an
    OpenAI-shaped catalogue from whatever base it is given -- and restricting
    it to one provider meant an operator on a hosted key still hand-typed a
    model id the endpoint could have named for them.

    A family with no listing convention answers ``not_discoverable`` and is
    never dialled. Azure is the case: its data plane lists *models* while a
    request needs the *deployment name* the tenant chose, so a list fetched
    there would be wrong rather than merely absent.

    `settings:write`, like `/test`: this dials an operator-supplied URL with
    private addresses permitted, which is not something a read-only role
    should be able to point at the network.

    The stored key goes only to the stored base URL, for every family. A form
    that has changed the base URL and left the key blank gets a keyless
    request, not the saved key sent somewhere it was never configured to go;
    an endpoint that needs a key then answers 401 and the detail says so.
    """
    res = await db.execute(select(TenantLlmCredential).where(TenantLlmCredential.tenant_id == current_user.tenant_id))
    existing: TenantLlmCredential | None = res.scalar_one_or_none()
    # Widened past `custom`, with the key-scoping rule below unchanged: it is
    # `_same_endpoint`, not the provider name, that decides whether the saved
    # key may be sent. A family mismatch is still refused -- a key saved for
    # one family is not a credential for another even at the same URL.
    requested_provider = payload.provider or (existing.provider if existing is not None else None)
    stored = existing if existing is not None and existing.provider == requested_provider else None

    base_url = payload.base_url or (stored.base_url if stored else None)
    if not base_url:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Model discovery needs a base URL: enter one, or save a custom credential first.",
        )

    api_key = payload.api_key
    if api_key is None and stored is not None and stored.api_key_vault and _same_endpoint(stored.base_url, base_url):
        try:
            api_key = get_vault().decrypt(stored.api_key_vault)
        except CredentialVaultError:
            return LlmModelDiscoveryResult(
                outcome="refused",
                detail=(
                    "The stored key could not be decrypted. It was encrypted with a vault key "
                    "this deployment no longer has; re-enter it to fix."
                ),
                models=[],
                listed=0,
                excluded=0,
                truncated=False,
            )

    if requested_provider is not None and models_url(requested_provider, base_url) is None:
        return LlmModelDiscoveryResult(
            outcome="not_discoverable",
            detail=(
                f"'{requested_provider}' does not publish a list this console can read. "
                "Enter the deployment or model name you configured with the provider."
            ),
            models=[],
            listed=0,
            excluded=0,
            truncated=False,
        )

    result: Discovery = await discover_chat_models(base_url=base_url, api_key=api_key)
    logger.info(
        "settings.llm.discover",
        extra={
            "tenant": str(current_user.tenant_id),
            "outcome": result.outcome,
            "listed": result.listed,
            "offered": len(result.models),
        },
    )
    return LlmModelDiscoveryResult(
        outcome=result.outcome,
        detail=result.detail,
        models=[DiscoveredModelView(id=m.id, name=m.name) for m in result.models],
        listed=result.listed,
        excluded=result.excluded,
        truncated=result.truncated,
    )
