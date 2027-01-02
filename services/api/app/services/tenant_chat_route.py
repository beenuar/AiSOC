"""Where an API-side model call goes: the tenant's own provider, or the default.

The API's model features (rule translation, knowledge-base answers, phishing
triage, hunt query drafting, detection drafting) each built their request from
the deployment's default route alone: ``resolve_model_alias`` plus the
gateway. A tenant that had set its own provider in Settings -> Deployment & AI
still had those prompts sent to the bundled model. The alert explainer already
resolved the tenant's configuration; these did not, which is the same defect a
reviewer hit in the Copilot.

:func:`resolve_tenant_route` is the one place that decides, with the same
rules as the agents-side ``override_kwargs``:

* a tenant that set an endpoint, key or model gets its own provider, and a
  field it left blank falls back to the resolver's value for it;
* a tenant that set a provider AiSOC may not call right now (air-gap,
  residency, an unreadable key) gets **no** route. The caller's deterministic
  fallback runs. Its prompt is never sent to the default model instead,
  because the tenant chose where its data goes;
* a tenant with nothing set, or a call with no tenant, gets ``None`` and the
  caller's default route runs exactly as before.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

from app.services.llm_resolver import LlmConfig, resolve_llm_config
from app.services.model_aliases import completions_url_for_base, resolve_model_alias

logger = logging.getLogger(__name__)

#: Sent when a tenant's own endpoint takes no key (a local Ollama or vLLM). The
#: request helper needs a string, and this matches the agents service.
NO_AUTH_KEY = "aisoc-no-auth"


@dataclass(frozen=True)
class ChatRoute:
    url: str
    model: str
    api_key: str
    #: True when the route is the tenant's own provider.
    tenant: bool


def tenant_configured(cfg: LlmConfig) -> bool:
    return bool(cfg.base_url_from_tenant or cfg.api_key_from_tenant or cfg.model_from_tenant)


async def _load_tenant_config(tenant_id: uuid.UUID) -> LlmConfig:
    """The tenant's effective configuration, read under its own RLS context."""
    from app.db.database import AsyncSessionLocal
    from app.db.rls import set_rls_context

    async with AsyncSessionLocal() as session:
        await set_rls_context(session, tenant_id)
        return await resolve_llm_config(session, tenant_id)


class TenantRouteRefused(RuntimeError):
    """The tenant set its own provider and AiSOC may not call it right now."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


async def resolve_tenant_route(tenant_id: uuid.UUID | None, role: str) -> ChatRoute | None:
    """The tenant's own route, ``None`` to use the caller's default route.

    Raises :class:`TenantRouteRefused` when the tenant chose a provider that
    cannot be called now: the caller runs its fallback and must not send the
    prompt to the default model instead.
    """
    if tenant_id is None:
        return None

    try:
        cfg = await _load_tenant_config(tenant_id)
    except Exception as exc:  # noqa: BLE001 - any failure means "cannot tell"
        # The settings could not be read (the database is unreachable). Keep the
        # behaviour these features had before tenant routing: the deployment's
        # default route, which still passes the tenant's residency check in
        # `safe_chat_completions_request` before anything is sent.
        logger.warning("llm.tenant_route_unreadable tenant=%s error=%s", tenant_id, type(exc).__name__)
        return None

    if not tenant_configured(cfg):
        return None

    if not cfg.allowed:
        logger.info("llm.tenant_route_refused tenant=%s reason=%s", tenant_id, cfg.reason)
        raise TenantRouteRefused(cfg.reason or "the tenant's provider may not be called")
    if cfg.daybreak_blue:
        # That provider is reached through the Responses API, which these
        # chat-completions paths do not speak. Refuse rather than reroute.
        logger.info("llm.tenant_route_unsupported tenant=%s reason=responses_api_only", tenant_id)
        raise TenantRouteRefused("the tenant's provider is reached through an API this feature does not use")

    # As the agents service does: the tenant's model when it named one (or its
    # hosted provider's default), otherwise this feature's role alias.
    model = cfg.model if cfg.model_from_tenant and cfg.model else resolve_model_alias(role)
    return ChatRoute(
        url=completions_url_for_base(cfg.base_url),
        model=model,
        api_key=cfg.api_key or NO_AUTH_KEY,
        tenant=True,
    )
