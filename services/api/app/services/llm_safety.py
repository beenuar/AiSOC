"""Fail-closed LLM input contract for ``services/api`` (T2.3).

Seven endpoints in this service POSTed untrusted input straight to a
chat-completions API with no contract of any kind:

* ``phishing.py`` — a submitted email body. Attacker-authored by definition.
* ``translation.py`` — a vendor rule pasted into a fenced block.
* ``knowledge_base.py`` — retrieved KB chunks plus the question.
* ``hunts.py`` — an analyst hypothesis.
* ``nl_detection.py`` — a detection description.
* ``detection_loop.py`` — ``alert_fields``, i.e. raw alert data.
* ``services/alert_explain.py`` — alert title, description and tags.

``services/agents`` has had a fail-closed contract since T2.3 landed there, and
the module this file replaces was described in the repo's own notes as already
existing here. It did not: ``services/api/app/services/llm_safety.py`` was
absent from the tree, so the API half of the same contract was never written.

The classifier is the *same* one the agents service runs, vendored at
``app/_vendor/llm_contract_rules.py`` and kept byte-identical by
``scripts/sync_vendored_llm_contract.py --check``. Two heuristics that disagreed
about what counts as a raw log would be worse than one, because a prompt
rejected in one service and accepted in the other reads as a bug in the
rejection.

What this is and is not
=======================

It is a **minimum-leak** control: it aborts a call that is about to ship raw
OCSF, vendor log lines, Sysmon XML or secret-shaped values to a third party. It
is **not** an injection sanitizer — that is `PromptInjectionGuard` in the agents
service, which detects and demotes rather than refusing.

Enforcement follows the agents service's flag
(``AISOC_AGENTS_LLM_CONTRACT_ENFORCED``, default on) so one setting governs both
halves. Disabling it in one service only would leave a contract that holds on
whichever path the traffic did not take.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

import httpx

# `X as X` is the explicit re-export form (PEP 484). These names are this
# module's public surface — callers do
# `from app.services.llm_safety import LLMContractViolation` — and without the
# `as` both ruff and CodeQL read them as imports nothing here uses. An
# `__all__` would say the same thing to a human and nothing to either tool,
# which is how the previous arrangement collected an alert for declaring a
# public surface no importer consults.
from app._vendor.llm_contract_rules import (
    LLMContractViolation as LLMContractViolation,
)
from app._vendor.llm_contract_rules import (
    LLMInputContract as LLMInputContract,
)
from app._vendor.llm_contract_rules import (
    classify_message as classify_message,
)
from app._vendor.llm_contract_rules import (
    is_contract_enforced as is_contract_enforced,
)
from app._vendor.llm_contract_rules import (
    validate_messages as validate_messages,
)
from app.services import llm_health, residency
from app.services.llm_cloud_auth import CloudAuthError, resolve_request_headers
from app.services.llm_credential_transport import (
    OPENAI_RESPONSES_URL,
    auth_headers,
    daybreak_blue_payload,
    normalize_completion_token_limit,
)

# These names are re-exports: callers do
# `from app.services.llm_safety import LLMContractViolation`, and the rules
# themselves live in the vendored copy so `services/api` can carry them
# without the agents service's LangChain dependency.
#
# `__all__` rather than the PEP 484 `X as X` form. The `as` form satisfies
# ruff and *not* CodeQL, which still reads each one as an import nothing uses
# — so it traded one note-level alert for four. `__all__` is what CodeQL
# models as marking a re-export.
__all__ = [
    "LLMContractViolation",
    "LLMInputContract",
    "classify_message",
    "is_contract_enforced",
    "safe_chat_completions_request",
    "validate_messages",
]

DEFAULT_COMPLETIONS_URL = "https://api.openai.com/v1/chat/completions"


async def safe_chat_completions_request(
    *,
    api_key: str,
    model: str,
    messages: Iterable[Any],
    url: str = DEFAULT_COMPLETIONS_URL,
    timeout: float = 30.0,
    provider: str = "openai",
    credential_settings: Mapping[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
    client: httpx.AsyncClient | None = None,
    daybreak_blue: bool = False,
    tenant_id: uuid.UUID | None = None,
    **extra_body: Any,
) -> dict[str, Any]:
    """Validate ``messages``, then POST them to the configured generation endpoint.

    Raises :class:`LLMContractViolation` **before** the network call, so a
    prompt that breaches the contract never reaches the provider. That ordering
    is the whole point: a check that runs after the request is a log line, not
    a control.

    Mirrors the signature of the agents service's function of the same name so
    a call site can move between services without rewriting. ``client`` is
    accepted so callers that already hold a pooled ``AsyncClient`` — and tests
    — do not each construct one.

    Every outcome from here is recorded in :mod:`app.services.llm_health`, which
    is what lets ``GET /api/v1/llm/status`` say whether the provider is actually
    answering instead of only which one is configured (issue #1241). This is the
    one function the service's LLM call sites share, so recording here needs no
    probe and no second mechanism. A contract violation is **not** recorded: it
    raises above, before the network call, and is AiSOC refusing to send rather
    than the provider failing to answer.
    """
    validated = LLMInputContract.validate(messages)
    if tenant_id is not None:
        # The prompt carries this tenant's data: refuse, before any request,
        # an endpoint outside the region the tenant enforces.
        await residency.check_model_call(tenant_id, url=url)

    if daybreak_blue:
        if provider != "openai" or url != OPENAI_RESPONSES_URL:
            raise ValueError("Daybreak Blue requires the direct OpenAI Responses endpoint")
        payload = daybreak_blue_payload(model, validated, **extra_body)
    else:
        payload = {"model": model, "messages": validated, **extra_body}
        normalize_completion_token_limit(url, payload)

    # Serialised here rather than handed to httpx as `json=`, because one
    # family signs these exact bytes. A signature computed over a body that
    # is then re-serialised with different separators is invalid, and AWS's
    # rejection does not say that is why. Every family sends the same bytes
    # so there is only one thing to reason about.
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    # The family decides how its credential is carried, in one place, so no
    # call site has to remember that Azure names the header differently or
    # that Vertex needs a token exchange first. The default keeps every
    # existing caller on `Authorization: Bearer`.
    try:
        resolved = await resolve_request_headers(
            provider=provider,
            api_key=api_key,
            url=url,
            body=body,
            default_headers=auth_headers(provider, api_key),
            settings=credential_settings,
        )
    except CloudAuthError as exc:
        # A credential that cannot be turned into a usable one is a failed
        # call, recorded like any other: the provider is not answering for
        # this tenant, whether or not a packet left.
        llm_health.record_failure(type(exc).__name__)
        raise

    headers = {**resolved, "Content-Type": "application/json"}
    if extra_headers:
        headers.update(extra_headers)

    try:
        if client is not None:
            response = await client.post(url, headers=headers, content=body, timeout=timeout)
            response.raise_for_status()
            result = dict(response.json())
        else:
            async with httpx.AsyncClient(timeout=timeout) as owned:
                response = await owned.post(url, headers=headers, content=body)
                response.raise_for_status()
                result = dict(response.json())
    except Exception as exc:
        # Re-raised unchanged — every caller's error handling is untouched. The
        # class name only; a message can carry a URL with a key in it.
        llm_health.record_failure(type(exc).__name__)
        raise
    llm_health.record_success()
    return result
