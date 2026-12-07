"""The RouterOrchestrator path must carry incident-context device posture into
its sub-agents' prompts — the same posture the fused-alert consumer already
prefetches.

The gap this guards against: ``RouterOrchestrator.run`` seeds an
``InvestigationState`` and fans out to the identity/cloud/phishing/insider
sub-agents, but never populated ``state.context_bundle`` and the sub-agents
read only their (always-unpassed) ``bundle`` parameter. So an EDR alert whose
host has a ``workforce_devices`` row — "EDR agent infected", "disk not
encrypted" — reached the production consumer's investigator agents but NOT the
RouterOrchestrator agents on ``POST /api/v1/cases/{id}/triage``. The posture is
verdict-changing (a blinded agent on the alerting host), so its absence on one
of the two triage paths is a real hole, not cosmetic.

Two halves:

* the sub-agent reads ``state.context_bundle`` when no bundle object is passed;
* ``run`` prefetches the bundle into ``state.context_bundle`` before fan-out.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

_AGENTS_ROOT = Path(__file__).resolve().parents[1]
if str(_AGENTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_AGENTS_ROOT))

from app.agents import identity_agent  # noqa: E402
from app.context.bundle import ContextBundle, IncidentContextDimensions  # noqa: E402
from app.investigator import bundle_prompt  # noqa: E402
from app.models.state import AgentStatus, InvestigationState  # noqa: E402
from app.orchestrator import RouterOrchestrator  # noqa: E402

pytestmark = pytest.mark.asyncio

_DEVICE_LINE = "- Device: WS-FIN-04, **compliance unknown**, **EDR agent infected**, via sentinelone"


def _bundle_dict_with_device() -> dict[str, Any]:
    bundle = ContextBundle(
        incident_id=str(uuid4()),
        tenant_id=str(uuid4()),
        alert_summary="credential access on endpoint WS-FIN-04",
        incident_context=IncidentContextDimensions(
            devices=[
                {
                    "hostname": "WS-FIN-04",
                    "owner_email": None,
                    "compliance_state": "unknown",
                    "encrypted": True,
                    "edr_agent_health": "infected",
                    "provider": "sentinelone",
                }
            ],
            narrative=[_DEVICE_LINE],
        ),
    )
    return bundle.model_dump(mode="json")


class _FakeResponse:
    content = '{"verdict":"true_positive","confidence":0.6,"identity_indicators":[],"attack_type":"unknown","rationale":"test"}'


async def test_identity_agent_reads_state_context_bundle(monkeypatch: pytest.MonkeyPatch) -> None:
    """With no bundle argument, the agent must still fold in state.context_bundle."""
    captured: dict[str, str] = {}

    async def _fake_ainvoke(_llm: Any, messages: list[Any]) -> _FakeResponse:
        captured["prompt"] = str(messages[1].content)
        return _FakeResponse()

    monkeypatch.setattr(identity_agent, "safe_ainvoke", _fake_ainvoke)
    monkeypatch.setattr(identity_agent, "make_chat_model", lambda *a, **k: object())

    state = InvestigationState(
        incident_id=uuid4(),
        tenant_id=uuid4(),
        alert_summary="Suspicious credential access on endpoint WS-FIN-04",
        raw_alert={"id": str(uuid4()), "hostname": "WS-FIN-04"},
    )
    state.context_bundle = _bundle_dict_with_device()

    await identity_agent.run_identity(state)

    assert "EDR agent infected" in captured["prompt"], "device posture from state.context_bundle never reached the identity prompt"


async def test_router_run_prefetches_context_bundle(monkeypatch: pytest.MonkeyPatch) -> None:
    """RouterOrchestrator.run must prefetch the bundle so sub-agents receive it."""
    sentinel = _bundle_dict_with_device()

    async def _fake_prefetch(**_kwargs: Any) -> dict[str, Any]:
        return sentinel

    monkeypatch.setattr(bundle_prompt, "prefetch_context_bundle_dict", _fake_prefetch)

    import app.agents as agents_pkg

    async def _escalating_auto_triage(state: InvestigationState) -> InvestigationState:
        state.status = AgentStatus.RUNNING  # do not auto-close
        state.confidence = 0.4
        return state

    seen: dict[str, Any] = {}

    async def _capturing_identity(state: InvestigationState) -> InvestigationState:
        seen["context_bundle"] = state.context_bundle
        return state

    async def _noop(state: InvestigationState) -> InvestigationState:
        return state

    monkeypatch.setattr(agents_pkg, "run_auto_triage", _escalating_auto_triage)
    monkeypatch.setattr(agents_pkg, "run_identity", _capturing_identity)
    # Patch the other three so an all-capability fan-out never reaches a real LLM.
    monkeypatch.setattr(agents_pkg, "run_phishing", _noop)
    monkeypatch.setattr(agents_pkg, "run_cloud", _noop)
    monkeypatch.setattr(agents_pkg, "run_insider_threat", _noop)

    state = InvestigationState(
        incident_id=uuid4(),
        tenant_id=uuid4(),
        alert_summary="Impossible-travel login and credential access for user on WS-FIN-04",
        raw_alert={
            "id": str(uuid4()),
            "hostname": "WS-FIN-04",
            "username": "j.doe",
            "event_type": "authentication",
        },
    )

    final, _info = await RouterOrchestrator().run(state, topology="sequential")

    assert seen.get("context_bundle") == sentinel, "run() did not prefetch the incident-context bundle into state before fan-out"
