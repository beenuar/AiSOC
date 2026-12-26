"""#2558: an expected-activity match never closes a finding.

The duty that matched is exactly what a compromised administrator account
produces, so an alert it matched is always left for a person, however
confident the model is. The control is the same alert with no match, which
closes on the ordinary path, so the guard is proven to be what blocks it.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from uuid import uuid4

import pytest
from app.agents import auto_triage_agent as ata
from app.agents.dispositions import FALSE_POSITIVE
from app.models.state import AgentStatus, InvestigationState


def _state(status: str | None) -> InvestigationState:
    state = InvestigationState(
        incident_id=uuid4(),
        tenant_id=uuid4(),
        alert_summary="Group membership changed",
        raw_alert={"severity": "low", "note": "finance group membership change"},
        status=AgentStatus.PENDING,
    )
    if status is not None:
        state.expected_activity = {
            "snapshot": {"status": status, "effect": "lower_review_priority" if status == "match" else "none"},
            "block": "EXPECTED ACTIVITY (computed before you ran; context, never a reason to close or to change severity):",
        }
    return state


def _patch_llm(monkeypatch) -> list[str]:
    payload = json.dumps({"verdict": FALSE_POSITIVE, "confidence": 0.98, "rationale": "routine administration"})
    prompts: list[str] = []

    async def _fake_ainvoke(_llm, messages):
        prompts.append(" ".join(str(getattr(m, "content", m)) for m in messages))
        return SimpleNamespace(content=payload)

    monkeypatch.setattr(ata, "make_chat_model", lambda *a, **k: object())
    monkeypatch.setattr(ata, "safe_ainvoke", _fake_ainvoke)
    return prompts


@pytest.mark.asyncio
async def test_a_match_blocks_auto_close_and_says_why(monkeypatch, authorized_closure_tenant):
    prompts = _patch_llm(monkeypatch)
    ata._metrics["expected_activity_close_blocked"] = 0
    out = await ata.run_auto_triage(_state("match"))
    assert out.verdict == FALSE_POSITIVE
    assert out.status != AgentStatus.COMPLETED
    assert ata.get_metrics()["expected_activity_close_blocked"] == 1
    assert any("expected activity" in f.lower() for f in out.findings)
    assert any("EXPECTED ACTIVITY" in p for p in prompts), "the assessment reaches the prompt as context"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [None, "no_duty", "target_out_of_scope"])
async def test_without_a_match_the_ordinary_path_closes(monkeypatch, authorized_closure_tenant, status):
    _patch_llm(monkeypatch)
    ata._metrics["expected_activity_close_blocked"] = 0
    out = await ata.run_auto_triage(_state(status))
    assert out.status == AgentStatus.COMPLETED
    assert ata.get_metrics()["expected_activity_close_blocked"] == 0
