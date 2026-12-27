"""Fusion sends risk_score=None for alerts whose vendor publishes no score (#2309).

The escalation graph's first node crashed on it: max(None, 0.4) raised
"'>' not supported between instances of 'float' and 'NoneType'", so every
auto-escalation of a score-less alert failed.
"""

from __future__ import annotations

import pytest
from app.agents.triage_agent import _score_alert, run_triage
from app.graph.workflow import triage_node
from app.workers.fused_alert_consumer import build_state


def _fused(risk_score):
    return {
        "id": "a1",
        "tenant_id": "00000000-0000-0000-0000-000000000001",
        "alert": {"title": "Public storage bucket", "severity": "medium", "risk_score": risk_score},
    }


@pytest.mark.parametrize("risk", [None, "high", True])
def test_unusable_vendor_score_is_treated_as_absent(risk):
    state = build_state(_fused(risk))
    severity, score = _score_alert(state)
    assert (severity, score) == ("medium", 0.4)


def test_build_state_keeps_none_so_the_prompt_is_not_told_zero():
    assert build_state(_fused(None)).raw_alert["risk_score"] is None


async def test_run_triage_survives_a_fused_alert_without_vendor_score():
    state = await run_triage(build_state(_fused(None)))
    assert state.verdict


async def test_escalation_triage_node_survives_a_fused_alert_without_vendor_score():
    out = await triage_node(build_state(_fused(None)).to_dict())
    assert out["verdict"]


def test_a_real_vendor_score_still_raises_the_floor():
    assert _score_alert(build_state(_fused(0.95)))[1] == 0.95
