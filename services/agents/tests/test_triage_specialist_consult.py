"""Autonomous triage consults the specialist an uncertain alert names.

The phishing, identity, cloud and insider agents were reachable only from the
analyst-requested ``/investigate`` path. The fused-alert consumer called
``run_auto_triage`` alone, so an uncertain verdict on, say, a phishing alert
never had the phishing agent's evidence behind it.
"""

from __future__ import annotations

import pytest
from app.models.state import AgentStatus, InvestigationState
from app.orchestrator import router as router_module
from app.workers import fused_alert_consumer as worker_mod

from tests.test_fused_alert_worker import TENANT, _fake_llm_config, _fused, _worker

pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def _ledger_off(monkeypatch):
    async def _noop(*a, **k):  # noqa: ANN002, ANN003
        return None

    async def _false(*a, **k):  # noqa: ANN002, ANN003
        return False

    monkeypatch.setattr(worker_mod.ledger_module, "start_run", _noop)
    monkeypatch.setattr(worker_mod.ledger_module, "complete_run", _noop)
    monkeypatch.setattr(worker_mod.ledger_module, "persist_auto_triage", _false)
    monkeypatch.setenv("AISOC_DETERMINISTIC", "0")
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "0")
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _fake_llm_config(allowed=True))


def _llm(verdict: str, confidence: float):
    async def _run(state):  # noqa: ANN001
        state.verdict = verdict
        state.confidence = confidence
        state.status = AgentStatus.RUNNING
        return state

    return _run


def _specialist(calls: list[str], verdict: str, confidence: float):
    def _resolve(name: str):
        async def _run(state):  # noqa: ANN001
            calls.append(name)
            state.verdict = verdict
            state.confidence = confidence
            state.findings.append(f"{name} specialist evidence")
            return state

        return _run

    return _resolve


async def test_uncertain_phishing_alert_consults_the_phishing_specialist(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(worker_mod, "run_auto_triage", _llm("needs_review", 0.5))
    monkeypatch.setattr(router_module, "_resolve_runner", _specialist(calls, "true_positive", 0.85))
    message = _fused(title="User reported phishing email with credential lure", username=None, src_ip=None, hostname=None)
    result = await _worker().triage(message)
    assert calls == ["phishing"]
    assert result["verdict"] == "true_positive"
    assert any("consulted the phishing specialist" in f for f in result["findings"])


@pytest.mark.parametrize("specialist_verdict", ["benign", "false_positive"])
async def test_a_benign_specialist_does_not_clear_needs_review(monkeypatch, specialist_verdict):
    """A specialist with nothing to report in its domain has not answered triage's question."""
    calls: list[str] = []
    monkeypatch.setattr(worker_mod, "run_auto_triage", _llm("needs_review", 0.65))
    monkeypatch.setattr(router_module, "_resolve_runner", _specialist(calls, specialist_verdict, 0.95))
    message = _fused(title="User reported phishing email", username=None, src_ip=None, hostname=None)
    result = await _worker().triage(message)
    assert calls == ["phishing"]
    assert result["verdict"] == "needs_review"
    assert result["confidence"] == 0.65
    assert any("consulted the phishing specialist" in f for f in result["findings"])


async def test_confident_verdict_costs_no_extra_call(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(worker_mod, "run_auto_triage", _llm("true_positive", 0.92))
    monkeypatch.setattr(router_module, "_resolve_runner", _specialist(calls, "benign", 0.9))
    result = await _worker().triage(_fused(title="User reported phishing email"))
    assert calls == []
    assert result["verdict"] == "true_positive"


async def test_unmatched_alert_costs_no_extra_call(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(worker_mod, "run_auto_triage", _llm("needs_review", 0.4))
    monkeypatch.setattr(router_module, "_resolve_runner", _specialist(calls, "true_positive", 0.9))
    message = _fused(title="Rare scheduled task created", username=None, src_ip=None, hostname=None)
    result = await _worker().triage(message)
    assert calls == []
    assert result["verdict"] == "needs_review"


async def test_a_specialist_never_auto_closes(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(worker_mod, "run_auto_triage", _llm("needs_review", 0.5))
    monkeypatch.setattr(router_module, "_resolve_runner", _specialist(calls, "benign", 0.99))
    result = await _worker().triage(_fused(title="Phishing email reported", username=None, src_ip=None, hostname=None))
    assert calls == ["phishing"]
    assert result["decision_contract"]["operational_disposition"] != "auto_closed"


async def test_switch_turns_it_off(monkeypatch):
    calls: list[str] = []
    monkeypatch.setenv("AISOC_TRIAGE_SPECIALIST_ENABLED", "0")
    monkeypatch.setattr(worker_mod, "run_auto_triage", _llm("needs_review", 0.5))
    monkeypatch.setattr(router_module, "_resolve_runner", _specialist(calls, "true_positive", 0.9))
    await _worker().triage(_fused(title="Phishing email reported"))
    assert calls == []


@pytest.mark.asyncio(loop_scope="function")
async def test_empty_envelope_fields_do_not_route_everything_to_identity():
    state = InvestigationState(
        incident_id=TENANT,
        tenant_id=TENANT,
        alert_summary="Rare scheduled task created",
        raw_alert={"username": None, "url": None, "src_ip": "", "severity": "low"},
    )
    assert router_module.matched_capabilities(state) == []
    state.raw_alert["username"] = "alice"
    assert router_module.matched_capabilities(state) == ["identity"]
