"""A fusion duplicate is not a new alert, and is not triaged as one.

Fusion publishes every alert to ``aisoc.alerts.fused``, duplicates included,
so downstream consumers can count them. The auto-triage worker read each
duplicate as a fresh alert: a new verdict, and — because a repeated verdict
is not auto-closed — a full escalation run, under the same deterministic
run id as the original.

Found running AiSOC against a live AWS account: an instance role assuming
itself every few minutes produced one AssumeRole alert and 104 duplicates of
it. With a local model on CPU, each duplicate spent the whole two-minute
investigation budget, and the alerts behind it in the topic (the ones from
the actual attack) waited behind roughly three and a half hours of repeats.
"""

from __future__ import annotations

import pytest
from app.workers import fused_alert_consumer as worker_mod
from app.workers.fused_alert_consumer import FusedAlertTriageWorker

pytestmark = pytest.mark.asyncio

TENANT = "11111111-1111-1111-1111-111111111111"
ORIGINAL = "1e901795-bf66-569b-aff5-7b95a4023f59"


def _fused(decision: str, *, duplicate_of: str | None = None) -> dict:
    alert = {
        "id": ORIGINAL,
        "tenant_id": TENANT,
        "title": "AssumeRole",
        "severity": "medium",
        "username": "i-0d8c345112215a90d",
        "src_ip": "13.229.205.13",
        "raw_event": {"eventName": "AssumeRole"},
    }
    return {
        "id": ORIGINAL,
        "tenant_id": TENANT,
        "incident_id": None if decision == "duplicate" else "cb6ea5ed-d308-493a-9e0d-08c7222ce978",
        "fusion_decision": decision,
        "duplicate_of": duplicate_of,
        "alert": alert,
    }


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    seen = {"persist": 0, "llm_config": 0, "escalate": 0}

    async def _persist(*args, **kwargs):  # noqa: ANN002, ANN003
        seen["persist"] += 1
        return False

    async def _noop(*args, **kwargs):  # noqa: ANN002, ANN003
        return None

    async def _escalate(*args, **kwargs):  # noqa: ANN002, ANN003
        seen["escalate"] += 1

    class _NoModel:
        allowed = False
        api_key = None
        base_url = None
        model = "none"

    async def _llm_config(*args, **kwargs):  # noqa: ANN002, ANN003
        seen["llm_config"] += 1
        return _NoModel()

    monkeypatch.setattr(worker_mod.ledger_module, "start_run", _noop)
    monkeypatch.setattr(worker_mod.ledger_module, "complete_run", _noop)
    monkeypatch.setattr(worker_mod.ledger_module, "persist_auto_triage", _persist)

    async def _claim(*args, **kwargs):  # noqa: ANN002, ANN003
        return True

    monkeypatch.setattr(worker_mod.ledger_module, "claim_auto_escalation", _claim)
    monkeypatch.setattr(worker_mod, "resolve_llm_config", _llm_config)
    monkeypatch.setattr(worker_mod, "run_escalation", _escalate)
    monkeypatch.setenv("AISOC_DETERMINISTIC", "0")
    monkeypatch.setenv("AISOC_AGENT_ESCALATE_TO_GRAPH", "1")
    return seen


async def test_a_duplicate_is_acknowledged_without_a_verdict_or_an_investigation(calls: dict[str, int]) -> None:
    worker = FusedAlertTriageWorker(bootstrap_servers="unused")

    result = await worker.triage(_fused("duplicate", duplicate_of=ORIGINAL))

    assert result is not None, "a duplicate is handled, not unprocessable (which would dead-letter it)"
    assert result["duplicate_of"] == ORIGINAL
    assert result.get("verdict") is None
    assert calls == {"persist": 0, "llm_config": 0, "escalate": 0}
    assert FusedAlertTriageWorker.get_metrics()["fusion_duplicates_skipped"] >= 1


async def test_the_original_alert_is_still_triaged_and_escalated(calls: dict[str, int]) -> None:
    worker = FusedAlertTriageWorker(bootstrap_servers="unused")

    result = await worker.triage(_fused("new_incident"))

    assert result is not None and result.get("verdict") is not None
    assert calls["persist"] == 1
    assert calls["escalate"] == 1


async def test_a_message_claiming_duplicate_without_an_original_is_still_triaged(calls: dict[str, int]) -> None:
    """Fusion drops the back-reference when its cache holds an unparseable id.
    Then nothing ties this alert to a verdict, so skipping it could hide it."""
    worker = FusedAlertTriageWorker(bootstrap_servers="unused")

    result = await worker.triage(_fused("duplicate", duplicate_of=None))

    assert result is not None and result.get("verdict") is not None
    assert calls["persist"] == 1
