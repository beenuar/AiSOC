"""Fresh closeable verdicts must be OFFERED to the closure chokepoint.

The closure machinery (thresholds, per-tenant policy, kill switch, the
authorize chokepoint in ledger.persist_auto_triage) all existed, but the only
path that ever set AgentStatus.COMPLETED — which is what makes the writer
pass auto_closed=True — was outcome-memory suppression. Every grounded
high-confidence benign/FP verdict from a real triage run therefore parked in
status='triaged' forever: outside the needs-review queue, still counted in
the unresolved backlog, and never once visible to the policy built to decide
its closure. 24h of production logs: 2,795 benign verdicts persisted with
auto_closed=False, zero closure authorizations even attempted.

These tests pin the gate: closeable+confident verdicts are presented
(auto_closed=True reaches the writer, where the policy still has the final
say), everything else is not.
"""

from __future__ import annotations

import uuid

import pytest

from app.agents import auto_triage_agent
from app.models.state import InvestigationState
from app.workers.fused_alert_consumer import FusedAlertTriageWorker


class RecordingWriter:
    def __init__(self) -> None:
        self.kwargs: dict | None = None

    async def persist_auto_triage(self, **kwargs) -> bool:
        self.kwargs = kwargs
        return True


@pytest.fixture()
def threshold():
    original = auto_triage_agent.AUTO_CLOSE_THRESHOLD
    auto_triage_agent.AUTO_CLOSE_THRESHOLD = 0.85
    yield 0.85
    auto_triage_agent.AUTO_CLOSE_THRESHOLD = original


@pytest.mark.asyncio
async def test_high_confidence_closeable_verdict_is_offered(threshold) -> None:
    import asyncio

    worker = FusedAlertTriageWorker(bootstrap_servers="fake:9092", topic="t")
    state = InvestigationState(
        run_id=str(uuid.uuid4()),
        incident_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        raw_alert={"id": str(uuid.uuid4()), "title": "t", "source": "unit", "tenant_id": str(uuid.uuid4())},
    )
    writer = RecordingWriter()
    await worker._record(state, tier="fast", verdict="benign", confidence=0.91, writer=writer)
    assert writer.kwargs["auto_closed"] is True


@pytest.mark.asyncio
async def test_benign_below_threshold_is_not_offered(threshold) -> None:
    worker = FusedAlertTriageWorker(bootstrap_servers="fake:9092", topic="t")
    state = InvestigationState(
        run_id=str(uuid.uuid4()),
        incident_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        raw_alert={"id": str(uuid.uuid4()), "title": "t", "source": "unit", "tenant_id": str(uuid.uuid4())},
    )
    writer = RecordingWriter()
    await worker._record(state, tier="fast", verdict="benign", confidence=0.40, writer=writer)
    assert writer.kwargs["auto_closed"] is False


@pytest.mark.asyncio
async def test_percent_scale_confidence_is_normalized(threshold) -> None:
    """A model answering 85 means 0.85 and must clear; 19 means 0.19 and must not.

    Stored AI verdicts carry 19-40 where fractions were meant; comparing raw
    against a fraction threshold would auto-close the weakest verdicts first.
    """
    worker = FusedAlertTriageWorker(bootstrap_servers="fake:9092", topic="t")
    writer = RecordingWriter()
    state = InvestigationState(
        run_id=str(uuid.uuid4()),
        incident_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        raw_alert={"id": str(uuid.uuid4()), "title": "t", "source": "unit", "tenant_id": str(uuid.uuid4())},
    )
    await worker._record(state, tier="fast", verdict="benign", confidence=85.0, writer=writer)
    assert writer.kwargs["auto_closed"] is True

    writer2 = RecordingWriter()
    state2 = InvestigationState(
        run_id=str(uuid.uuid4()),
        incident_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        raw_alert={"id": str(uuid.uuid4()), "title": "t", "source": "unit", "tenant_id": str(uuid.uuid4())},
    )
    await worker._record(state2, tier="fast", verdict="benign", confidence=19.0, writer=writer2)
    assert writer2.kwargs["auto_closed"] is False


@pytest.mark.asyncio
async def test_non_closeable_verdict_is_never_offered(threshold) -> None:
    worker = FusedAlertTriageWorker(bootstrap_servers="fake:9092", topic="t")
    state = InvestigationState(
        run_id=str(uuid.uuid4()),
        incident_id=str(uuid.uuid4()),
        tenant_id=str(uuid.uuid4()),
        raw_alert={"id": str(uuid.uuid4()), "title": "t", "source": "unit", "tenant_id": str(uuid.uuid4())},
    )
    writer = RecordingWriter()
    await worker._record(state, tier="fast", verdict="true_positive", confidence=0.99, writer=writer)
    assert writer.kwargs["auto_closed"] is False
