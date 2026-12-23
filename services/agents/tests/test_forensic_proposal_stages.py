"""The investigator's forensic proposal carries the stages it found.

A Velociraptor collection is planned from those stages (persistence wants
scheduled tasks; command and control wants connections and the DNS cache),
so a proposal without them collects only the baseline.
"""

from __future__ import annotations

import uuid

import pytest
from app.agents import investigation_agent
from app.investigator.splunk_evidence import SplunkEvidenceResult
from app.models.state import AgentStatus, InvestigationState


@pytest.mark.asyncio
async def test_the_capture_forensics_proposal_names_the_investigation_stages(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _no_splunk(state):  # noqa: ANN001, ANN202
        return SplunkEvidenceResult(applicable=False, queried=False)

    async def _no_attribution(state, iocs):  # noqa: ANN001, ANN202
        return None

    monkeypatch.setattr(investigation_agent, "collect_splunk_evidence", _no_splunk)
    monkeypatch.setattr(investigation_agent, "_perform_threat_actor_attribution", _no_attribution)

    state = InvestigationState(
        run_id=uuid.uuid4(),
        incident_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        alert_summary="Beacon and a new scheduled task on WS-4471",
        raw_alert={"hostname": "WS-4471"},
        status=AgentStatus.RUNNING,
        # T1053 has no tactic in the bundled catalogue; it must not reach the
        # plan as "Unknown" or None.
        mitre_mappings=["T1071", "T1041", "T1053"],
    )
    state = await investigation_agent.run_investigation(state)

    proposal = next(a for a in state.proposed_actions if a.action_type == "capture_forensics")
    assert proposal.target == "WS-4471"
    assert proposal.requires_approval is True
    assert proposal.parameters["stages"] == ["Command and Control", "Exfiltration"]
