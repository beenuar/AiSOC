"""Delegation: an AI agent acting for a person is judged against the person.

A mail assistant, a coding agent or a workflow agent acts with a person's
delegated access, and the vendor's audit record names the person. Ingest
reads the vendor's own field for what kind of actor it really was
(``activity.actor.kind``) and the event catalogue's sensitivity for what the
action was (``event_classification.sensitivity``). Three things follow here:

* the detection namespace carries both, so baselines and watches can read
  them (they sat in the OCSF document, beside the vendor payload the
  namespace is built from);
* what an agent does on a person's behalf no longer becomes "normal for the
  person", which silenced the rules asking whether a person normally does
  something after an agent had done it twenty times; it is judged against
  what the person does themselves;
* an agent doing something sensitive that the person has never done, or
  doing it for nobody at all, is a finding.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from app.services.agentic_behaviours import AgenticBehaviours, DelegationWatch, build_alert
from app.services.baselines import BaselineStore
from app.services.detection_engine import DetectionEngine

from tests.test_baselines import _FakeRedis

pytestmark = pytest.mark.asyncio


def _ocsf(*, kind: str, on_behalf_of: str | None, event: str, sensitivity: str | None, actor_id: str = "copilot-7") -> dict[str, Any]:
    raw = {"user": "alice@example.com", "eventName": event}
    actor: dict[str, Any] = {"kind": kind, "id": actor_id}
    if on_behalf_of:
        actor["on_behalf_of"] = on_behalf_of
    ocsf: dict[str, Any] = {"raw_data": json.dumps(raw), "activity": {"actor": actor, "action": event.lower()}}
    if sensitivity:
        ocsf["event_classification"] = {"action": event.lower(), "sensitivity": sensitivity}
    return ocsf


async def test_the_namespace_carries_the_actor_and_the_catalogues_sensitivity() -> None:
    fields = DetectionEngine._raw_fields(
        _ocsf(kind="ai_agent", on_behalf_of="alice@example.com", event="AttachUserPolicy", sensitivity="high")
    )
    assert (fields["actor_kind"], fields["actor_id"], fields["actor_on_behalf_of"]) == ("ai_agent", "copilot-7", "alice@example.com")
    assert fields["event_sensitivity"] == "high"
    assert fields["user"] == "alice@example.com", "the vendor payload is unchanged"


async def test_a_connectors_own_field_wins_over_the_lifted_one() -> None:
    ocsf = _ocsf(kind="ai_agent", on_behalf_of="alice@example.com", event="X", sensitivity="low")
    ocsf["raw_data"] = json.dumps({"user": "alice@example.com", "actor_kind": "connector-said"})
    assert DetectionEngine._raw_fields(ocsf)["actor_kind"] == "connector-said"


async def test_what_an_agent_does_for_a_person_does_not_become_normal_for_the_person() -> None:
    store = BaselineStore(_FakeRedis(), min_observations=20)
    own = {"user": "alice@example.com", "event_name": "GetObject"}
    for _ in range(30):
        await store.derived_fields("t-1", own, now=1000.0)
    delegated = {
        "user": "alice@example.com",
        "event_name": "AttachUserPolicy",
        "actor_kind": "ai_agent",
        "actor_id": "copilot-7",
        "actor_on_behalf_of": "alice@example.com",
        "country": "IE",
    }
    for _ in range(25):
        out = await store.derived_fields("t-1", delegated, now=1000.0)
    # Twenty-five times by the agent, never by her: still something she does not do.
    assert out["baseline_action_rarity"] == 1.0
    assert out["baseline_delegated_by"] == "ai_agent"
    assert "baseline_location_rarity" not in out, "where the agent runs says nothing about her"
    # Her own history did not move.
    mine = await store.derived_fields("t-1", own, now=1000.0)
    assert mine["baseline_action_rarity"] < 0.05


async def test_a_persons_own_events_are_baselined_as_before() -> None:
    store = BaselineStore(_FakeRedis(), min_observations=20)
    human = {"user": "alice@example.com", "event_name": "GetObject", "actor_kind": "human"}
    for _ in range(25):
        out = await store.derived_fields("t-1", human, now=1000.0)
    assert out["baseline_action_rarity"] < 0.05
    assert "baseline_delegated_by" not in out


def _fields(**kw: Any) -> dict[str, Any]:
    base = {
        "actor_kind": "ai_agent",
        "actor_id": "copilot-7",
        "actor_on_behalf_of": "alice@example.com",
        "event_name": "AttachUserPolicy",
        "event_sensitivity": "high",
        "baseline_action_rarity": 1.0,
        "baseline_delegated_by": "ai_agent",
        "time": "2026-12-28T10:00:00Z",
    }
    base.update(kw)
    return {k: v for k, v in base.items() if v is not None}


async def test_an_agent_doing_something_sensitive_its_person_never_does_is_a_finding() -> None:
    watch = DelegationWatch(_ClaimRedis())
    finding = await watch.observe("t-1", _fields())
    assert finding is not None
    assert finding.rule_id == "agentic-delegated-action-unprecedented"
    assert finding.severity.value == "high"
    assert "copilot-7" in finding.title and "alice@example.com" in finding.title
    assert finding.evidence == [
        {
            "agent": "copilot-7",
            "on_behalf_of": "alice@example.com",
            "action": "AttachUserPolicy",
            "sensitivity": "high",
            "person_rarity": 1.0,
        }
    ]
    assert await watch.observe("t-1", _fields()) is None, "once per agent, person and action per day"


@pytest.mark.parametrize(
    "overrides",
    [
        {"event_sensitivity": "low"},
        {"event_sensitivity": None},
        {"baseline_action_rarity": 0.4},
        {"baseline_action_rarity": None},
        {"actor_kind": "human"},
    ],
    ids=["not-sensitive", "unclassified", "she-does-it", "too-little-history", "a-person"],
)
async def test_no_finding_without_every_part(overrides: dict[str, Any]) -> None:
    assert await DelegationWatch(_ClaimRedis()).observe("t-1", _fields(**overrides)) is None


async def test_an_agent_doing_something_sensitive_for_nobody_is_a_finding() -> None:
    watch = DelegationWatch(_ClaimRedis())
    finding = await watch.observe(
        "t-1", _fields(actor_on_behalf_of=None, baseline_action_rarity=None, baseline_delegated_by=None, event_sensitivity="critical")
    )
    assert finding is not None
    assert finding.rule_id == "agentic-unattributed-sensitive-action"
    assert finding.severity.value == "medium"
    assert "no person" in finding.description


async def test_the_alert_names_the_agent_as_the_identity_containment_acts_on() -> None:
    # Containment revokes the alert's identity. For a delegated action that is
    # the agent's own principal, never the person whose access it borrowed.
    for fields in (_fields(), _fields(actor_on_behalf_of=None, baseline_action_rarity=None, event_sensitivity="critical")):
        finding = await DelegationWatch(_ClaimRedis()).observe("t-1", fields)
        assert finding is not None
        alert = build_alert({"tenant_id": "00000000-0000-0000-0000-000000000001", "ocsf_event": {}}, finding)
        assert alert is not None
        assert alert.username == "copilot-7"


async def test_the_watch_runs_with_the_others() -> None:
    behaviours = AgenticBehaviours(_ClaimRedis())
    findings = await behaviours.observe("t-1", _fields())
    assert [f.rule_id for f in findings] == ["agentic-delegated-action-unprecedented"]


class _ClaimRedis:
    """SET NX, the only call the delegation watch makes, plus what the other watches read."""

    def __init__(self) -> None:
        self.keys: dict[str, str] = {}

    async def set(self, key: str, value: str, ex: int | None = None, nx: bool = False, get: bool = False) -> Any:
        previous = self.keys.get(key)
        if nx and previous is not None:
            return previous if get else None
        self.keys[key] = value
        return previous if get else True

    def __getattr__(self, _name: str) -> Any:
        async def _none(*_a: Any, **_k: Any) -> Any:
            return None

        return _none
