"""The training lab's answer keys agree with the product they train for.

A drill that teaches an answer the product would not give, or names a
containment scenario or action that does not exist, trains people wrong. Each
scenario with an actor is judged by the shipped verdict rules and must land
on its key; each key must name a real scenario and an action that scenario
may take.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from app.services import agentic_lab
from app.services.agentic_actors import AgenticActor
from app.services.agentic_containment import ACTIONS, SCENARIOS
from app.services.agentic_verdict import VERDICTS, judge

SCENARIOS_ = agentic_lab.load()["scenarios"]


def _actor(spec: dict) -> AgenticActor:
    now = datetime.now(UTC)
    return AgenticActor(
        actor_key="ip:192.0.2.1",
        key_kind="ip",
        mode="unknown",
        score=0.0,
        threshold=2.0,
        signals=[{"kind": k, "detail": k} for k in spec["signals"]],
        addresses=[f"192.0.2.{i + 1}" for i in range(spec["addresses"])],
        requests_in_window=spec["requests"],
        think_cycles=0,
        mutations=0,
        distinct_paths=0,
        user_agent_family="",
        tls_kind="",
        tls_fingerprint="",
        host="",
        mutation_examples=[],
        alerts=1,
        tempo_alerts=0,
        stories=0,
        machine_speed_stories=0,
        parallel_chains=0,
        highest_severity="high",
        first_alert_at=now,
        last_alert_at=now,
        known_infrastructure=[{"value": "192.0.2.1", "agentic_framework": True, "framework": "x"}]
        if spec.get("known_agentic_infrastructure")
        else [],
    )


def test_there_is_a_drill_for_every_verdict() -> None:
    assert {s["key"]["verdict"] for s in SCENARIOS_} == set(VERDICTS)


@pytest.mark.parametrize("scenario", SCENARIOS_, ids=[s["id"] for s in SCENARIOS_])
def test_each_key_is_what_the_product_would_answer(scenario: dict) -> None:
    key = scenario["key"]
    assert key["scenario"] == "none" or key["scenario"] in SCENARIOS
    assert key["action"] in {*ACTIONS, *agentic_lab.NON_ACTIONS}
    if key["action"] in ACTIONS:
        assert key["action"] in SCENARIOS[key["scenario"]].allowed, "an action the scenario may not take"
    ids = {e["id"] for e in scenario["evidence"]}
    assert set(key["evidence"]) <= ids and key["evidence"]
    if scenario["actor"] is not None:
        spec = scenario["actor"]
        test = {"id": "t", "name": "t", "tester": "t", "ends_at": "x"} if spec.get("authorised_test") == "valid" else None
        assert judge(_actor(spec), authorised_test=test)["verdict"] == key["verdict"]


def test_what_a_learner_sees_carries_no_answer() -> None:
    for scenario in SCENARIOS_:
        shown = agentic_lab.public(scenario)
        assert "key" not in shown and "explanation" not in shown and "actor" not in shown
        assert shown["synthetic"] is True


def test_scoring_weights_each_part_and_says_why() -> None:
    drill = next(s for s in SCENARIOS_ if s["id"] == "mutation-after-block")
    perfect = agentic_lab.score(
        drill, {"verdict": "ai_agent", "scenario": "tempo_intrusion", "action": "block_ip", "evidence": ["mutation", "pauses"]}
    )
    assert perfect["score"] == 100
    wrong_action = agentic_lab.score(
        drill, {"verdict": "ai_agent", "scenario": "tempo_intrusion", "action": "isolate_host", "evidence": ["mutation", "pauses"]}
    )
    assert wrong_action["score"] == 100 - agentic_lab.WEIGHTS["action"]
    half_evidence = agentic_lab.score(
        drill, {"verdict": "ai_agent", "scenario": "tempo_intrusion", "action": "block_ip", "evidence": ["mutation", "hours"]}
    )
    assert 0 < half_evidence["breakdown"]["evidence"]["points"] < agentic_lab.WEIGHTS["evidence"]
    assert perfect["explanation"] == drill["explanation"]
