"""Promotion carries a proposal's fixtures and is held to the rule's own.

The DB-backed doors are in ``test_rule_fixtures_live.py``; this pins the two
pieces the promote path adds: which proposal fixtures become new rows, and
that an edit is judged against stored and proposed fixtures together.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest
from app.models.detection_rule import DetectionRule
from app.services import rule_fixtures

RULE = """
title: AWS Root Console Login
logsource:
  product: aws
detection:
  selection:
    event_name: ConsoleLogin
    user_type: Root
  condition: selection
"""
POS = {"event_name": "ConsoleLogin", "user_type": "Root"}
NEG = {"event_name": "ConsoleLogin", "user_type": "IAMUser"}


def test_only_fixtures_the_rule_lacks_are_added() -> None:
    proposal = SimpleNamespace(positive_fixtures=[POS, {"event_name": "x"}, "not a dict"], negative_fixtures=[NEG])
    stored = rule_fixtures.FixtureSet(positive=[POS])
    new = rule_fixtures.new_from_proposal(proposal, stored)
    assert [(f.kind, f.event) for f in new] == [("positive", {"event_name": "x"}), ("negative", NEG)]


@pytest.mark.asyncio
async def test_an_edit_that_drops_a_stored_positive_is_refused_even_if_the_proposal_passes_its_own() -> None:
    rule = DetectionRule(
        id=uuid.uuid4(), tenant_id=uuid.uuid4(), rule_language="sigma", rule_body=RULE, status="active", is_builtin=False, provenance={}
    )
    narrower = RULE.replace("    user_type: Root\n", "    user_type: Root\n    src_ip: 198.51.100.1\n")
    proposed_only = rule_fixtures.FixtureSet(positive=[{**POS, "src_ip": "198.51.100.1"}], negative=[NEG])
    with pytest.raises(rule_fixtures.FixtureGateRefusal) as exc:
        await rule_fixtures.check_change(
            None, rule, rule_body=narrower, fixtures=rule_fixtures.FixtureSet(positive=[POS, *proposed_only.positive], negative=[NEG])
        )
    assert "positive #0 did not fire" in exc.value.reason


@pytest.mark.asyncio
async def test_built_in_rules_are_not_gated() -> None:
    rule = DetectionRule(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        rule_language="sigma",
        rule_body=RULE,
        status="inactive",
        is_builtin=True,
        provenance={"source_id": "det-x"},
    )
    await rule_fixtures.check_change(None, rule, status="active", fixtures=rule_fixtures.FixtureSet())
