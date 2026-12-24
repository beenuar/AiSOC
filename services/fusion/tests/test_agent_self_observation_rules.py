"""AiSOC's own agents, watched by the same AI runtime rules as a customer's.

The last link of a three-part chain:

1. ``services/agents/tests/test_self_observation.py`` checks that the events
   in ``services/ingest/internal/normalizer/testdata/agent_self_observation``
   are what the agents' builders emit for a model call and a tool call.
2. ``services/ingest/internal/normalizer/agent_self_observation_test.go``
   normalizes those files through the real ``ai_runtime`` profile and pins the
   OCSF fields read here: class 6003, the tool name as ``activity_name``, the
   outcome as ``status_detail``, product "AI Runtime", and the event carried
   whole in ``raw_data`` as a JSON string.
3. This test builds the fusion message in that shape from the same files and
   runs it through the real ``DetectionEngine`` over the real compiled ruleset.

Each rule has a twin that differs in the one field the rule reads: a prompt
whose key AiSOC's egress masking replaced before it left, and a tool call that
was allowed.
"""

from __future__ import annotations

import json
import pathlib

import pytest
from app.services.detection_engine import DetectionEngine

REPO = pathlib.Path(__file__).resolve().parents[3]
FIXTURES = REPO / "services/ingest/internal/normalizer/testdata/agent_self_observation"
TENANT = "11111111-1111-1111-1111-111111111111"
EXPOSURE_RULE = "det-application-085"
DENIED_RULE = "det-application-086"


@pytest.fixture(scope="module")
def engine() -> DetectionEngine:
    return DetectionEngine()


def _message(name: str) -> dict:
    event = json.loads((FIXTURES / f"{name}.json").read_text())
    return {
        "tenant_id": TENANT,
        "ocsf_event": {
            "class_uid": 6003,
            "class_name": "API Activity",
            "activity_name": event["tool_name"],
            "status_detail": event["outcome"],
            "actor": {"process": {"name": event["agent_id"], "path": event["agent_name"]}},
            "metadata": {"product": {"name": "AI Runtime", "vendor_name": "AiSOC"}, "tenant_uid": TENANT},
            "tenant_uid": TENANT,
            "raw_data": json.dumps(event),
        },
    }


def _fired(engine: DetectionEngine, name: str) -> set[str]:
    return {str(getattr(hit, "rule_id", "")) for hit in engine.evaluate(_message(name))}


def test_a_key_sent_to_a_provider_by_an_aisoc_agent_fires_the_credential_rule(engine: DetectionEngine) -> None:
    assert EXPOSURE_RULE in _fired(engine, "model_call_secret_sent")


def test_a_key_masked_before_egress_does_not(engine: DetectionEngine) -> None:
    assert EXPOSURE_RULE not in _fired(engine, "model_call_secret_masked")


def test_a_refused_tool_call_by_an_aisoc_agent_fires_the_denied_rule(engine: DetectionEngine) -> None:
    assert DENIED_RULE in _fired(engine, "tool_call_denied")


def test_an_allowed_tool_call_does_not(engine: DetectionEngine) -> None:
    assert DENIED_RULE not in _fired(engine, "tool_call_success")


def test_the_rules_are_still_the_ones_this_file_names() -> None:
    """Rule ids are positional; a rule inserted earlier in the category shifts
    them. Pin them to their slugs so a shift fails here, not silently."""
    blob = json.loads((REPO / "services/fusion/app/data/detection_ruleset.json").read_text())
    rules = blob["rules"] if isinstance(blob, dict) else blob
    by_id = {r["id"]: r["slug"] for r in rules}
    assert by_id[EXPOSURE_RULE] == "ai-prompt-contained-credential"
    assert by_id[DENIED_RULE] == "ai-agent-tool-call-failed-repeatedly"


def test_each_aisoc_agent_lands_in_the_ai_asset_inventory_under_its_own_name() -> None:
    """The asset the API's /ai-security/aisoc-agents view reads back."""
    from app.services.ai_asset_recorder import classify

    (sighting,) = [s for s in classify(_message("tool_call_denied")) if s.external_id.startswith("aisoc-agents/")]
    assert sighting.external_id == "aisoc-agents/triage"
    assert sighting.display_name == "aisoc-agents/triage"
    assert sighting.discovery_source == "ai_runtime"
    assert sighting.attributes.get("tools") == ["isolate_host"]
