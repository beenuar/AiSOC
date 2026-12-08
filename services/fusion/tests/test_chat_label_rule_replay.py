"""The D5 label rule, replayed through the real engine (wave-2 7.4 remainder).

``llm-chat-content-secret-or-pii`` clauses ``labels_has_any`` on the events
the API service's collector now emits for newly labelled conversations.
Same discipline as ``test_ai_rule_pack_replay.py``: nothing here is
synthesized from the rule — the fixtures under
``fixtures/ai_chat_compliance/`` are the committed output of the API
service's ``build_label_event`` (drift-checked on that side by
``services/api/tests/test_ai_label_events.py``), and the engine below is
the real ``DetectionEngine`` over the real compiled ruleset.

The negative twin is the same conversation labelled ``financial`` only —
one decisive field. A rule that fires on every labelled conversation is
not "secrets or PII in AI chats", it is "the classifier ran".
"""

from __future__ import annotations

import json
import pathlib

import pytest
from app.services.detection_engine import DetectionEngine

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "ai_chat_compliance"
TENANT = "11111111-1111-1111-1111-111111111111"
SLUG = "llm-chat-content-secret-or-pii"
POSITIVE = "rule_chat_secret_or_pii.json"
NEGATIVE = "rule_chat_secret_or_pii_negative.json"

RULESET = pathlib.Path(__file__).parents[1] / "app" / "data" / "detection_ruleset.json"


def _compiled() -> list[dict]:
    blob = json.loads(RULESET.read_text())
    return blob["rules"] if isinstance(blob, dict) and "rules" in blob else blob


_ID_TO_SLUG: dict[str, str] = {r["id"]: r["slug"] for r in _compiled()}


@pytest.fixture(scope="module")
def engine() -> DetectionEngine:
    return DetectionEngine()


def _message(fixture: str) -> dict:
    """What ingest hands fusion for this event.

    ``raw_data`` is a JSON **string** (Go's ``json.Marshal`` then
    ``string``), and the flat clause-able fields ride it — the engine
    reconstructs the connector namespace from there, which is exactly the
    step at which a rule clausing a name the emitter never writes stops
    firing.
    """
    event = json.loads((FIXTURES / fixture).read_text())
    return {
        "tenant_id": TENANT,
        "ocsf_event": {
            "class_uid": 6003,
            "source_type": event["source"],
            "activity_name": event["event_type"],
            "actor": {"user": {"name": event.get("actor_email")}},
            "metadata": {"product": {"name": "AI Chat Compliance", "vendor_name": "AiSOC"}},
            "message": event["title"],
            "finding": {"uid": event["external_id"]},
            "raw_data": json.dumps(event),
        },
    }


def _slugs(engine: DetectionEngine, fixture: str) -> set[str]:
    out: set[str] = set()
    for hit in engine.evaluate(_message(fixture)):
        identifier = getattr(hit, "rule_id", None) or getattr(hit, "id", None) or ""
        out.add(_ID_TO_SLUG.get(identifier, identifier))
    return out


def test_the_rule_is_in_the_compiled_ruleset_the_engine_loads(engine: DetectionEngine) -> None:
    assert SLUG in {r["slug"] for r in _compiled()}, (
        "declared in detection_specs_part3_application.py but not compiled — run scripts/export_detection_ruleset.py"
    )


def test_a_secrets_labelled_conversation_fires(engine: DetectionEngine) -> None:
    assert SLUG in _slugs(engine, POSITIVE), (
        f"{SLUG} did not fire on the API service's real emitted envelope. "
        "Either the emitter's field names moved (the API-side drift check "
        "should also be failing) or the clause names a field the emitter "
        "never writes."
    )


def test_a_financial_only_label_does_not_fire(engine: DetectionEngine) -> None:
    assert SLUG not in _slugs(engine, NEGATIVE), (
        f"{SLUG} fired on the negative twin, which differs only in the label "
        "set (financial, an exposure this rule deliberately does not alert "
        "on). A rule that fires on every labelled conversation is 'the "
        "classifier ran', not a detection."
    )


def test_the_twins_differ_only_in_the_label_derived_fields() -> None:
    ignored = {"raw_event", "title", "description"}
    pos = json.loads((FIXTURES / POSITIVE).read_text())
    neg = json.loads((FIXTURES / NEGATIVE).read_text())
    differing = {k for k in set(pos) | set(neg) if k not in ignored and pos.get(k) != neg.get(k)}
    # severity derives from the label set; shapes/secret_kinds are the
    # label's own evidence fields. Everything else — actor, conversation,
    # provider, timestamps — is identical.
    assert "labels" in differing
    assert differing <= {"labels", "secret_kinds", "shapes", "severity"}
