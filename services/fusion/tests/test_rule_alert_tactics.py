"""Rule-based alerts carry ATT&CK tactics, so correlation can group by stage.

Before this, both detection engines built alerts with techniques and no
tactics. ``RawAlert.correlation_key`` then fell back to entity + *rule*, so two
different rules firing on one host in the same kill-chain stage opened two
incidents, and the attack-chain grouper had no stage to order members by.
"""

from __future__ import annotations

import json
from pathlib import Path

from app.services import attack_tactics
from app.services.attack_chain_grouper import _stage_ordinal
from app.services.attack_tactics import tactics_for
from app.services.detection_engine import DetectionEngine, DetectionHit
from app.services.promoter import promote_normalized_event
from app.services.windowed_detection import WindowedDetectionEngine

TENANT = "11111111-1111-1111-1111-111111111111"
DATA = Path(attack_tactics.__file__).resolve().parent.parent / "data"

_RULES = [
    {
        "id": "det-test-valid-accounts",
        "name": "Cloud root console login",
        "severity": "high",
        "category": "cloud",
        "mitre": ["T1078.004"],
        "match_when": {"event_name": "ConsoleLogin", "user_type": "Root"},
    },
    {
        "id": "det-test-remote-services",
        "name": "External remote service from new network",
        "severity": "medium",
        "category": "identity",
        "mitre": ["T1133"],
        "match_when": {"event_name": "VpnLogin", "new_network": True},
    },
]


def _msg(raw: dict) -> dict:
    return {
        "id": "22222222-2222-2222-2222-222222222222",
        "tenant_id": TENANT,
        "ocsf_event": {
            "metadata": {"product": {"name": "aws"}},
            "device": {"name": "HOST-1"},
            "actor": {"user": {"name": "alice"}},
            "raw_data": json.dumps(raw),
        },
    }


def _alert(engine: DetectionEngine, raw: dict, rule_id: str):
    msg = _msg(raw)
    hit = next(h for h in engine.evaluate(msg) if h.rule_id == rule_id)
    alert = engine.build_alert(msg, hit)
    assert alert is not None
    return alert


def test_rule_alert_carries_tactics_in_kill_chain_order() -> None:
    alert = _alert(DetectionEngine(rules=_RULES), {"event_name": "ConsoleLogin", "user_type": "Root"}, "det-test-valid-accounts")
    # T1078.004 is listed by ATT&CK under four tactics; kill-chain order puts
    # Initial Access first, and that is what the correlation key reads.
    assert alert.mitre_tactics[0] == "Initial Access"
    assert set(alert.mitre_tactics) == {"Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion"}
    assert _stage_ordinal(alert.mitre_tactics) >= 0


def test_two_rules_in_one_stage_on_one_host_share_a_correlation_key() -> None:
    engine = DetectionEngine(rules=_RULES)
    root = _alert(engine, {"event_name": "ConsoleLogin", "user_type": "Root"}, "det-test-valid-accounts")
    vpn = _alert(engine, {"event_name": "VpnLogin", "new_network": True}, "det-test-remote-services")
    assert root.rule_id != vpn.rule_id
    assert root.correlation_key() == vpn.correlation_key()
    assert root.correlation_key().endswith(":Initial Access")


def test_windowed_alert_carries_tactics() -> None:
    engine = WindowedDetectionEngine(redis=None, rules=(), sequences=())
    hit = DetectionHit(rule_id="wd-test", name="Burst", severity="high", category="identity", mitre=["T1110.003"])
    alert = engine.build_alert(_msg({"user": "alice"}), hit)
    assert alert is not None
    assert alert.mitre_tactics == ["Credential Access"]


def test_promoter_fills_tactics_when_ingest_could_not() -> None:
    # Ingest names tactics from an ATT&CK corpus it loads at runtime. When that
    # load fails the block carries ids only; the committed map answers instead.
    message = {
        "tenant_id": TENANT,
        "ocsf_event": {
            "class_uid": 2004,
            "severity_id": 4,
            "message": "Credential dumping observed",
            "device": {"name": "HOST-1"},
            "mitre_attck": [{"technique_id": "T1003.001"}],
        },
    }
    alert = promote_normalized_event(message)
    assert alert is not None
    assert alert.mitre_tactics == ["Credential Access"]


def test_promoter_keeps_tactics_ingest_supplied() -> None:
    message = {
        "tenant_id": TENANT,
        "ocsf_event": {
            "class_uid": 2004,
            "severity_id": 4,
            "message": "x",
            "mitre_attck": [{"technique_id": "T1003.001", "tactic_names": ["Credential Access"]}],
        },
    }
    alert = promote_normalized_event(message)
    assert alert is not None and alert.mitre_tactics == ["Credential Access"]


def test_unknown_technique_yields_no_guess() -> None:
    assert tactics_for(["T0000", "", "not-an-id"]) == []
    assert tactics_for(None) == []


def test_every_shipped_rule_technique_resolves() -> None:
    corpus = json.loads((DATA / "detection_ruleset.json").read_text(encoding="utf-8"))
    rules = corpus["rules"] if isinstance(corpus, dict) else corpus
    named = [r for r in rules if r.get("mitre")]
    assert named, "the shipped corpus must name techniques for this test to mean anything"
    missing = [r["id"] for r in named if not tactics_for(r["mitre"])]
    assert missing == []
