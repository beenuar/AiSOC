"""The Windows forwarder sends exactly what the Sigma rules were proven against.

AiSOC shipped no way to get Windows or Sysmon events in: the `windows_event`
connector polls a "collector spool URL" that the operator has to build. A
reviewer wrote his own PowerShell forwarder. `scripts/forwarders/windows/`
now ships one.

Ingest does not run the connector's Python `normalize()`; it takes envelopes as
sent. The 2,186 Windows Sigma rules that ship were proven by replaying
`normalize()` output through the detection engine, so the forwarder has to
produce that envelope byte for byte, or none of them fires on its events.

Three documents pin the chain for each fixture in `testdata/`:

    <name>.xml            the event as Windows renders it (EventLogRecord.ToXml())
    <name>.raw.json       what the forwarder extracts from it (System, EventData)
    <name>.envelope.json  what it sends: the connector's normalize() of raw.json

This module checks xml -> raw with a reference implementation of the
extraction rules, raw -> envelope against the real connector, and that a real
compiled Sigma rule fires on the Sysmon envelope. The Pester suite beside the
forwarder checks that the PowerShell produces the same two JSON documents.
Regenerate the JSON after a deliberate change with
``AISOC_REGEN_FORWARDER_FIXTURES=1``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
TESTDATA = REPO / "scripts" / "forwarders" / "windows" / "testdata"
FIXTURES = sorted(p.stem for p in TESTDATA.glob("*.xml"))

#: System children copied as text, in the order Windows writes them.
SYSTEM_TEXT = ("EventID", "Version", "Level", "Task", "Opcode", "Keywords", "EventRecordID", "Channel", "Computer")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def extract(xml_text: str) -> dict[str, Any]:
    """Reference implementation of the forwarder's extraction rules.

    * System: ``Provider_Name`` from ``Provider/@Name``; the text of EventID,
      Version, Level, Task, Opcode, Keywords, EventRecordID, Channel and
      Computer; ``TimeCreated`` from ``@SystemTime``; ``ProcessID`` and
      ``ThreadID`` from ``Execution``; ``UserID`` from ``Security/@UserID``.
      A field the event does not carry is left out. Every value is a string,
      as Windows renders it and as the replay proof builds it.
    * EventData: each ``Data/@Name`` with its text ("" when empty).
    * UserData (events such as 1102 have no EventData): the children of its
      single record element, by local name, into EventData.
    """
    root = ET.fromstring(xml_text)
    system: dict[str, str] = {}
    data: dict[str, str] = {}
    for section in root:
        name = _local(section.tag)
        if name == "System":
            for child in section:
                tag = _local(child.tag)
                if tag == "Provider" and child.get("Name") is not None:
                    system["Provider_Name"] = child.get("Name", "")
                elif tag in SYSTEM_TEXT:
                    system[tag] = (child.text or "").strip()
                elif tag == "TimeCreated" and child.get("SystemTime") is not None:
                    system["TimeCreated"] = child.get("SystemTime", "")
                elif tag == "Execution":
                    for attr in ("ProcessID", "ThreadID"):
                        if child.get(attr) is not None:
                            system[attr] = child.get(attr, "")
                elif tag == "Security" and child.get("UserID") is not None:
                    system["UserID"] = child.get("UserID", "")
        elif name == "EventData":
            for item in section:
                if _local(item.tag) == "Data" and item.get("Name") is not None:
                    data[item.get("Name", "")] = item.text or ""
        elif name == "UserData":
            for record in section:
                for item in record:
                    data[_local(item.tag)] = item.text or ""
                break
    return {"System": system, "EventData": data}


_NORMALIZE = """
import json, sys
from app.connectors.windows_event import WindowsEventConnector
connector = WindowsEventConnector(collector_url="https://unused.invalid", api_token="unused")
print(json.dumps(connector.normalize(json.load(sys.stdin))))
"""


def _normalize(raw: dict[str, Any]) -> Any:
    """The connector's real normalize(), run in its own interpreter.

    Rooted at services/connectors, because several services ship a package
    named ``app`` and whichever a test process imported first wins.
    """
    out = subprocess.run(
        [sys.executable, "-c", _NORMALIZE],
        cwd=REPO / "services" / "connectors",
        input=json.dumps(raw),
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return json.loads(out.stdout)


def _load(name: str, kind: str) -> Any:
    return json.loads((TESTDATA / f"{name}.{kind}.json").read_text(encoding="utf-8"))


if os.environ.get("AISOC_REGEN_FORWARDER_FIXTURES") == "1":  # pragma: no cover - maintenance path
    for _name in FIXTURES:
        _raw = extract((TESTDATA / f"{_name}.xml").read_text(encoding="utf-8"))
        (TESTDATA / f"{_name}.raw.json").write_text(json.dumps(_raw, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _env = _normalize(_raw)
        (TESTDATA / f"{_name}.envelope.json").write_text(json.dumps(_env, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def test_there_are_fixtures_for_sysmon_security_and_userdata_events() -> None:
    assert {"sysmon-1", "security-4720", "security-1102"} <= set(FIXTURES)


@pytest.mark.parametrize("name", FIXTURES)
def test_the_extraction_rules_produce_the_checked_in_raw_document(name: str) -> None:
    assert extract((TESTDATA / f"{name}.xml").read_text(encoding="utf-8")) == _load(name, "raw")


@pytest.mark.parametrize("name", FIXTURES)
def test_the_envelope_is_what_the_connector_would_have_produced(name: str) -> None:
    assert _normalize(_load(name, "raw")) == _load(name, "envelope")


_FIRES = """
import json, sys
from app.services.detection_engine import DetectionEngine
rules = json.load(open("app/data/detection_ruleset_imported.json"))
rules = rules if isinstance(rules, list) else rules["rules"]
rule = next(r for r in rules if r["id"] == sys.argv[1])
envelope = json.load(sys.stdin)
hits = DetectionEngine(rules=[rule]).evaluate({"ocsf_event": {"raw_data": json.dumps(envelope)}})
print(json.dumps(any(h.rule_id == rule["id"] for h in hits)))
"""


def _fires(rule_id: str, envelope: dict[str, Any]) -> bool:
    # A separate interpreter rooted at the fusion service: fusion and the
    # connectors both ship a package named `app`, and this module has already
    # imported the connectors one. The compiler keeps them apart the same way.
    out = subprocess.run(
        [sys.executable, "-c", _FIRES, rule_id],
        cwd=REPO / "services" / "fusion",
        input=json.dumps(envelope),
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return bool(json.loads(out.stdout.strip().splitlines()[-1]))


def test_a_compiled_sigma_rule_fires_on_the_forwarders_sysmon_envelope() -> None:
    base64_rule = "sigmahq-sigma-fb843269-508c-4b76-8b8d-88679db22ce7"  # Suspicious Execution of Powershell with Base64
    assert _fires(base64_rule, _load("sysmon-1", "envelope")), "encoded PowerShell from the forwarder did not fire the Base64 rule"
    assert not _fires(base64_rule, _load("security-4720", "envelope"))


def test_the_userdata_event_carries_the_actor() -> None:
    envelope = _load("security-1102", "envelope")
    assert envelope["severity"] == "high"
    assert envelope["username"] == "analyst"
    assert envelope["raw_event"]["SubjectUserName"] == "analyst"
