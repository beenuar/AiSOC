"""SentinelOne threats carry MITRE technique IDs in ``indicators[].tactics[]``,
not a top-level field — lift them so triage sees them.

A real SentinelOne threat nests ATT&CK under
``indicators[].tactics[].techniques[].id`` (e.g. ``T1016``). The ingest
normaliser's ``extractTechniqueIDs`` scans *top-level* keys
(``mitre_techniques`` / ``techniques`` / …), never the nested indicators, so
an S1 alert reached triage with ``mitre_techniques: []`` and the agent reported
"no MITRE techniques mapped" for threats SentinelOne had already tagged. The
connector must lift the nested IDs onto the envelope's ``mitre_techniques`` so
the existing projection carries them through.
"""

from __future__ import annotations

from app.connectors.sentinelone import SentinelOneConnector


def _connector() -> SentinelOneConnector:
    return SentinelOneConnector(api_token="t", base_url="https://s1.example")  # noqa: S106 — test


def _threat(indicators: list | None) -> dict:
    raw: dict = {
        "id": "threat-1",
        "threatInfo": {"threatName": "Trojan.GenericKD", "classification": "Malware"},
        "agentRealtimeInfo": {},
    }
    if indicators is not None:
        raw["indicators"] = indicators
    return raw


def test_mitre_techniques_lifted_from_indicators() -> None:
    indicators = [
        {
            "category": "Discovery",
            "tactics": [
                {
                    "id": "TA0007",
                    "name": "Discovery",
                    "techniques": [
                        {"id": "T1016", "name": "System Network Configuration Discovery"},
                        {"id": "T1083", "name": "File and Directory Discovery"},
                    ],
                }
            ],
        },
        {
            "category": "Execution",
            "tactics": [{"id": "TA0002", "techniques": [{"id": "T1059", "name": "Command and Scripting Interpreter"}]}],
        },
    ]
    out = _connector().normalize(_threat(indicators))
    assert out["mitre_techniques"] == ["T1016", "T1059", "T1083"]


def test_mitre_techniques_deduped() -> None:
    indicators = [
        {"tactics": [{"id": "TA0007", "techniques": [{"id": "T1016"}, {"id": "T1016"}]}]},
        {"tactics": [{"id": "TA0007", "techniques": [{"id": "T1016"}]}]},
    ]
    assert _connector().normalize(_threat(indicators))["mitre_techniques"] == ["T1016"]


def test_no_indicators_yields_empty_list() -> None:
    assert _connector().normalize(_threat(None))["mitre_techniques"] == []


def test_malformed_indicators_never_raise() -> None:
    # tactics missing / techniques missing / non-dict entries must not blow up a poll.
    indicators = [
        {"category": "Discovery"},  # no tactics
        {"tactics": [{"id": "TA0007"}]},  # no techniques
        {"tactics": [{"techniques": [{"name": "no id here"}]}]},  # technique without id
        "garbage",  # non-dict indicator
    ]
    assert _connector().normalize(_threat(indicators))["mitre_techniques"] == []
