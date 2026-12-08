"""Parity gate: a connector that carries ATT&CK technique IDs must emit them
under a key the ingest technique-extractor actually reads.

The ingest normaliser's `extractTechniqueIDs`
(`services/ingest/internal/normalizer/normalizer.go`) scans a fixed set of
top-level keys. A connector that puts technique IDs anywhere else — under
`tactics`, say — ships data the projection silently drops, so triage reports
"no MITRE techniques mapped" for threats the vendor already tagged. That defect
hit SentinelOne and then Azure Defender; this gate makes the next one fail here
instead of in production.

The expected-key set is read from the Go source so the two cannot drift: remove
`mitre_techniques` from the extractor and this gate goes red, exactly as it
would if a connector picked a key the extractor forgot.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from app.connectors.azure_defender import AzureDefenderConnector
from app.connectors.crowdstrike import CrowdStrikeConnector
from app.connectors.microsoft_sentinel import MicrosoftSentinelConnector
from app.connectors.sentinelone import SentinelOneConnector
from app.connectors.wazuh import WazuhConnector


def _find(rel: str) -> Path:
    for anc in Path(__file__).resolve().parents:
        cand = anc / rel
        if cand.exists():
            return cand
    raise FileNotFoundError(rel)


_NORMALIZER_GO = _find("services/ingest/internal/normalizer/normalizer.go")
_TID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _extractor_keys() -> set[str]:
    text = _NORMALIZER_GO.read_text(encoding="utf-8")
    block = re.search(r"candidateKeys\s*:=\s*\[\]string\{(.*?)\}", text, re.S)
    assert block, "could not locate candidateKeys in normalizer.go — did the extractor move?"
    keys = set(re.findall(r'"([^"]+)"', block.group(1)))
    assert "mitre_techniques" in keys, "the canonical envelope key is no longer extracted"
    return keys


def _reaches_extractor(envelope: dict, keys: set[str], tid: str) -> bool:
    """Mirror extractTechniqueIDs: a top-level key holding the id as a string or
    a list of strings."""
    want = tid.strip().upper()
    for key in keys:
        value = envelope.get(key)
        items = value if isinstance(value, list) else [value]
        for item in items:
            if isinstance(item, str) and item.strip().upper() == want:
                return True
    return False


# (name, connector, raw-payload-carrying-a-technique, expected technique id)
_CASES = [
    (
        "azure_defender",
        AzureDefenderConnector(tenant_id="t", client_id="c", client_secret="s"),  # noqa: S106 — test
        {"id": "a", "title": "x", "severity": "high", "mitreTechniques": ["T1078"]},
        "T1078",
    ),
    (
        "crowdstrike",
        CrowdStrikeConnector(client_id="id", client_secret="s"),  # noqa: S106 — test
        {
            "composite_id": "cid:ind:abc",
            "severity_name": "Critical",
            "display_name": "Credential dumping",
            "description": "LSASS access.",
            "technique_id": "T1003.001",
            "user_name": "alice",
            "device": {"hostname": "WKSTN-01"},
        },
        "T1003.001",
    ),
    (
        "wazuh",
        WazuhConnector("https://indexer.example", "u", "p"),  # noqa: S106 — test
        {
            "_id": "doc-abc",
            "_source": {
                "@timestamp": "2026-05-12T08:00:00.000Z",
                "agent": {"id": "001", "name": "web-01.corp", "ip": "10.0.0.5"},
                "rule": {
                    "id": "100100",
                    "level": 12,
                    "description": "Possible rootkit installation",
                    "mitre": {"id": ["T1547"], "tactic": ["Persistence"]},
                },
            },
        },
        "T1547",
    ),
    (
        "sentinelone",
        SentinelOneConnector(api_token="t", base_url="https://s1.example"),  # noqa: S106 — test
        {
            "id": "threat-1",
            "threatInfo": {"threatName": "x"},
            "agentRealtimeInfo": {},
            "indicators": [{"tactics": [{"id": "TA0007", "techniques": [{"id": "T1016"}]}]}],
        },
        "T1016",
    ),
    (
        "microsoft_sentinel",
        MicrosoftSentinelConnector(
            tenant_id="t",
            client_id="c",
            client_secret="s",  # noqa: S106 — test
            subscription_id="sub",
            resource_group="rg",
            workspace="ws",
        ),
        {"name": "inc-1", "properties": {"title": "x", "severity": "High", "additionalData": {"techniques": ["T1059"]}}},
        "T1059",
    ),
]


@pytest.mark.parametrize(("name", "connector", "raw", "tid"), _CASES, ids=[c[0] for c in _CASES])
def test_connector_techniques_reach_the_ingest_extractor(name, connector, raw, tid) -> None:
    keys = _extractor_keys()
    envelope = connector.normalize(raw)
    assert _reaches_extractor(envelope, keys, tid), (
        f"{name}: technique {tid} is under no key the ingest extractor reads "
        f"({sorted(keys)}); it is dropped before the canonical mitre_techniques projection"
    )
