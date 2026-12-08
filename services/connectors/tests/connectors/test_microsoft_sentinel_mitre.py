"""Microsoft Sentinel incidents carry ATT&CK in ``additionalData.techniques``,
which the connector dropped.

A Sentinel incident's `additionalData` holds `tactics` (AttackTactic names) and
`techniques` (technique IDs). The connector emitted only the tactic names, under
an output key named `tactics` the ingest extractor ignores, and never emitted
the technique IDs at all — so Sentinel incidents reached triage with no ATT&CK
techniques, the same silent drop as SentinelOne and Azure Defender. Techniques
now land in `mitre_techniques` (the extractor's key) and the tactic names in the
canonical `mitre_tactics`.
"""

from __future__ import annotations

from app.connectors.microsoft_sentinel import MicrosoftSentinelConnector


def _normalize(additional: dict | None) -> dict:
    connector = MicrosoftSentinelConnector(
        tenant_id="t",
        client_id="c",
        client_secret="s",  # noqa: S106 — test
        subscription_id="sub",
        resource_group="rg",
        workspace="ws",
    )
    props: dict = {"title": "Incident", "severity": "High"}
    if additional is not None:
        props["additionalData"] = additional
    return connector.normalize({"name": "inc-1", "properties": props})


def test_techniques_and_tactics_lifted_to_canonical_keys() -> None:
    out = _normalize({"tactics": ["Execution", "Persistence"], "techniques": ["T1059", "T1547.001"]})
    assert out["mitre_techniques"] == ["T1059", "T1547.001"]
    assert out["mitre_tactics"] == ["Execution", "Persistence"]


def test_absent_additional_data_yields_empty_lists() -> None:
    out = _normalize(None)
    assert out["mitre_techniques"] == []
    assert out["mitre_tactics"] == []
