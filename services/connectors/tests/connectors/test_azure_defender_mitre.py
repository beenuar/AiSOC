"""Azure Defender's ATT&CK techniques must reach triage, not vanish.

The Graph `alerts_v2` alert exposes its ATT&CK mapping as `mitreTechniques` — a
collection of technique IDs (e.g. `["T1078", "T1110"]`). The connector placed
that list under an output key named `tactics`, which the ingest normaliser's
technique extractor does not scan (it reads `mitre_techniques` / `techniques` /
`technique` / `tactic_id`, never `tactics`). So every Azure Defender alert
reached triage with `mitre_techniques: []` — the same silent drop SentinelOne
had, under a second connector, and doubly wrong because technique IDs were
mislabelled as tactics.
"""

from __future__ import annotations

from app.connectors.azure_defender import AzureDefenderConnector


def _normalize(mitre: list | None) -> dict:
    connector = AzureDefenderConnector(tenant_id="t", client_id="c", client_secret="s")  # noqa: S106 — test
    raw: dict = {"id": "alert-1", "title": "Defender alert", "severity": "high"}
    if mitre is not None:
        raw["mitreTechniques"] = mitre
    return connector.normalize(raw)


def test_mitre_techniques_lifted_to_a_readable_key() -> None:
    out = _normalize(["T1078", "T1110"])
    assert out["mitre_techniques"] == ["T1078", "T1110"]


def test_no_mitre_yields_empty_list() -> None:
    assert _normalize(None)["mitre_techniques"] == []
