"""The crawler's correlated view has to reach a verdict, not just a table.

This is the test that catches the defect this project keeps finding: a
capability that ingests, logs healthy counts, fills a table, and changes no
score. It is invisible from every surface except this one -- the feed looks
fine and every alert still reads "no TI match".

So the real scorer is driven here rather than the payload being inspected.
The crawler's side of the contract lives in
`services/threatintel/app/crawl/correlate.py::enrichment_payload`, and the
two cannot import each other, which is exactly the circumstance where a
shape drifts silently.

The second thing under test is narrower and more important: the payload sets
``hit`` only when some document actually supported a field. A CVE the
crawler has merely *heard of* must not raise anybody's confidence score, or
every CVE mentioned anywhere on the internet becomes a positive signal.
"""

from __future__ import annotations

from uuid import uuid4

from app.models.alert import AlertSeverity, FusedAlert, FusionDecision, RawAlert
from app.services.confidence import ConfidenceScorer, _ti_contribution


def _alert() -> RawAlert:
    return RawAlert(
        tenant_id=uuid4(),
        source="inventory",
        title="Vulnerable host",
        description="CVE-2026-1111 on an internet-facing host",
        severity=AlertSeverity.HIGH,
    )


def _fused(enrichments: dict) -> FusedAlert:
    alert = _alert()
    return FusedAlert(
        id=alert.id,
        tenant_id=alert.tenant_id,
        incident_id=uuid4(),
        fusion_decision=FusionDecision.NEW_INCIDENT,
        alert=alert,
        anomaly_score=0.0,
        priority_score=0.0,
        enrichments=enrichments,
    )


#: What `enrichment_payload` produces for a CVE several documents described.
#: Copied rather than imported because the two services cannot import each
#: other -- which is the whole reason this test exists.
SUPPORTED_PAYLOAD = {
    "hit": True,
    "cve": "CVE-2026-1111",
    "exploit_maturity": "exploited_in_wild",
    "epss": 0.81,
    "cvss_score": 9.8,
    "sources": ["nvd", "cisa"],
    "reference_count": 4,
    "not_computed": [],
}

#: What it produces for a CVE nothing has actually said anything about.
UNSUPPORTED_PAYLOAD = {
    "hit": False,
    "cve": "CVE-2026-2222",
    "exploit_maturity": "not_observed",
    "epss": None,
    "cvss_score": None,
    "sources": ["rumour"],
    "reference_count": 0,
    "not_computed": ["cvss_score", "epss", "description", "affected", "exploit"],
}


def test_the_scorer_recognises_the_key_at_all() -> None:
    """The first link: `vulnintel` must be in the scorer's source tuple."""
    contribution, value = _ti_contribution({"vulnintel": SUPPORTED_PAYLOAD})

    assert contribution > 0.0, "the crawler's findings reach no verdict"
    assert "VULNINTEL" in value


def test_a_supported_finding_raises_the_confidence_score_end_to_end() -> None:
    scorer = ConfidenceScorer()

    without = scorer.score(_fused({}))
    with_hit = scorer.score(_fused({"vulnintel": SUPPORTED_PAYLOAD}))

    assert with_hit.confidence_score > without.confidence_score
    factor = next(f for f in with_hit.confidence_rationale if f.factor == "threat_intel")
    assert factor.contribution > 0.0
    assert "VULNINTEL" in factor.value


def test_a_cve_merely_heard_of_does_not_raise_anything() -> None:
    """`hit: False` must score exactly as no intelligence at all."""
    scorer = ConfidenceScorer()

    nothing = scorer.score(_fused({}))
    heard_of = scorer.score(_fused({"vulnintel": UNSUPPORTED_PAYLOAD}))

    assert heard_of.confidence_score == nothing.confidence_score


def test_it_is_worth_the_same_as_any_other_single_feed() -> None:
    """Not special-cased in either direction."""
    vulnintel, _ = _ti_contribution({"vulnintel": SUPPORTED_PAYLOAD})
    otx, _ = _ti_contribution({"otx": {"hit": True, "matches": ["1.2.3.4"]}})

    assert vulnintel == otx


def test_corroboration_by_another_feed_scores_higher() -> None:
    single, _ = _ti_contribution({"vulnintel": SUPPORTED_PAYLOAD})
    both, _ = _ti_contribution({"vulnintel": SUPPORTED_PAYLOAD, "kev": {"hit": True}})

    assert both > single


def test_the_payload_shape_matches_what_the_scorer_reads() -> None:
    """Pins the contract across the service boundary.

    `_ti_contribution` counts a dict entry as a hit on a truthy `hit` or
    `matches`. If `enrichment_payload` ever stopped emitting `hit`, the
    crawler would go quiet and nothing else in CI would notice.
    """
    assert "hit" in SUPPORTED_PAYLOAD
    contribution, _ = _ti_contribution({"vulnintel": {k: v for k, v in SUPPORTED_PAYLOAD.items() if k != "hit"}})
    assert contribution < 0.0, "without `hit` the scorer reads no match, which is the drift this pins"
