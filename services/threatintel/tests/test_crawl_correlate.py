"""Correlation has to say what it knows, who said so, and what it does not know.

The defect this guards against is the one that looks like success: a view
that silently omits a field a reader then assumes is absent from the world
rather than absent from our reading. Every tracked field here is either
supported by a named document or listed in `not_computed`.
"""

from __future__ import annotations

import pytest
from app.crawl.correlate import correlate, enrichment_payload
from app.crawl.extract.vulns import ExploitSignal, Reference, VulnerabilityFact


def _fact(source: str, **kwargs) -> VulnerabilityFact:  # noqa: ANN003
    return VulnerabilityFact(cve="CVE-2026-1111", source=source, **kwargs)


# ── provenance ──────────────────────────────────────────────────────────────


def test_every_claim_names_the_document_that_supports_it() -> None:
    view = correlate(
        [
            _fact("nvd", cvss_score=9.8, description="RCE in ExampleOS"),
            _fact("first-epss", epss=0.81, modified="2026-06-02"),
        ]
    )
    assert view is not None
    assert view.claims["cvss_score"].sources == ("nvd",)
    assert view.claims["epss"].sources == ("first-epss",)
    assert view.sources_read == ("nvd", "first-epss")


def test_a_field_no_document_carried_is_named_not_silently_missing() -> None:
    """'Nobody publishes this' and 'we have not looked' must be tellable apart."""
    view = correlate([_fact("nvd", description="only a description")])
    assert view is not None
    assert "cvss_score" in view.not_computed
    assert "epss" in view.not_computed
    assert view.coverage["description"] is True
    assert view.coverage["cvss_score"] is False
    assert view.value("cvss_score") is None


def test_the_first_document_wins_because_order_encodes_authority() -> None:
    """The CVE record is read before the blog posts about it; picking by
    value would make this module decide which publisher to believe."""
    view = correlate([_fact("nvd", cvss_score=9.8), _fact("blog", cvss_score=4.0)])
    assert view is not None
    assert view.value("cvss_score") == 9.8
    assert view.claims["cvss_score"].sources == ("nvd",)


def test_epss_is_the_exception_and_takes_the_newest_reading() -> None:
    """It is republished daily, so the first reading is the stalest one."""
    view = correlate(
        [
            _fact("epss-monday", epss=0.10, modified="2026-06-01"),
            _fact("epss-tuesday", epss=0.42, modified="2026-06-02"),
        ]
    )
    assert view is not None
    assert view.value("epss") == 0.42
    assert view.claims["epss"].sources == ("epss-tuesday",)


def test_affected_products_are_unioned_across_sources() -> None:
    view = correlate(
        [
            _fact("nvd", affected=["cpe:2.3:o:example:os:1.0"]),
            _fact("osv", affected=["PyPI/examplelib", "cpe:2.3:o:example:os:1.0"]),
        ]
    )
    assert view is not None
    assert view.value("affected") == ["cpe:2.3:o:example:os:1.0", "PyPI/examplelib"]
    assert set(view.claims["affected"].sources) == {"nvd", "osv"}


def test_references_are_unioned_and_deduplicated() -> None:
    view = correlate(
        [
            _fact("nvd", references=[Reference(url="https://a.example/1", source="nvd")]),
            _fact("osv", references=[Reference(url="https://a.example/1", source="osv"), Reference(url="https://b.example/2")]),
        ]
    )
    assert view is not None
    assert [r.url for r in view.references] == ["https://a.example/1", "https://b.example/2"]


# ── exploitation ────────────────────────────────────────────────────────────


def test_the_strongest_signal_is_the_maturity_and_weaker_ones_are_kept() -> None:
    view = correlate(
        [
            _fact("github", exploit_signals=[ExploitSignal(kind="public_poc", source="github", url="https://g/1")]),
            _fact("cisa", exploit_signals=[ExploitSignal(kind="ransomware", source="cisa")]),
        ]
    )
    assert view is not None
    assert view.exploit_maturity == "ransomware"
    assert len(view.exploit_signals) == 2, "the weaker signal is evidence too and is not discarded"


def test_no_exploit_evidence_reads_not_observed_and_is_marked_uncomputed() -> None:
    view = correlate([_fact("nvd", cvss_score=5.0)])
    assert view is not None
    assert view.exploit_maturity == "not_observed"
    assert "exploit" in view.not_computed, "no evidence is not the same as evidence of none"


def test_correlating_two_different_cves_is_refused_loudly() -> None:
    with pytest.raises(ValueError, match="one CVE"):
        correlate([_fact("nvd"), VulnerabilityFact(cve="CVE-2026-9999", source="osv")])


def test_correlating_nothing_returns_nothing() -> None:
    assert correlate([]) is None


# ── the fusion payload, shaped for the real scorer ──────────────────────────


def test_a_view_with_findings_is_a_hit() -> None:
    view = correlate([_fact("nvd", cvss_score=9.8)])
    assert view is not None
    payload = enrichment_payload(view)
    assert payload["hit"] is True
    assert payload["cve"] == "CVE-2026-1111"


def test_a_cve_the_crawler_has_merely_heard_of_is_not_a_hit() -> None:
    """Otherwise every CVE mentioned anywhere raises a confidence score."""
    view = correlate([_fact("rumour")])
    assert view is not None
    payload = enrichment_payload(view)
    assert payload["hit"] is False
    assert set(payload["not_computed"]) >= {"cvss_score", "epss", "exploit"}


def test_the_payload_carries_what_was_not_computed_rather_than_omitting_it() -> None:
    view = correlate([_fact("nvd", description="d")])
    assert view is not None
    payload = enrichment_payload(view)
    assert "cvss_score" in payload["not_computed"]
    assert payload["cvss_score"] is None


# The wiring test lives in `services/fusion/tests/test_vulnintel_ti_wiring.py`,
# where fusion's own scorer can be imported and driven. Asserting on the
# payload dict here would prove only that this module agrees with itself.
