"""The two read surfaces, and the states they must not fake.

The route logic worth testing here is not the SQL -- that has its own live
suite -- but the three places a response could quietly mislead:

* an absent EPSS reported as a value rather than named as uncomputed;
* a store that did not answer reported as an empty corpus;
* a host nobody fetched given a yield of 0.0 rather than none.

Each is a pure function on a row, so each is tested directly.
"""

from __future__ import annotations

import pytest
from app.api.v1.endpoints.vuln_intel import (
    MAX_LIMIT,
    VulnIntelListResponse,
    VulnIntelTransparencyResponse,
    not_computed_for,
    yield_ratio_of,
)

# ── what the response says it does not know ────────────────────────────────


def test_a_row_with_no_scores_names_every_field_it_lacks() -> None:
    missing = not_computed_for({"cvss_score": None, "epss_score": None, "exploit_maturity": "not_observed"})
    assert set(missing) == {"cvss_score", "epss_score", "exploit"}


def test_a_fully_supported_row_names_nothing() -> None:
    missing = not_computed_for({"cvss_score": 9.8, "epss_score": 0.4, "exploit_maturity": "exploited_in_wild"})
    assert missing == []


def test_an_epss_of_zero_is_a_value_and_is_not_reported_as_uncomputed() -> None:
    """0.0 is a real and common EPSS. Reporting it as missing would be as
    wrong as reporting a missing one as zero."""
    assert "epss_score" not in not_computed_for({"cvss_score": 1.0, "epss_score": 0.0, "exploit_maturity": "public_poc"})


def test_a_public_poc_counts_as_exploit_evidence_but_not_observed_does_not() -> None:
    assert "exploit" not in not_computed_for({"cvss_score": 1.0, "epss_score": 0.1, "exploit_maturity": "public_poc"})
    assert "exploit" in not_computed_for({"cvss_score": 1.0, "epss_score": 0.1, "exploit_maturity": "not_observed"})


# ── yield, which must stay absent until measured ───────────────────────────


def test_a_host_never_fetched_has_no_yield() -> None:
    assert yield_ratio_of({"fetches_attempted": 0, "documents_parsed": 0}) is None


def test_a_host_fetched_with_nothing_parsed_has_a_yield_of_zero() -> None:
    """This one IS zero: it was asked and produced nothing."""
    assert yield_ratio_of({"fetches_attempted": 10, "documents_parsed": 0}) == 0.0


def test_yield_is_a_ratio_of_counted_things() -> None:
    assert yield_ratio_of({"fetches_attempted": 8, "documents_parsed": 2}) == pytest.approx(0.25)


# ── a failed read is not an empty corpus ───────────────────────────────────


def test_an_unavailable_store_is_distinguishable_from_an_empty_one() -> None:
    failed = VulnIntelListResponse(items=[], total=0, shown=0, available=False, unavailable_reason="the store did not answer")
    empty = VulnIntelListResponse(items=[], total=0, shown=0)

    assert failed.available is False
    assert failed.unavailable_reason
    assert empty.available is True
    assert empty.unavailable_reason is None
    assert failed.items == empty.items, "both are empty, which is exactly why the flag has to carry the difference"


def test_an_unavailable_transparency_read_says_so_rather_than_reading_as_an_idle_crawler() -> None:
    failed = VulnIntelTransparencyResponse(
        sources=[], recent_fetches=[], outcome_counts={}, available=False, unavailable_reason="no answer"
    )
    assert failed.available is False
    assert failed.outcome_counts == {}


def test_the_page_ceiling_is_bounded() -> None:
    assert MAX_LIMIT <= 200
