"""Discovery is a pure function, so it is tested exhaustively and offline.

The claim this suite has to hold up is "nobody configures a source". That
only works if the frontier genuinely comes from the data -- a CVE's own
reference list, links off pages that earned their place, feeds a publisher
advertises -- and if the crawler stops spending budget on hosts that produce
nothing. Both halves are asserted, and so is the honest-null discipline: a
host nobody has fetched has no yield rather than a yield of zero.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from app.crawl.discovery import (
    DEMOTION_REVIEW_DAYS,
    MIN_FETCHES_BEFORE_DEMOTION,
    Candidate,
    SourceStats,
    candidates_from_feeds,
    candidates_from_links,
    candidates_from_references,
    is_due_for_review,
    plan,
    readable,
    should_demote,
)

NOW = datetime(2026, 6, 1, tzinfo=UTC)


# ── the seed: a CVE's own references ────────────────────────────────────────


def test_a_cve_reference_list_is_the_seed_and_needs_no_configuration() -> None:
    found = candidates_from_references(
        [
            ("https://vendor.example/advisory", "vendor", ("Vendor Advisory",)),
            ("https://www.exploit-db.com/exploits/1", "ex", ("Exploit",)),
        ],
        cve="CVE-2026-1111",
    )
    assert [c.origin for c in found] == ["reference", "reference"]
    assert all(c.cve == "CVE-2026-1111" for c in found)
    assert all(c.rationale for c in found), "every candidate explains why it was chosen"


def test_an_exploit_tagged_reference_outranks_a_plain_advisory() -> None:
    """Whether working exploit code exists is the fact that most changes
    prioritisation, and the one a CVE record states least reliably."""
    found = candidates_from_references(
        [
            ("https://vendor.example/advisory", "vendor", ("Vendor Advisory",)),
            ("https://www.exploit-db.com/exploits/1", "ex", ("Exploit",)),
        ],
        cve="CVE-2026-1111",
    )
    by_url = {c.url: c for c in found}
    assert by_url["https://www.exploit-db.com/exploits/1"].priority < by_url["https://vendor.example/advisory"].priority
    assert "exploit material" in by_url["https://www.exploit-db.com/exploits/1"].rationale


def test_an_unreadable_reference_is_skipped_rather_than_fetched() -> None:
    """There is no parser that turns a PNG into a vulnerability fact."""
    found = candidates_from_references(
        [
            ("https://vendor.example/diagram.png", "vendor", ()),
            ("https://vendor.example/patch.zip", "vendor", ()),
            ("https://vendor.example/advisory.html", "vendor", ()),
        ],
        cve="CVE-2026-1111",
    )
    assert [c.url for c in found] == ["https://vendor.example/advisory.html"]


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://h.example/a.html", True),
        ("https://h.example/a.json", True),
        ("https://h.example/feed.xml", True),
        ("https://h.example/a", True),
        ("https://h.example/logo.svg", False),
        ("https://h.example/bundle.css", False),
        ("https://h.example/tool.exe", False),
        ("https://h.example/archive.tar.gz", False),
    ],
)
def test_readability_is_about_format_not_about_the_host(url: str, expected: bool) -> None:
    assert readable(url) is expected


# ── feeds: the discovery that compounds ─────────────────────────────────────


def test_an_advertised_feed_becomes_a_candidate() -> None:
    found = candidates_from_feeds(["https://vendor.example/feed.xml"], from_url="https://vendor.example/a/1")
    assert len(found) == 1
    assert found[0].origin == "feed"
    assert "advertises this as its own feed" in found[0].rationale


def test_a_feed_outranks_an_ordinary_link_but_not_a_cve_reference() -> None:
    reference = candidates_from_references([("https://a.example/x", "s", ())], cve="CVE-2026-1")[0]
    feed = candidates_from_feeds(["https://a.example/feed.xml"], from_url="https://a.example/p")[0]
    link = candidates_from_links(["https://a.example/y"], from_url="https://a.example/p", stats={})[0]
    assert reference.priority < feed.priority < link.priority


# ── links, ordered by what a host has actually produced ─────────────────────


def test_a_host_that_has_produced_findings_is_preferred() -> None:
    stats = {
        "good.example": SourceStats(host="good.example", fetches_attempted=10, documents_parsed=9, facts_extracted=30),
        "meh.example": SourceStats(host="meh.example", fetches_attempted=4, documents_parsed=1),
    }
    found = candidates_from_links(
        ["https://good.example/a", "https://meh.example/b", "https://new.example/c"],
        from_url="https://origin.example/p",
        stats=stats,
    )
    ordered = sorted(found, key=lambda c: c.priority)
    assert ordered[0].host == "good.example"
    assert ordered[-1].host == "meh.example", "a host read repeatedly with nothing kept goes last"
    assert "has not read before" in next(c for c in found if c.host == "new.example").rationale


def test_a_demoted_or_blocked_host_is_not_offered_again() -> None:
    stats = {
        "dead.example": SourceStats(host="dead.example", fetches_attempted=20, demoted_at=NOW),
        "blocked.example": SourceStats(host="blocked.example", operator_blocked=True),
    }
    found = candidates_from_links(
        ["https://dead.example/a", "https://blocked.example/b", "https://fine.example/c"],
        from_url="https://origin.example/p",
        stats=stats,
    )
    assert [c.host for c in found] == ["fine.example"]


def test_same_host_only_keeps_an_expansion_local_when_asked() -> None:
    found = candidates_from_links(
        ["https://origin.example/a", "https://elsewhere.example/b"],
        from_url="https://origin.example/p",
        stats={},
        same_host_only=True,
    )
    assert [c.host for c in found] == ["origin.example"]


# ── yield: measured, and absent when unmeasured ─────────────────────────────


def test_a_host_never_fetched_has_no_yield_rather_than_a_yield_of_zero() -> None:
    """An unmeasured host must not be ranked as though it had been measured."""
    assert SourceStats(host="new.example").yield_ratio is None


def test_yield_is_a_ratio_of_counted_things() -> None:
    stats = SourceStats(host="h.example", fetches_attempted=8, documents_parsed=2)
    assert stats.yield_ratio == pytest.approx(0.25)


# ── demotion ────────────────────────────────────────────────────────────────


def test_a_host_is_not_demoted_before_it_has_been_tried_enough() -> None:
    """One 503 must not drop a publisher."""
    stats = SourceStats(host="h.example", fetches_attempted=MIN_FETCHES_BEFORE_DEMOTION - 1, documents_parsed=0)
    demote, reason = should_demote(stats)
    assert demote is False
    assert reason == ""


def test_a_host_producing_nothing_over_many_fetches_is_demoted_with_a_reason() -> None:
    stats = SourceStats(host="h.example", fetches_attempted=40, documents_parsed=1, facts_extracted=0)
    demote, reason = should_demote(stats)
    assert demote is True
    assert "40 fetches" in reason, "a demotion with no reason cannot be reviewed"


def test_a_host_whose_pages_mostly_fail_but_whose_findings_are_real_is_kept() -> None:
    """A vendor whose site is mostly marketing but whose advisories matter."""
    stats = SourceStats(host="h.example", fetches_attempted=100, documents_parsed=3, facts_extracted=12)
    demote, _ = should_demote(stats)
    assert demote is False


def test_an_operator_block_is_absolute_and_immediate() -> None:
    demote, reason = should_demote(SourceStats(host="h.example", operator_blocked=True))
    assert demote is True
    assert "operator" in reason


def test_a_demoted_host_is_reconsidered_later_because_publishers_change() -> None:
    stale = SourceStats(host="h.example", demoted_at=NOW - timedelta(days=DEMOTION_REVIEW_DAYS + 1))
    recent = SourceStats(host="h.example", demoted_at=NOW - timedelta(days=1))
    assert is_due_for_review(stale, now=NOW) is True
    assert is_due_for_review(recent, now=NOW) is False
    assert is_due_for_review(SourceStats(host="h.example"), now=NOW) is False


# ── planning the frontier ───────────────────────────────────────────────────


def _c(url: str, priority: int = 50) -> Candidate:
    return Candidate(url=url, origin="link", priority=priority, rationale="t")


def test_the_frontier_is_ordered_by_priority() -> None:
    chosen = plan(
        [_c("https://a.example/3", 80), _c("https://b.example/1", 10), _c("https://c.example/2", 40)],
        stats={},
        already_seen=set(),
        max_candidates=10,
    )
    assert [c.url for c in chosen] == ["https://b.example/1", "https://c.example/2", "https://a.example/3"]


def test_an_already_read_url_is_not_offered_again_which_is_how_cycles_end() -> None:
    chosen = plan(
        [_c("https://a.example/1"), _c("https://a.example/2")],
        stats={},
        already_seen={"https://a.example/1"},
        max_candidates=10,
    )
    assert [c.url for c in chosen] == ["https://a.example/2"]


def test_one_chatty_host_cannot_consume_the_whole_budget() -> None:
    chatty = [_c(f"https://loud.example/{n}") for n in range(20)]
    quiet = [_c("https://quiet.example/a")]
    chosen = plan(chatty + quiet, stats={}, already_seen=set(), max_candidates=10, max_per_host=3)
    hosts = [c.host for c in chosen]
    assert hosts.count("loud.example") == 3
    assert "quiet.example" in hosts


def test_the_frontier_is_bounded_so_the_loop_terminates_on_a_stated_criterion() -> None:
    chosen = plan(
        [_c(f"https://h{n}.example/a") for n in range(100)],
        stats={},
        already_seen=set(),
        max_candidates=7,
    )
    assert len(chosen) == 7


def test_planning_drops_hosts_demoted_since_the_candidates_were_built() -> None:
    """The stats can move between discovery and planning in a long pass."""
    chosen = plan(
        [_c("https://dead.example/a"), _c("https://live.example/b")],
        stats={"dead.example": SourceStats(host="dead.example", demoted_at=NOW)},
        already_seen=set(),
        max_candidates=10,
    )
    assert [c.host for c in chosen] == ["live.example"]
