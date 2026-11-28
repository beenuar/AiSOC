"""Decide what to read next, without anyone having configured a source.

The seed problem, and why it is not one
----------------------------------------
"Collect everything, and do not make me name the sources" sounds like it needs
a starting list. It does not, because the platform already holds vulnerability
records and **every one of them carries its own reference list**. A CVE record
names the vendor advisory, the patch note, the bug tracker and, often, the
proof-of-concept repository. Those references are the seed. Reading them finds
more CVEs and more references, and pages linked from them advertise feeds in
their own markup.

So the frontier is: unread references, then links off pages that earned their
place, then feeds those pages advertise. Nobody writes a list, and no list can
go stale.

Why that needs a reputation model
----------------------------------
Following every link found on every page is how a crawler spends a day on a
vendor's cookie policy. Each host therefore carries counters of what actually
came out of it -- documents parsed, facts extracted, indicators found -- and
hosts that stop earning their fetches are demoted with the reason recorded.

The yield figure is a **ratio of things that were counted**, not a model's
opinion and not a hand-tuned weight vector. A host with no fetches yet has no
yield rather than a default one: an unmeasured host must not be ranked as
though it had been measured, which is the same discipline the rest of this
service applies to a score it has not computed.

What this module does not do
-----------------------------
It does not fetch and it does not parse. It takes counted facts and returns an
ordered list of candidates, so the whole policy is a pure function that a test
can drive without a network, a database or a clock.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import urlparse

#: How a candidate was reached. There is deliberately no `configured`.
DiscoveryOrigin = str

#: Priority bands. Lower runs first, matching `agent_tasks.priority`.
_PRIORITY_REFERENCE = 10
_PRIORITY_FEED = 30
_PRIORITY_LINK = 60

#: A host must have been tried this many times before its yield is allowed to
#: demote it. Demoting on one failed fetch would drop a publisher for a single
#: 503, and the transient failures are exactly the ones worth retrying.
MIN_FETCHES_BEFORE_DEMOTION = 8

#: Below this ratio of useful documents to attempted fetches, a host is not
#: worth more budget. Chosen as "fewer than one useful document in eight",
#: which is a deliberately forgiving floor: the cost of keeping a mediocre
#: source is one fetch per cycle, and the cost of dropping a good one is
#: silence about whatever it alone publishes.
MIN_YIELD_RATIO = 0.125

#: A demoted host is reconsidered after this long. Publishers change; a site
#: that carried nothing last quarter may have started an advisory feed.
DEMOTION_REVIEW_DAYS = 30

#: Hosts that answer nothing useful by construction. These are not a source
#: allow-list in reverse -- they are formats the extractors cannot read, and
#: fetching them spends budget to produce a guaranteed zero.
_UNREADABLE_SUFFIXES = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".bmp",
    ".mp4",
    ".webm",
    ".mp3",
    ".wav",
    ".avi",
    ".mov",
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".exe",
    ".dmg",
    ".msi",
    ".iso",
    ".deb",
    ".rpm",
    ".whl",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".css",
)


@dataclass(frozen=True)
class SourceStats:
    """What was counted for one host. Every field is an observation."""

    host: str
    fetches_attempted: int = 0
    fetches_succeeded: int = 0
    documents_parsed: int = 0
    facts_extracted: int = 0
    indicators_extracted: int = 0
    demoted_at: datetime | None = None
    operator_blocked: bool = False
    last_fetch_at: datetime | None = None

    @property
    def yield_ratio(self) -> float | None:
        """Useful documents per attempted fetch, or None if never tried.

        None rather than 0.0 on purpose. A host nobody has fetched has not
        failed to produce anything -- it has not been asked -- and ranking it
        as though it had been measured is how an unmeasured value becomes a
        verdict.
        """
        if self.fetches_attempted <= 0:
            return None
        useful = self.documents_parsed if self.documents_parsed else 0
        return useful / self.fetches_attempted

    @property
    def is_productive(self) -> bool:
        """Whether this host has produced anything the platform kept."""
        return (self.facts_extracted + self.indicators_extracted) > 0


@dataclass(frozen=True)
class Candidate:
    """One URL the crawler could read next, and why."""

    url: str
    origin: DiscoveryOrigin
    priority: int
    rationale: str
    cve: str = ""
    host: str = field(default="")

    def __post_init__(self) -> None:
        if not self.host:
            object.__setattr__(self, "host", (urlparse(self.url).hostname or "").lower())


def should_demote(stats: SourceStats, *, now: datetime | None = None) -> tuple[bool, str]:
    """Whether to stop spending budget on ``stats.host``, and why.

    Returns the reason alongside the verdict because a demotion with no
    reason cannot be reviewed, and this decision is made without a human.
    """
    if stats.operator_blocked:
        return True, "an operator blocked this host"

    if stats.fetches_attempted < MIN_FETCHES_BEFORE_DEMOTION:
        return False, ""

    ratio = stats.yield_ratio
    if ratio is None:
        return False, ""

    if stats.is_productive:
        # A host that has produced real findings keeps its place even if most
        # of its pages are not parseable. A vendor whose advisories are
        # valuable but whose site is mostly marketing is still worth reading.
        return False, ""

    if ratio < MIN_YIELD_RATIO:
        return True, (
            f"{stats.documents_parsed} useful document(s) from {stats.fetches_attempted} fetches "
            f"({ratio:.3f} < {MIN_YIELD_RATIO}), and nothing it produced was kept"
        )
    return False, ""


def is_due_for_review(stats: SourceStats, *, now: datetime | None = None) -> bool:
    """Whether a demoted host has waited long enough to be tried again."""
    if stats.demoted_at is None:
        return False
    moment = now or datetime.now(UTC)
    return (moment - stats.demoted_at) >= timedelta(days=DEMOTION_REVIEW_DAYS)


def readable(url: str) -> bool:
    """Whether the extractors could do anything with this URL at all.

    A binary is not refused because of where it lives; it is skipped because
    there is no parser that turns a PNG into a vulnerability fact, so the
    fetch would spend budget on a guaranteed zero.
    """
    path = (urlparse(url).path or "").lower()
    return not path.endswith(_UNREADABLE_SUFFIXES)


def candidates_from_references(
    references: list[tuple[str, str, tuple[str, ...]]],
    *,
    cve: str,
) -> list[Candidate]:
    """The seed: a CVE's own reference list, highest priority.

    ``references`` is ``(url, source, tags)``. Exploit-tagged references are
    raised above the rest because whether working exploit code exists is the
    single fact that most changes how a vulnerability is prioritised, and it
    is the one a CVE record states least reliably.
    """
    out: list[Candidate] = []
    for url, source, tags in references:
        if not readable(url):
            continue
        lowered = {tag.lower() for tag in tags}
        exploit = bool(lowered & {"exploit", "poc", "proof-of-concept"})
        out.append(
            Candidate(
                url=url,
                origin="reference",
                priority=_PRIORITY_REFERENCE - (5 if exploit else 0),
                cve=cve,
                rationale=(f"{cve} names this reference" + (f" and {source} tagged it as exploit material" if exploit else "")),
            )
        )
    return out


def candidates_from_links(
    links: list[str],
    *,
    from_url: str,
    stats: dict[str, SourceStats],
    same_host_only: bool = False,
) -> list[Candidate]:
    """Links off a page that was itself worth reading.

    Ordered by what the destination host has produced before, so an expansion
    prefers hosts already earning their fetches. A host with no history is
    ordered after proven ones and before demoted ones -- it is a question, not
    an answer, and the crawler finds out by trying it once.
    """
    origin_host = (urlparse(from_url).hostname or "").lower()
    out: list[Candidate] = []

    for url in links:
        if not readable(url):
            continue
        host = (urlparse(url).hostname or "").lower()
        if not host or (same_host_only and host != origin_host):
            continue

        known = stats.get(host)
        if known is not None and (known.operator_blocked or known.demoted_at is not None):
            continue

        if known is None:
            bump, why = 0, "a host the crawler has not read before"
        elif known.is_productive:
            bump, why = -20, f"{host} has produced {known.facts_extracted} fact(s) before"
        else:
            bump, why = 10, f"{host} has been read {known.fetches_attempted} time(s) with nothing kept yet"

        out.append(
            Candidate(
                url=url,
                origin="link",
                priority=_PRIORITY_LINK + bump,
                rationale=f"linked from {origin_host}; {why}",
                host=host,
            )
        )
    return out


def candidates_from_feeds(feed_urls: list[str], *, from_url: str) -> list[Candidate]:
    """Feeds a page advertised in its own markup.

    This is the highest-value discovery the crawler makes: a vendor's advisory
    feed is a standing source of new vulnerabilities that nobody had to find
    or configure, and it was announced by the publisher rather than guessed.
    """
    origin_host = (urlparse(from_url).hostname or "").lower()
    return [
        Candidate(
            url=url,
            origin="feed",
            priority=_PRIORITY_FEED,
            rationale=f"{origin_host} advertises this as its own feed",
        )
        for url in feed_urls
        if readable(url)
    ]


def plan(
    candidates: list[Candidate],
    *,
    stats: dict[str, SourceStats],
    already_seen: set[str],
    max_candidates: int,
    max_per_host: int = 5,
) -> list[Candidate]:
    """Order and bound the frontier.

    Three bounds, each for a failure that happens without it:

    * ``already_seen`` stops a cycle, which reference graphs are full of.
    * ``max_per_host`` stops one chatty publisher consuming the whole budget,
      which is a fairness property as much as a politeness one.
    * ``max_candidates`` bounds the pass so the loop that calls this
      terminates on a stated criterion rather than on exhaustion.
    """
    chosen: list[Candidate] = []
    per_host: dict[str, int] = {}
    seen_urls = set(already_seen)

    for candidate in sorted(candidates, key=lambda c: (c.priority, c.url)):
        if candidate.url in seen_urls:
            continue
        host = candidate.host
        known = stats.get(host)
        if known is not None and (known.operator_blocked or known.demoted_at is not None):
            continue
        if per_host.get(host, 0) >= max_per_host:
            continue

        chosen.append(candidate)
        seen_urls.add(candidate.url)
        per_host[host] = per_host.get(host, 0) + 1
        if len(chosen) >= max_candidates:
            break

    return chosen


__all__ = [
    "DEMOTION_REVIEW_DAYS",
    "MIN_FETCHES_BEFORE_DEMOTION",
    "MIN_YIELD_RATIO",
    "Candidate",
    "SourceStats",
    "candidates_from_feeds",
    "candidates_from_links",
    "candidates_from_references",
    "is_due_for_review",
    "plan",
    "readable",
    "should_demote",
]
