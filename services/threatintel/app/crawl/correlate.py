"""Join what several documents said into one account, and say what is missing.

A CVE read from four sources produces four partial pictures. Correlation is
the step that makes them one, and the whole value of it rests on a rule that
is easy to break by accident: **a correlated view must say which document
supports each claim, and must say when nothing does.**

The honest-null discipline, concretely
---------------------------------------
Every field here has three states, not two. A CVSS score is a number, or it
is absent because no document carried one, or it is absent because the
crawler has not read the sources that would carry it yet. The first two are
distinguishable in the data; the third is the reason
:class:`CorrelatedView.coverage` exists. A consumer that cannot tell "nobody
publishes a score for this" from "we have not looked" will present the second
as the first, which is the defect this project cares most about.

What is deliberately not computed
----------------------------------
There is no single risk number. A score blending CVSS, EPSS and exploit
maturity would look measured while being a weighting somebody chose, and
every consumer would then inherit that choice invisibly. The inputs are
carried with their provenance and the priority machinery that already exists
(`services/api/app/services/alert_priority.py`) decides. Where this module
does rank, it ranks on exactly one counted thing at a time and says which.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TypedDict

from app.crawl.extract.vulns import ExploitSignal, Reference, VulnerabilityFact

#: Field names a consumer may ask the coverage of.
_TRACKED_FIELDS = ("cvss_score", "epss", "description", "affected", "exploit")


@dataclass(frozen=True)
class Claim:
    """One field, its value, and the documents that support it."""

    field: str
    value: object
    sources: tuple[str, ...]

    @property
    def supported(self) -> bool:
        return self.value is not None and bool(self.sources)


@dataclass
class CorrelatedView:
    """One vulnerability, as assembled from everything read about it."""

    cve: str
    claims: dict[str, Claim] = field(default_factory=dict)
    exploit_signals: list[ExploitSignal] = field(default_factory=list)
    references: list[Reference] = field(default_factory=list)
    sources_read: tuple[str, ...] = ()
    #: Fields with no supporting document, named rather than left to a reader
    #: to infer from an absent key.
    not_computed: tuple[str, ...] = ()

    def value(self, name: str) -> object:
        claim = self.claims.get(name)
        return claim.value if claim is not None else None

    @property
    def exploit_maturity(self) -> str:
        ranked = {s.kind for s in self.exploit_signals}
        for level in ("ransomware", "exploited_in_wild", "weaponised", "public_poc"):
            if level in ranked:
                return level
        return "not_observed"

    @property
    def coverage(self) -> dict[str, bool]:
        """Which tracked fields any document actually supported."""
        return {name: name not in self.not_computed for name in _TRACKED_FIELDS}

    def to_dict(self) -> dict[str, object]:
        return {
            "cve": self.cve,
            "claims": {name: {"value": claim.value, "sources": list(claim.sources)} for name, claim in self.claims.items()},
            "exploit_maturity": self.exploit_maturity,
            "exploit_signals": [
                {"kind": s.kind, "source": s.source, "url": s.url, "observed_at": s.observed_at} for s in self.exploit_signals
            ],
            "references": [{"url": r.url, "source": r.source, "tags": list(r.tags)} for r in self.references],
            "sources_read": list(self.sources_read),
            "not_computed": list(self.not_computed),
            "coverage": self.coverage,
        }


def correlate(facts: list[VulnerabilityFact]) -> CorrelatedView | None:
    """Assemble one view from every fact about a single CVE.

    Facts about different CVEs are a programming error rather than a data
    condition, so this refuses them loudly instead of silently correlating
    two vulnerabilities into one.
    """
    if not facts:
        return None
    cves = {fact.cve.upper() for fact in facts}
    if len(cves) != 1:
        raise ValueError(f"correlate() takes facts about one CVE, got {sorted(cves)}")

    cve = cves.pop()
    view = CorrelatedView(cve=cve)
    view.sources_read = tuple(dict.fromkeys(fact.source for fact in facts if fact.source))

    view.claims["cvss_score"] = _first(facts, "cvss_score")
    view.claims["epss"] = _latest_epss(facts)
    view.claims["description"] = _first(facts, "description", blank_is_absent=True)
    view.claims["affected"] = _union(facts, "affected")

    signals: list[ExploitSignal] = []
    seen_signals: set[tuple[str, str, str]] = set()
    for fact in facts:
        for signal in fact.exploit_signals:
            key = (signal.kind, signal.source, signal.url)
            if key not in seen_signals:
                seen_signals.add(key)
                signals.append(signal)
    view.exploit_signals = signals
    view.claims["exploit"] = Claim(
        field="exploit",
        value=view.exploit_maturity if signals else None,
        sources=tuple(dict.fromkeys(s.source for s in signals)),
    )

    references: list[Reference] = []
    seen_urls: set[str] = set()
    for fact in facts:
        for reference in fact.references:
            if reference.url and reference.url not in seen_urls:
                seen_urls.add(reference.url)
                references.append(reference)
    view.references = references

    view.not_computed = tuple(name for name in _TRACKED_FIELDS if not view.claims[name].supported)
    return view


class EnrichmentPayload(TypedDict):
    """The shape fusion's threat-intel factor reads.

    Declared rather than left as ``dict[str, object]`` because the consumer
    is in another service that cannot import this module, so the only thing
    holding the two together is this declaration and the test that drives
    fusion's real scorer against it.
    """

    hit: bool
    cve: str
    exploit_maturity: str
    epss: float | None
    cvss_score: float | None
    sources: list[str]
    reference_count: int
    not_computed: list[str]


def enrichment_payload(view: CorrelatedView) -> EnrichmentPayload:
    """The shape fusion's threat-intel factor reads.

    `_ti_contribution` in `services/fusion/app/services/confidence.py` counts
    a source as a hit when its entry is a dict carrying a truthy ``hit``. A
    payload that does not match that shape ingests and never moves a verdict,
    which is the exists-but-unwired defect this project keeps finding -- so
    the shape is produced here, next to the thing that knows the data, and a
    test drives the real scorer rather than asserting on this dict.

    ``hit`` is true only when a document actually said something. A CVE the
    crawler has merely heard of is not a threat-intel hit.
    """
    supported = [name for name in _TRACKED_FIELDS if name not in view.not_computed]
    epss = view.value("epss")
    cvss = view.value("cvss_score")
    return EnrichmentPayload(
        **{
            "hit": bool(supported),
            "cve": view.cve,
            "exploit_maturity": view.exploit_maturity,
            "epss": epss if isinstance(epss, float) else None,
            "cvss_score": cvss if isinstance(cvss, float) else None,
            "sources": list(view.sources_read),
            "reference_count": len(view.references),
            "not_computed": list(view.not_computed),
        }
    )


def _first(facts: list[VulnerabilityFact], name: str, *, blank_is_absent: bool = False) -> Claim:
    """The first document that carried a value, and which one it was.

    First rather than best: the crawler reads a CVE record before the blog
    posts about it, so document order already encodes authority, and picking
    a winner by value would mean this module deciding which publisher to
    believe.
    """
    for fact in facts:
        value = getattr(fact, name, None)
        if value is None or (blank_is_absent and value == ""):
            continue
        return Claim(field=name, value=value, sources=(fact.source,))
    return Claim(field=name, value=None, sources=())


def _latest_epss(facts: list[VulnerabilityFact]) -> Claim:
    """EPSS is republished daily, so the newest reading wins rather than the first."""
    carrying = [fact for fact in facts if fact.epss is not None]
    if not carrying:
        return Claim(field="epss", value=None, sources=())
    chosen = max(carrying, key=lambda fact: fact.modified or fact.published or "")
    return Claim(field="epss", value=chosen.epss, sources=(chosen.source,))


def _union(facts: list[VulnerabilityFact], name: str) -> Claim:
    values: list[str] = []
    sources: list[str] = []
    for fact in facts:
        items = getattr(fact, name, None) or []
        if items:
            sources.append(fact.source)
        for item in items:
            if item not in values:
                values.append(item)
    return Claim(field=name, value=values or None, sources=tuple(dict.fromkeys(sources)))


__all__ = ["Claim", "CorrelatedView", "EnrichmentPayload", "correlate", "enrichment_payload"]
