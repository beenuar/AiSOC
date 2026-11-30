"""Structured vulnerability records, parsed into one shape.

The crawler meets the same vulnerability described four different ways: an
NVD record, an OSV record, a GitHub advisory, a CSAF document from a vendor.
Each carries a different subset of what matters, and the value of reading all
of them is that the union is better than any one. So they are parsed into a
single :class:`VulnerabilityFact` and merged on the CVE.

Three fields here are ones the product already has a column for and has never
written:

* ``epss`` -- ``asset_vulnerabilities.epss_score`` has existed since migration
  013 and nothing has ever populated it. EPSS is published as a CSV, not an
  API, which is why it is parsed here rather than fetched by a client.
* ``exploit`` -- the entire weaponisation model today is one boolean,
  ``is_exploited``, which only CISA KEV ever sets. :class:`ExploitSignal`
  records what was actually observed and where, so "a proof of concept exists
  on GitHub" and "ransomware crews are using it" stop being the same fact.
* ``references`` -- every one of these formats publishes them, and the only
  client in the tree that extracts them (OpenCTI) has no reader. They are the
  crawler's seed set: the reference list on a CVE is how the next fetch is
  chosen, which is what makes the whole thing seedless.

Nothing here infers. A field the document does not carry is ``None``, never a
default that would read as a measurement.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from typing import Any

#: Reference tags that mean a working exploit, as used by NVD and OSV.
_EXPLOIT_TAGS = frozenset({"exploit", "poc", "proof-of-concept"})

#: Host fragments that indicate exploit code rather than an advisory. Used
#: only to classify a reference already present in the record -- never to go
#: looking for one.
_EXPLOIT_HOSTS = (
    "exploit-db.com",
    "packetstormsecurity",
    "0day.today",
    "metasploit",
    "rapid7.com/db/modules",
    "github.com/projectdiscovery/nuclei-templates",
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


@dataclass(frozen=True)
class Reference:
    """A link a vulnerability record points at, and what the publisher called it."""

    url: str
    source: str = ""
    tags: tuple[str, ...] = ()

    @property
    def looks_like_exploit(self) -> bool:
        if any(tag.lower() in _EXPLOIT_TAGS for tag in self.tags):
            return True
        lowered = self.url.lower()
        return any(fragment in lowered for fragment in _EXPLOIT_HOSTS)


@dataclass(frozen=True)
class ExploitSignal:
    """One observation about exploitation, with its provenance.

    Deliberately not a score. A score computed from signals of unknown
    quality is a number that looks measured and is not; the signals are kept
    separate and whatever consumes them decides.
    """

    #: One of: public_poc, exploited_in_wild, ransomware, weaponised, none_observed
    kind: str
    source: str
    url: str = ""
    observed_at: str = ""


@dataclass
class VulnerabilityFact:
    """What one document said about one vulnerability."""

    cve: str
    source: str
    title: str = ""
    description: str = ""
    published: str = ""
    modified: str = ""
    cvss_score: float | None = None
    cvss_vector: str = ""
    severity: str = ""
    epss: float | None = None
    epss_percentile: float | None = None
    #: CPE-ish or ecosystem/package strings, verbatim from the document.
    affected: list[str] = field(default_factory=list)
    references: list[Reference] = field(default_factory=list)
    exploit_signals: list[ExploitSignal] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)

    def merge(self, other: VulnerabilityFact) -> None:
        """Absorb ``other``, preferring values that exist over values that do not.

        A later document never blanks a field an earlier one filled: the
        union is the point. Scalars already set are kept, because the first
        writer is the more authoritative source in the order the crawler
        reads (the CVE record before a blog post about it).
        """
        for name in ("title", "description", "published", "modified", "cvss_vector", "severity"):
            if not getattr(self, name) and getattr(other, name):
                setattr(self, name, getattr(other, name))
        for name in ("cvss_score", "epss", "epss_percentile"):
            if getattr(self, name) is None and getattr(other, name) is not None:
                setattr(self, name, getattr(other, name))

        known = {reference.url for reference in self.references}
        self.references.extend(r for r in other.references if r.url and r.url not in known)

        seen = {(s.kind, s.source, s.url) for s in self.exploit_signals}
        self.exploit_signals.extend(s for s in other.exploit_signals if (s.kind, s.source, s.url) not in seen)

        self.affected = _dedupe(self.affected + other.affected)
        self.cwe = _dedupe(self.cwe + other.cwe)

    @property
    def exploit_maturity(self) -> str:
        """The strongest observed signal, or ``not_observed``.

        ``not_observed`` is not ``none``: the crawler having seen no evidence
        of exploitation is a statement about our reading, not about the
        world, and a consumer must be able to tell those apart.
        """
        kinds = {signal.kind for signal in self.exploit_signals}
        for level in ("ransomware", "exploited_in_wild", "weaponised", "public_poc"):
            if level in kinds:
                return level
        return "not_observed"


def parse_nvd(payload: dict[str, Any]) -> list[VulnerabilityFact]:
    """NVD 2.0 ``/rest/json/cves/2.0`` response."""
    facts: list[VulnerabilityFact] = []
    for wrapper in payload.get("vulnerabilities") or []:
        cve = (wrapper or {}).get("cve") or {}
        identifier = str(cve.get("id") or "").upper()
        if not _CVE_RE.fullmatch(identifier):
            continue

        fact = VulnerabilityFact(cve=identifier, source="nvd")
        fact.published = str(cve.get("published") or "")
        fact.modified = str(cve.get("lastModified") or "")
        fact.description = _english(cve.get("descriptions"))

        score, vector, severity = _nvd_metric(cve.get("metrics") or {})
        fact.cvss_score, fact.cvss_vector, fact.severity = score, vector, severity

        for weakness in cve.get("weaknesses") or []:
            for entry in (weakness or {}).get("description") or []:
                value = str((entry or {}).get("value") or "")
                if value.upper().startswith("CWE-"):
                    fact.cwe.append(value.upper())

        for reference in cve.get("references") or []:
            url = str((reference or {}).get("url") or "")
            if not url:
                continue
            tags = tuple(str(t) for t in ((reference or {}).get("tags") or []))
            fact.references.append(Reference(url=url, source=str((reference or {}).get("source") or ""), tags=tags))

        fact.affected = _dedupe(_nvd_affected(cve.get("configurations") or []))
        fact.exploit_signals = _signals_from_references(fact.references, source="nvd")
        facts.append(fact)
    return facts


def parse_osv(payload: dict[str, Any]) -> VulnerabilityFact | None:
    """One OSV record (``https://api.osv.dev/v1/vulns/<id>``)."""
    aliases = [str(a).upper() for a in (payload.get("aliases") or [])]
    identifier = str(payload.get("id") or "").upper()
    cve = next((a for a in [identifier, *aliases] if _CVE_RE.fullmatch(a)), "")
    if not cve:
        return None

    fact = VulnerabilityFact(cve=cve, source="osv")
    fact.title = str(payload.get("summary") or "")
    fact.description = str(payload.get("details") or "")
    fact.published = str(payload.get("published") or "")
    fact.modified = str(payload.get("modified") or "")

    for affected in payload.get("affected") or []:
        package = (affected or {}).get("package") or {}
        name = str(package.get("name") or "")
        ecosystem = str(package.get("ecosystem") or "")
        if name:
            fact.affected.append(f"{ecosystem}/{name}" if ecosystem else name)

    for severity in payload.get("severity") or []:
        vector = str((severity or {}).get("score") or "")
        if vector.startswith("CVSS:"):
            fact.cvss_vector = vector

    for reference in payload.get("references") or []:
        url = str((reference or {}).get("url") or "")
        if url:
            kind = str((reference or {}).get("type") or "")
            fact.references.append(Reference(url=url, source="osv", tags=(kind.lower(),) if kind else ()))

    fact.exploit_signals = _signals_from_references(fact.references, source="osv")
    return fact


def parse_github_advisory(payload: dict[str, Any]) -> VulnerabilityFact | None:
    """One GitHub Security Advisory (REST ``/advisories/<ghsa>``)."""
    cve = str(payload.get("cve_id") or "").upper()
    if not _CVE_RE.fullmatch(cve):
        return None

    fact = VulnerabilityFact(cve=cve, source="github")
    fact.title = str(payload.get("summary") or "")
    fact.description = str(payload.get("description") or "")
    fact.published = str(payload.get("published_at") or "")
    fact.modified = str(payload.get("updated_at") or "")
    fact.severity = str(payload.get("severity") or "").lower()

    cvss = payload.get("cvss") or {}
    score = cvss.get("score")
    if isinstance(score, int | float):
        fact.cvss_score = float(score)
    fact.cvss_vector = str(cvss.get("vector_string") or "")

    for cwe in payload.get("cwes") or []:
        identifier = str((cwe or {}).get("cwe_id") or "")
        if identifier:
            fact.cwe.append(identifier.upper())

    for vulnerable in payload.get("vulnerabilities") or []:
        package = (vulnerable or {}).get("package") or {}
        name = str(package.get("name") or "")
        ecosystem = str(package.get("ecosystem") or "")
        if name:
            fact.affected.append(f"{ecosystem}/{name}" if ecosystem else name)

    ghsa = str(payload.get("ghsa_id") or "")
    if ghsa:
        fact.references.append(Reference(url=f"https://github.com/advisories/{ghsa}", source="github"))
    for reference in payload.get("references") or []:
        url = reference if isinstance(reference, str) else str((reference or {}).get("url") or "")
        if url:
            fact.references.append(Reference(url=url, source="github"))

    fact.exploit_signals = _signals_from_references(fact.references, source="github")
    return fact


def parse_csaf(payload: dict[str, Any]) -> list[VulnerabilityFact]:
    """A CSAF 2.0 vendor advisory, which may describe several CVEs."""
    document = payload.get("document") or {}
    publisher = str(((document.get("publisher") or {}).get("name")) or "csaf")
    facts: list[VulnerabilityFact] = []

    for vulnerability in payload.get("vulnerabilities") or []:
        cve = str((vulnerability or {}).get("cve") or "").upper()
        if not _CVE_RE.fullmatch(cve):
            continue
        fact = VulnerabilityFact(cve=cve, source=f"csaf:{publisher}")
        fact.title = str((vulnerability or {}).get("title") or document.get("title") or "")

        for note in (vulnerability or {}).get("notes") or []:
            if str((note or {}).get("category") or "") in ("description", "summary", "general"):
                fact.description = str((note or {}).get("text") or "")
                break

        for score in (vulnerability or {}).get("scores") or []:
            cvss = (score or {}).get("cvss_v3") or (score or {}).get("cvss_v4") or {}
            base = cvss.get("baseScore")
            if isinstance(base, int | float) and fact.cvss_score is None:
                fact.cvss_score = float(base)
            vector = str(cvss.get("vectorString") or "")
            if vector and not fact.cvss_vector:
                fact.cvss_vector = vector
            severity = str(cvss.get("baseSeverity") or "")
            if severity and not fact.severity:
                fact.severity = severity.lower()

        for reference in ((vulnerability or {}).get("references") or []) + (document.get("references") or []):
            url = str((reference or {}).get("url") or "")
            if url:
                fact.references.append(Reference(url=url, source=publisher))

        product_status = (vulnerability or {}).get("product_status") or {}
        for product in product_status.get("known_affected") or []:
            fact.affected.append(str(product))

        # CSAF states exploitation in prose flags rather than a reference tag.
        for threat in (vulnerability or {}).get("threats") or []:
            details = str((threat or {}).get("details") or "").lower()
            if "exploit" in details:
                fact.exploit_signals.append(
                    ExploitSignal(kind="exploited_in_wild", source=f"csaf:{publisher}", observed_at=str((threat or {}).get("date") or ""))
                )

        fact.exploit_signals.extend(_signals_from_references(fact.references, source=f"csaf:{publisher}"))
        facts.append(fact)
    return facts


def parse_epss(body: str) -> dict[str, tuple[float, float]]:
    """The EPSS daily CSV, as ``{CVE: (score, percentile)}``.

    FIRST publishes a comment line before the header, so the reader skips
    leading ``#`` lines rather than assuming row zero is the header. A row
    whose numbers do not parse is skipped rather than defaulted: an EPSS of
    0.0 is a real and common value, so coercing a malformed row to zero would
    manufacture a measurement.
    """
    out: dict[str, tuple[float, float]] = {}
    lines = [line for line in body.splitlines() if line and not line.lstrip().startswith("#")]
    if not lines:
        return out

    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        cve = str(row.get("cve") or "").strip().upper()
        if not _CVE_RE.fullmatch(cve):
            continue
        try:
            score = float(str(row.get("epss")).strip())
            percentile = float(str(row.get("percentile")).strip())
        except (TypeError, ValueError):
            continue
        if not (0.0 <= score <= 1.0):
            continue
        out[cve] = (score, percentile)
    return out


def merge_facts(facts: list[VulnerabilityFact]) -> dict[str, VulnerabilityFact]:
    """Collapse facts onto their CVE, preserving every reference and signal."""
    merged: dict[str, VulnerabilityFact] = {}
    for fact in facts:
        existing = merged.get(fact.cve)
        if existing is None:
            merged[fact.cve] = fact
        else:
            existing.merge(fact)
    return merged


# ── internals ───────────────────────────────────────────────────────────────


def _signals_from_references(references: list[Reference], *, source: str) -> list[ExploitSignal]:
    return [ExploitSignal(kind="public_poc", source=source, url=reference.url) for reference in references if reference.looks_like_exploit]


def _english(descriptions: Any) -> str:
    for entry in descriptions or []:
        if str((entry or {}).get("lang") or "").lower().startswith("en"):
            return str((entry or {}).get("value") or "")
    return ""


def _nvd_metric(metrics: dict[str, Any]) -> tuple[float | None, str, str]:
    """The best available CVSS metric, newest version first."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key) or []:
            data = (entry or {}).get("cvssData") or {}
            score = data.get("baseScore")
            if isinstance(score, int | float):
                severity = str(data.get("baseSeverity") or (entry or {}).get("baseSeverity") or "")
                return float(score), str(data.get("vectorString") or ""), severity.lower()
    return None, "", ""


def _nvd_affected(configurations: list[Any]) -> list[str]:
    out: list[str] = []
    for configuration in configurations or []:
        for node in (configuration or {}).get("nodes") or []:
            for match in (node or {}).get("cpeMatch") or []:
                criteria = str((match or {}).get("criteria") or "")
                if criteria:
                    out.append(criteria)
    return out


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


__all__ = [
    "ExploitSignal",
    "Reference",
    "VulnerabilityFact",
    "merge_facts",
    "parse_csaf",
    "parse_epss",
    "parse_github_advisory",
    "parse_nvd",
    "parse_osv",
]
