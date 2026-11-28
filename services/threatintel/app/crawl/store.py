"""Persist what the crawler learned, and give three dead columns a writer.

Three things in this product have had a place to live and nothing to put in
it, for as long as the tables have existed:

* ``asset_vulnerabilities.epss_score`` -- declared in migration 013, written
  by no code path in the tree. A tenant could only ever get a value into it
  by hand-POSTing one.
* ``asset_vulnerabilities.is_exploited`` -- the entire weaponisation model,
  one boolean, set only when a CISA KEV entry happened to match. Every
  connector that produces findings hardcodes it false.
* reference lists -- every vulnerability format publishes them, and the one
  client that extracted them had no reader at all.

This module writes them, and it is deliberately the only place that does, so
there is one answer to "where did this EPSS come from" rather than several.

The promotion rule, and what it refuses to do
----------------------------------------------
Intelligence is written to ``vulnerability_intel`` for every CVE the crawler
reads about. It is promoted onto a tenant's ``asset_vulnerabilities`` rows
**only where that tenant already has a finding for that CVE**. The crawler
learning that CVE-2026-1 is exploited is not evidence that this tenant is
exposed to it, and writing an exposure row from intelligence alone would
manufacture one. That is the same line `retro_hunt/kev_exposure.py` draws,
and for the same reason.

``is_exploited`` is set from an exploitation signal, never from the mere
existence of a proof of concept: those are different claims, and collapsing
them is how "somebody published a PoC" becomes "you are under attack".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import structlog

from app.crawl.extract.vulns import VulnerabilityFact

logger = structlog.get_logger(__name__)

#: Signals that mean the vulnerability is being used, as opposed to merely
#: being exploitable. Only these set `is_exploited`.
_IN_THE_WILD = frozenset({"exploited_in_wild", "ransomware"})


@dataclass(frozen=True)
class PersistResult:
    """What one persist pass actually changed. Counted, never estimated."""

    facts_written: int = 0
    signals_written: int = 0
    references_written: int = 0
    #: Rows on `asset_vulnerabilities` that gained an EPSS they did not have.
    epss_promoted: int = 0
    #: Rows flipped to `is_exploited` by an in-the-wild signal.
    exploitation_promoted: int = 0
    #: CVEs the crawler learned about that this tenant has no finding for.
    #: Reported rather than dropped silently: it is the honest answer to
    #: "why did my asset rows not change".
    not_applicable: int = 0

    def merged_with(self, other: PersistResult) -> PersistResult:
        return PersistResult(
            facts_written=self.facts_written + other.facts_written,
            signals_written=self.signals_written + other.signals_written,
            references_written=self.references_written + other.references_written,
            epss_promoted=self.epss_promoted + other.epss_promoted,
            exploitation_promoted=self.exploitation_promoted + other.exploitation_promoted,
            not_applicable=self.not_applicable + other.not_applicable,
        )


UPSERT_FACT = """
    INSERT INTO vulnerability_intel (
        tenant_id, cve_id, title, description, published_at, modified_at,
        cvss_score, cvss_vector, severity, epss_score, epss_percentile,
        exploit_maturity, cwe, affected, sources, first_seen, last_seen
    ) VALUES (
        CAST(:tenant_id AS uuid), :cve_id, :title, :description,
        CAST(NULLIF(:published_at, '') AS timestamptz),
        CAST(NULLIF(:modified_at, '') AS timestamptz),
        :cvss_score, :cvss_vector, :severity, :epss_score, :epss_percentile,
        :exploit_maturity, CAST(:cwe AS text[]), CAST(:affected AS text[]),
        CAST(:sources AS text[]), now(), now()
    )
    ON CONFLICT (tenant_id, cve_id) DO UPDATE SET
        -- COALESCE keeps what is already known: a later document that omits
        -- a field must not blank one an earlier document supplied. The union
        -- across formats is the whole reason several are read.
        title            = COALESCE(NULLIF(EXCLUDED.title, ''), vulnerability_intel.title),
        description      = COALESCE(NULLIF(EXCLUDED.description, ''), vulnerability_intel.description),
        published_at     = COALESCE(vulnerability_intel.published_at, EXCLUDED.published_at),
        modified_at      = COALESCE(EXCLUDED.modified_at, vulnerability_intel.modified_at),
        cvss_score       = COALESCE(vulnerability_intel.cvss_score, EXCLUDED.cvss_score),
        cvss_vector      = COALESCE(NULLIF(vulnerability_intel.cvss_vector, ''), EXCLUDED.cvss_vector),
        severity         = COALESCE(NULLIF(vulnerability_intel.severity, ''), EXCLUDED.severity),
        -- EPSS is the exception: it is published daily and the newest value
        -- is the right one, so a fresh reading replaces an older one.
        epss_score       = COALESCE(EXCLUDED.epss_score, vulnerability_intel.epss_score),
        epss_percentile  = COALESCE(EXCLUDED.epss_percentile, vulnerability_intel.epss_percentile),
        -- Maturity only ever strengthens from a single pass. A document that
        -- does not mention exploitation is not evidence that exploitation
        -- stopped.
        exploit_maturity = CASE
            WHEN _maturity_rank(EXCLUDED.exploit_maturity) > _maturity_rank(vulnerability_intel.exploit_maturity)
            THEN EXCLUDED.exploit_maturity ELSE vulnerability_intel.exploit_maturity END,
        cwe              = ARRAY(SELECT DISTINCT unnest(vulnerability_intel.cwe || EXCLUDED.cwe)),
        affected         = ARRAY(SELECT DISTINCT unnest(vulnerability_intel.affected || EXCLUDED.affected)),
        sources          = ARRAY(SELECT DISTINCT unnest(vulnerability_intel.sources || EXCLUDED.sources)),
        last_seen        = now()
"""

INSERT_SIGNAL = """
    INSERT INTO vulnerability_exploit_signals (tenant_id, cve_id, kind, source, url, observed_at)
    VALUES (CAST(:tenant_id AS uuid), :cve_id, :kind, :source, :url,
            CAST(NULLIF(:observed_at, '') AS timestamptz))
    ON CONFLICT (tenant_id, cve_id, kind, source, url) DO NOTHING
"""

INSERT_REFERENCE = """
    INSERT INTO intel_references (tenant_id, cve_id, url, source, tags)
    VALUES (CAST(:tenant_id AS uuid), :cve_id, :url, :source, CAST(:tags AS text[]))
    ON CONFLICT (tenant_id, cve_id, url) DO NOTHING
"""

#: Promote EPSS onto findings this tenant already has. The `IS DISTINCT FROM`
#: means a re-run that changes nothing reports zero rather than counting every
#: row again, so the figure is the change and not the size of the table.
PROMOTE_EPSS = """
    UPDATE asset_vulnerabilities av
       SET epss_score = vi.epss_score
      FROM vulnerability_intel vi
     WHERE vi.tenant_id = av.tenant_id
       AND vi.tenant_id = CAST(:tenant_id AS uuid)
       AND lower(av.cve_id) = lower(vi.cve_id)
       AND vi.epss_score IS NOT NULL
       AND av.epss_score IS DISTINCT FROM vi.epss_score
"""

#: Only an in-the-wild signal flips this. A public proof of concept means the
#: vulnerability is exploitable, which is not the same claim as "it is being
#: exploited", and the column is read by the alert-priority multiplier.
PROMOTE_EXPLOITATION = """
    UPDATE asset_vulnerabilities av
       SET is_exploited = true
      FROM vulnerability_intel vi
     WHERE vi.tenant_id = av.tenant_id
       AND vi.tenant_id = CAST(:tenant_id AS uuid)
       AND lower(av.cve_id) = lower(vi.cve_id)
       AND vi.exploit_maturity IN ('exploited_in_wild', 'ransomware')
       AND av.is_exploited = false
"""

COUNT_NOT_APPLICABLE = """
    SELECT count(*) FROM vulnerability_intel vi
     WHERE vi.tenant_id = CAST(:tenant_id AS uuid)
       AND vi.cve_id = ANY(CAST(:cves AS text[]))
       AND NOT EXISTS (
             SELECT 1 FROM asset_vulnerabilities av
              WHERE av.tenant_id = vi.tenant_id
                AND lower(av.cve_id) = lower(vi.cve_id)
           )
"""

#: Ranks maturity so an upsert can refuse to weaken it. Defined as a function
#: rather than a CASE repeated in two places, because the two drifting apart
#: would let a weaker document silently downgrade a stronger finding.
MATURITY_RANK_FN = """
    CREATE OR REPLACE FUNCTION _maturity_rank(level TEXT) RETURNS INT AS $$
        SELECT CASE level
            WHEN 'ransomware' THEN 4
            WHEN 'exploited_in_wild' THEN 3
            WHEN 'weaponised' THEN 2
            WHEN 'public_poc' THEN 1
            ELSE 0
        END
    $$ LANGUAGE SQL IMMUTABLE
"""


def fact_params(fact: VulnerabilityFact, tenant_id: str) -> dict[str, Any]:
    """Bind one fact for :data:`UPSERT_FACT`.

    Values are bound as parameters rather than interpolated, including the
    arrays: this data came off the open internet and a publisher controls
    every string in it.
    """
    return {
        "tenant_id": tenant_id,
        "cve_id": fact.cve.upper(),
        "title": fact.title[:500],
        "description": fact.description[:8000],
        "published_at": fact.published,
        "modified_at": fact.modified,
        "cvss_score": fact.cvss_score,
        "cvss_vector": fact.cvss_vector[:200],
        "severity": fact.severity[:32],
        "epss_score": fact.epss,
        "epss_percentile": fact.epss_percentile,
        "exploit_maturity": fact.exploit_maturity,
        "cwe": _pg_array(fact.cwe),
        "affected": _pg_array(fact.affected[:200]),
        "sources": _pg_array([fact.source]),
    }


def signal_params(fact: VulnerabilityFact, tenant_id: str) -> list[dict[str, Any]]:
    return [
        {
            "tenant_id": tenant_id,
            "cve_id": fact.cve.upper(),
            "kind": signal.kind,
            "source": signal.source[:200],
            "url": signal.url[:2048],
            "observed_at": signal.observed_at,
        }
        for signal in fact.exploit_signals
        if signal.kind in ("public_poc", "weaponised", "exploited_in_wild", "ransomware")
    ]


def reference_params(fact: VulnerabilityFact, tenant_id: str) -> list[dict[str, Any]]:
    return [
        {
            "tenant_id": tenant_id,
            "cve_id": fact.cve.upper(),
            "url": reference.url[:2048],
            "source": reference.source[:200],
            "tags": _pg_array(list(reference.tags)),
        }
        for reference in fact.references
        if reference.url
    ]


def exploitation_is_in_the_wild(fact: VulnerabilityFact) -> bool:
    """Whether this fact justifies flipping ``is_exploited``.

    A public proof of concept does not. The column feeds the alert-priority
    multiplier and the KEV exposure join, so treating "exploitable" as
    "exploited" would raise the priority of every CVE anyone ever published
    code for.
    """
    return any(signal.kind in _IN_THE_WILD for signal in fact.exploit_signals)


def _pg_array(values: list[str]) -> str:
    """A Python list as a Postgres array literal, safely quoted."""
    if not values:
        return "{}"
    escaped = [v.replace("\\", "\\\\").replace('"', '\\"') for v in values if v]
    return "{" + ",".join(f'"{v}"' for v in escaped) + "}"


__all__ = [
    "COUNT_NOT_APPLICABLE",
    "INSERT_REFERENCE",
    "INSERT_SIGNAL",
    "MATURITY_RANK_FN",
    "PROMOTE_EPSS",
    "PROMOTE_EXPLOITATION",
    "UPSERT_FACT",
    "PersistResult",
    "exploitation_is_in_the_wild",
    "fact_params",
    "reference_params",
    "signal_params",
]
