"""Read what the crawler learned, and what it was refused.

Two surfaces, and the second is the unusual one.

``/vulnerabilities`` answers "what do we know about this vulnerability", and
every field carries whether anything actually supported it. A response that
simply omits ``epss_score`` cannot be told apart from one where EPSS is
genuinely zero, so absence is stated in ``not_computed`` rather than implied
by a missing key.

``/transparency`` answers "what has this thing been doing on my network", and
it exists because the capability fetches hosts nobody approved. An operator
who cannot see which hosts were read, which were refused and why has to take
the crawler on trust, and a security product should not ask for trust it can
replace with a list. The refusals are the half that matters -- an address
inside the perimeter, a ``robots.txt`` disallow, an air-gapped deployment --
and they are shown rather than swallowed.

Neither route computes anything. Both read rows a deterministic pipeline
wrote, which is what lets every number here be one that was counted.
"""

from __future__ import annotations

import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import text

from app.api.v1.deps import AuthUser, require_permission
from app.db.rls import TenantDBSession

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/vuln-intel", tags=["vulnerability-intelligence"])

#: Ceiling on one page. A caller wanting the whole corpus should read the
#: database rather than page a REST API a thousand times.
MAX_LIMIT = 200


class VulnIntelExploitSignalOut(BaseModel):
    kind: str
    source: str
    url: str | None = None
    observed_at: str | None = None


#: Named with the `VulnIntel` prefix deliberately. FastAPI derives an
#: OpenAPI component name from the class name, and `assets.py` already
#: publishes a `VulnerabilityOut` for scanner findings -- a second class
#: of that name silently *replaces* it in docs/openapi.yaml, which is a
#: breaking change to a published schema that no test would catch.
class VulnIntelFindingOut(BaseModel):
    cve: str
    title: str | None = None
    severity: str | None = None
    cvss_score: float | None = None
    #: Null means no document the crawler read carried a score, which is a
    #: different statement from a score of zero.
    epss_score: float | None = None
    epss_percentile: float | None = None
    exploit_maturity: str = "not_observed"
    exploit_signals: list[VulnIntelExploitSignalOut] = Field(default_factory=list)
    reference_count: int = 0
    sources: list[str] = Field(default_factory=list)
    affected: list[str] = Field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    #: Fields nothing supported, named so a reader never has to infer
    #: "absent from the world" from "absent from this response".
    not_computed: list[str] = Field(default_factory=list)


class VulnIntelListResponse(BaseModel):
    items: list[VulnIntelFindingOut]
    total: int
    shown: int
    #: False when the store could not be read. Distinct from an empty list:
    #: "nobody looked" and "nothing there" are different facts.
    available: bool = True
    unavailable_reason: str | None = None


class VulnIntelSourceOut(BaseModel):
    host: str
    discovered_via: str
    discovered_from: str | None = None
    fetches_attempted: int = 0
    fetches_succeeded: int = 0
    documents_parsed: int = 0
    facts_extracted: int = 0
    indicators_extracted: int = 0
    #: None when the host has never been fetched. Not 0.0 -- a host nobody
    #: asked has not failed to produce anything.
    yield_ratio: float | None = None
    demoted_at: str | None = None
    demoted_reason: str | None = None
    operator_blocked: bool = False
    last_fetch_at: str | None = None


class VulnIntelFetchOut(BaseModel):
    url: str
    final_url: str | None = None
    outcome: str
    http_status: int | None = None
    bytes_read: int = 0
    reason: str | None = None
    fetched_at: str | None = None


class VulnIntelTransparencyResponse(BaseModel):
    sources: list[VulnIntelSourceOut]
    recent_fetches: list[VulnIntelFetchOut]
    #: Counts by outcome, so refusals are visible as a figure rather than
    #: only as rows somebody has to scroll.
    outcome_counts: dict[str, int]
    available: bool = True
    unavailable_reason: str | None = None


LIST_VULNERABILITIES = text(
    """
    SELECT vi.cve_id, vi.title, vi.severity, vi.cvss_score, vi.epss_score,
           vi.epss_percentile, vi.exploit_maturity, vi.sources, vi.affected,
           vi.first_seen, vi.last_seen,
           (SELECT count(*) FROM intel_references r
             WHERE r.tenant_id = vi.tenant_id AND r.cve_id = vi.cve_id) AS reference_count
      FROM vulnerability_intel vi
     WHERE vi.tenant_id = CAST(:tenant_id AS uuid)
       AND (CAST(:cve AS text) IS NULL OR vi.cve_id = CAST(:cve AS text))
       AND (CAST(:min_epss AS double precision) IS NULL
            OR vi.epss_score >= CAST(:min_epss AS double precision))
       AND (NOT CAST(:exploited_only AS boolean)
            OR vi.exploit_maturity IN ('exploited_in_wild', 'ransomware'))
     ORDER BY vi.epss_score DESC NULLS LAST, vi.cvss_score DESC NULLS LAST, vi.cve_id
     LIMIT :limit
    """
)

COUNT_VULNERABILITIES = text(
    """
    SELECT count(*) FROM vulnerability_intel
     WHERE tenant_id = CAST(:tenant_id AS uuid)
       AND (CAST(:cve AS text) IS NULL OR cve_id = CAST(:cve AS text))
       AND (CAST(:min_epss AS double precision) IS NULL
            OR epss_score >= CAST(:min_epss AS double precision))
       AND (NOT CAST(:exploited_only AS boolean)
            OR exploit_maturity IN ('exploited_in_wild', 'ransomware'))
    """
)

LIST_SIGNALS = text(
    """
    SELECT cve_id, kind, source, url, observed_at
      FROM vulnerability_exploit_signals
     WHERE tenant_id = CAST(:tenant_id AS uuid) AND cve_id = ANY(CAST(:cves AS text[]))
     ORDER BY cve_id, kind
    """
)

LIST_SOURCES = text(
    """
    SELECT host, discovered_via, discovered_from, fetches_attempted, fetches_succeeded,
           documents_parsed, facts_extracted, indicators_extracted,
           demoted_at, demoted_reason, operator_blocked, last_fetch_at
      FROM intel_sources
     WHERE tenant_id = CAST(:tenant_id AS uuid)
     ORDER BY facts_extracted DESC, fetches_attempted DESC, host
     LIMIT :limit
    """
)

RECENT_FETCHES = text(
    """
    SELECT url, final_url, outcome, http_status, bytes_read, reason, fetched_at
      FROM intel_fetches
     WHERE tenant_id = CAST(:tenant_id AS uuid)
     ORDER BY fetched_at DESC
     LIMIT :limit
    """
)

OUTCOME_COUNTS = text(
    """
    SELECT outcome, count(*) AS n
      FROM intel_fetches
     WHERE tenant_id = CAST(:tenant_id AS uuid)
     GROUP BY outcome
    """
)


def not_computed_for(row: dict[str, Any]) -> list[str]:
    """Which tracked fields this row has nothing for."""
    missing: list[str] = []
    if row.get("cvss_score") is None:
        missing.append("cvss_score")
    if row.get("epss_score") is None:
        missing.append("epss_score")
    if (row.get("exploit_maturity") or "not_observed") == "not_observed":
        missing.append("exploit")
    return missing


def yield_ratio_of(row: dict[str, Any]) -> float | None:
    """Documents parsed per attempted fetch, or None if never attempted."""
    attempted = int(row.get("fetches_attempted") or 0)
    if attempted <= 0:
        return None
    return round(int(row.get("documents_parsed") or 0) / attempted, 4)


def _tenant_of(user: AuthUser) -> str:
    tenant_id = getattr(user, "tenant_id", None)
    if not tenant_id:
        raise HTTPException(status_code=403, detail="this principal reaches no tenant")
    return str(tenant_id)


def _iso(value: Any) -> str | None:
    return value.isoformat() if hasattr(value, "isoformat") else (str(value) if value else None)


def _pg_text_array(values: list[str]) -> str:
    escaped = [v.replace("\\", "\\\\").replace('"', '\\"') for v in values]
    return "{" + ",".join(f'"{v}"' for v in escaped) + "}"


@router.get("/vulnerabilities", response_model=VulnIntelListResponse)
async def list_vulnerabilities(
    db: TenantDBSession,
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:read"))],
    cve: str | None = Query(default=None, description="exact CVE identifier"),
    min_epss: float | None = Query(default=None, ge=0.0, le=1.0, description="minimum EPSS"),
    exploited_only: bool = Query(default=False, description="only vulnerabilities observed in use"),
    limit: int = Query(default=50, ge=1, le=MAX_LIMIT),
) -> VulnIntelListResponse:
    """What the crawler has learned, most probable first.

    Ordering is EPSS then CVSS, both descending with nulls last, so an
    unscored vulnerability sorts below the scored ones rather than above
    them: an unscored row is not a zero-risk row.
    """
    tenant_id = _tenant_of(current_user)
    params = {
        "tenant_id": tenant_id,
        "cve": cve.upper() if cve else None,
        "min_epss": min_epss,
        "exploited_only": exploited_only,
        "limit": limit,
    }

    try:
        rows = [dict(r) for r in (await db.execute(LIST_VULNERABILITIES, params)).mappings()]
        total = int((await db.execute(COUNT_VULNERABILITIES, params)).scalar() or 0)
        signals: dict[str, list[VulnIntelExploitSignalOut]] = {}
        if rows:
            signal_params = {"tenant_id": tenant_id, "cves": _pg_text_array([r["cve_id"] for r in rows])}
            for signal in (await db.execute(LIST_SIGNALS, signal_params)).mappings():
                signals.setdefault(signal["cve_id"], []).append(
                    VulnIntelExploitSignalOut(
                        kind=signal["kind"],
                        source=signal["source"],
                        url=signal["url"],
                        observed_at=_iso(signal["observed_at"]),
                    )
                )
    except Exception as exc:  # noqa: BLE001 — a read failure must not read as an empty corpus
        logger.warning("vuln_intel read failed: %s", str(exc)[:200])
        return VulnIntelListResponse(
            items=[],
            total=0,
            shown=0,
            available=False,
            unavailable_reason=("the vulnerability intelligence store did not answer; this is a read failure, not an empty result"),
        )

    items = [
        VulnIntelFindingOut(
            cve=row["cve_id"],
            title=row.get("title"),
            severity=row.get("severity"),
            cvss_score=row.get("cvss_score"),
            epss_score=row.get("epss_score"),
            epss_percentile=row.get("epss_percentile"),
            exploit_maturity=row.get("exploit_maturity") or "not_observed",
            exploit_signals=signals.get(row["cve_id"], []),
            reference_count=int(row.get("reference_count") or 0),
            sources=list(row.get("sources") or []),
            affected=list(row.get("affected") or [])[:50],
            first_seen=_iso(row.get("first_seen")),
            last_seen=_iso(row.get("last_seen")),
            not_computed=not_computed_for(row),
        )
        for row in rows
    ]
    return VulnIntelListResponse(items=items, total=total, shown=len(items))


@router.get("/transparency", response_model=VulnIntelTransparencyResponse)
async def crawl_transparency(
    db: TenantDBSession,
    current_user: Annotated[AuthUser, Depends(require_permission("threat_intel:read"))],
    limit: int = Query(default=50, ge=1, le=MAX_LIMIT),
) -> VulnIntelTransparencyResponse:
    """Which hosts the crawler read, and which it was refused.

    This exists because the capability reaches hosts nobody approved.
    """
    tenant_id = _tenant_of(current_user)

    try:
        sources = [dict(r) for r in (await db.execute(LIST_SOURCES, {"tenant_id": tenant_id, "limit": limit})).mappings()]
        fetches = [dict(r) for r in (await db.execute(RECENT_FETCHES, {"tenant_id": tenant_id, "limit": limit})).mappings()]
        counts = {r["outcome"]: int(r["n"]) for r in (await db.execute(OUTCOME_COUNTS, {"tenant_id": tenant_id})).mappings()}
    except Exception as exc:  # noqa: BLE001
        logger.warning("vuln_intel transparency read failed: %s", str(exc)[:200])
        return VulnIntelTransparencyResponse(
            sources=[],
            recent_fetches=[],
            outcome_counts={},
            available=False,
            unavailable_reason="the crawl audit store did not answer; this is a read failure, not an idle crawler",
        )

    return VulnIntelTransparencyResponse(
        sources=[
            VulnIntelSourceOut(
                host=row["host"],
                discovered_via=row["discovered_via"],
                discovered_from=row.get("discovered_from"),
                fetches_attempted=int(row.get("fetches_attempted") or 0),
                fetches_succeeded=int(row.get("fetches_succeeded") or 0),
                documents_parsed=int(row.get("documents_parsed") or 0),
                facts_extracted=int(row.get("facts_extracted") or 0),
                indicators_extracted=int(row.get("indicators_extracted") or 0),
                yield_ratio=yield_ratio_of(row),
                demoted_at=_iso(row.get("demoted_at")),
                demoted_reason=row.get("demoted_reason"),
                operator_blocked=bool(row.get("operator_blocked")),
                last_fetch_at=_iso(row.get("last_fetch_at")),
            )
            for row in sources
        ],
        recent_fetches=[
            VulnIntelFetchOut(
                url=row["url"],
                final_url=row.get("final_url"),
                outcome=row["outcome"],
                http_status=row.get("http_status"),
                bytes_read=int(row.get("bytes_read") or 0),
                reason=row.get("reason"),
                fetched_at=_iso(row.get("fetched_at")),
            )
            for row in fetches
        ],
        outcome_counts=counts,
    )
