"""Fuse-time streaming enrichment (Wave 1).

The confidence scorer's ``threat_intel`` factor (weight 0.16) and the
exploit-in-wild vuln boost both read ``fused.enrichments`` — but nothing
populated it in the live path, so every alert scored "no TI match" (-0.3) and
``exploit_in_wild`` stayed ``False`` regardless of the threat-intel and KEV data
the platform already collects.

This module closes that gap: at fuse time it extracts the alert's IOCs, calls
the enrichment service (which fans out to the configured TI providers + CISA
KEV), and merges the results into ``fused.enrichments`` using exactly the schema
the confidence scorer (``misp`` / ``otx`` / ``taxii`` / ``kev`` / ``netapi`` /
``virustotal`` hits) and ``apply_vuln_boost`` (``vulnerabilities`` list) expect.

Honesty + robustness:

* **No fake TI.** With no provider keys the enrichment service returns empty
  results, so no source-hit keys are emitted and the scorer legitimately keeps
  its "no TI match" prior. TI only contributes when a real feed/provider matches.
* **Fail-soft.** A short timeout, any HTTP error, or a missing service is a
  no-op ({}) — enrichment never blocks or crashes the fusion pipeline.
"""

from __future__ import annotations

import os
from typing import Any

import httpx
import structlog

from app.models.alert import RawAlert
from app.services.ioc_match import TenantIocMatcher

logger = structlog.get_logger()


def _service_headers(tenant_id: str) -> dict[str, str]:
    """Headers for a service call to the enrichment service.

    Client-side mirror of its token resolution — per-service override first,
    then the platform token — the same pattern the API's DLQ gateway uses
    toward this service. The tenant header is the platform convention
    (GHSA-qf6m-hgwv-65f9): enrichment refuses a service token that does not
    declare which tenant it acts for.
    """
    headers: dict[str, str] = {}
    token = (os.getenv("AISOC_ENRICHMENT_SERVICE_TOKEN") or os.getenv("AISOC_SERVICE_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if tenant_id.strip():
        headers["X-AiSOC-Tenant-ID"] = tenant_id.strip()
    return headers


# Alert IOC field -> enrichment ioc_type.
_IOC_FIELDS: tuple[tuple[str, str], ...] = (
    ("src_ip", "ip"),
    ("dst_ip", "ip"),
    ("domain", "domain"),
    ("url", "url"),
    ("file_hash", "hash"),
)

# Enrichment provider source name (lower-cased) -> the TI key the confidence
# scorer checks in _ti_contribution.
_SOURCE_TO_TI_KEY: dict[str, str] = {
    "virustotal": "virustotal",
    "otx": "otx",
    "alienvault otx": "otx",
    "alienvault": "otx",
    "misp": "misp",
    "taxii": "taxii",
    # Keyless public feed polled by services/threatintel. The Go threat-intel
    # provider surfaces a feed hit under the stored IOC's own lower-cased
    # `source`, which that client writes as `netapi`.
    "netapi": "netapi",
}


class AlertEnricher:
    """Calls the enrichment service and maps results into fused.enrichments."""

    def __init__(
        self,
        *,
        base_url: str,
        timeout_seconds: float = 3.0,
        malicious_risk_floor: float = 50.0,
        ioc_matcher: TenantIocMatcher | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._risk_floor = malicious_risk_floor
        #: Parity 3.1. The enrichment service runs in the `full` profile, so
        #: on CORE every call below fails and the agent receives "could not
        #: check" for every indicator on every alert. The tenant's own
        #: indicator store is in the Postgres fusion already connects to,
        #: and CORE ships a real CISA KEV feed, so there is something to
        #: match against on a first run.
        self._ioc_matcher = ioc_matcher

    @staticmethod
    def extract_iocs(alert: RawAlert) -> list[dict[str, str]]:
        """Distinct (ioc_type, value) pairs from the alert's IOC fields.

        The scalar IOC fields contribute one hash — the primary ``file_hash``
        the promoter lifts from ``file.fingerprints[0]``. But an EDR file can
        be known to a threat-intel feed, or to the tenant's own indicator
        store, under *any* algorithm (a feed may list the MD5 while the alert's
        strongest hash is the SHA-256). So every fingerprint carried in the
        OCSF event — stored verbatim as ``raw_event`` — is emitted as a hash
        IOC, deduplicated by value. Matching then hits whichever algorithm the
        corpus holds, not only the primary one.
        """
        seen: set[tuple[str, str]] = set()
        items: list[dict[str, str]] = []

        def _add(ioc_type: str, value: str) -> None:
            key = (ioc_type, value)
            if key not in seen:
                seen.add(key)
                items.append({"ioc_type": ioc_type, "value": value})

        for field, ioc_type in _IOC_FIELDS:
            val = getattr(alert, field, None)
            if isinstance(val, str) and val.strip():
                _add(ioc_type, val.strip())

        for value in _fingerprint_values(getattr(alert, "raw_event", None)):
            _add("hash", value)

        return items

    async def enrich(self, alert: RawAlert) -> dict[str, Any]:
        """Return the enrichment dict to merge into ``fused.enrichments`` ({} on miss)."""
        items = self.extract_iocs(alert)
        if not items:
            return {}

        # The enrichment service's threatintel feed-lookup provider must declare
        # a tenant to authenticate its service call, and the enrichment cache is
        # tenant-scoped, so carry the alert's tenant on every bulk item.
        alert_tenant = str(getattr(alert, "tenant_id", "") or "")
        if alert_tenant:
            for item in items:
                item["tenant_id"] = alert_tenant

        # The tenant's own store first, because it works without the
        # `full` profile. Its result is merged under the external one when
        # both answer, so a deployment that runs enrichment is unaffected.
        local: dict[str, Any] = {}
        if self._ioc_matcher is not None and self._ioc_matcher.available:
            tenant_id = str(getattr(alert, "tenant_id", "") or "")
            if tenant_id:
                matches = await self._ioc_matcher.match(tenant_id=tenant_id, indicators=items)
                local = self._ioc_matcher.to_enrichments(matches)

        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    f"{self._base_url}/enrich/bulk",
                    json={"items": items},
                    # The enrichment service authenticates callers
                    # (GHSA-qf6m-hgwv-65f9): the service token plus the
                    # alert's own tenant, declared on the platform header.
                    # Every item in this batch carries that same tenant.
                    headers=_service_headers(alert_tenant),
                )
                resp.raise_for_status()
                results = resp.json().get("results", [])
        except Exception as exc:  # noqa: BLE001 — best-effort; never block fusion
            logger.debug("fuse_enrichment.failed", error=str(exc))
            # The local match still stands. Before this, a CORE install
            # returned `{}` here and the agent saw nothing at all.
            return local
        external = self.to_enrichments(results if isinstance(results, list) else [])
        if not local:
            return external
        if not external:
            return local
        # Both answered. External wins on overlapping keys because it has
        # the broader corpus, and the local hits are kept under their own
        # key rather than silently merged into one list a reader would take
        # as all coming from the same place.
        merged = dict(external)
        merged["tenant_ioc_hits"] = local.get("ti_hits", [])
        merged["tenant_ioc_scope"] = local.get("ti_scope")
        return merged

    def to_enrichments(self, results: list[dict[str, Any]]) -> dict[str, Any]:
        """Map enrichment-service results into the scorer/vuln-boost schema."""
        enrichments: dict[str, Any] = {}
        ti_hits: list[dict[str, Any]] = []
        vulnerabilities: list[dict[str, Any]] = []
        source_matches: dict[str, set[str]] = {}
        actors: set[str] = set()
        max_risk = 0.0

        brand_risk: list[dict[str, Any]] = []
        dark_web: list[dict[str, Any]] = []
        for r in results:
            if not isinstance(r, dict):
                continue
            value = str(r.get("value") or "")
            providers = sorted({str((src or {}).get("name", "")).strip() for src in r.get("sources") or [] if (src or {}).get("name")})
            # Brand-protection and underground-exposure context (Cyble and
            # others) is carried as found, not folded into a risk score: the
            # intel-actions sweep in the API reads it to propose a password
            # reset or open a takedown case, and an analyst reads it on the alert.
            br = r.get("brand_risk")
            if isinstance(br, dict) and value and (br.get("lookalike_of") or br.get("phishing") or br.get("defacement")):
                brand_risk.append(
                    {
                        "value": value,
                        "ioc_type": r.get("ioc_type"),
                        "lookalike_of": br.get("lookalike_of") or None,
                        "phishing": bool(br.get("phishing")),
                        "defacement": bool(br.get("defacement")),
                        "score": _as_int(br.get("score")),
                        "providers": providers,
                    }
                )
            dw = r.get("dark_web")
            if isinstance(dw, dict) and value and (_as_int(dw.get("mentions")) > 0 or dw.get("sources")):
                dark_web.append(
                    {
                        "value": value,
                        "ioc_type": r.get("ioc_type"),
                        "mentions": _as_int(dw.get("mentions")),
                        "categories": [str(c) for c in dw.get("categories") or []],
                        "sources": [str(c) for c in dw.get("sources") or []],
                        "providers": providers,
                    }
                )
            risk = _as_float(r.get("risk_score"))
            malicious_votes = _as_int(r.get("malicious_votes"))
            max_risk = max(max_risk, risk)

            for v in r.get("vulnerabilities") or []:
                if not isinstance(v, dict):
                    continue
                cve = v.get("cve")
                is_exploited = bool(v.get("exploited") or v.get("kev"))
                vulnerabilities.append(
                    {
                        "cve_id": cve,
                        "is_exploited": is_exploited,
                        "cvss_score": v.get("cvss"),
                        "kev": bool(v.get("kev")),
                        "epss": v.get("epss"),
                    }
                )
                if v.get("kev") and cve:
                    source_matches.setdefault("kev", set()).add(cve)

            classification = r.get("classification") or {}
            for actor in classification.get("threat_actors") or []:
                if isinstance(actor, str) and actor:
                    actors.add(actor)

            if not (risk >= self._risk_floor or malicious_votes > 0):
                continue

            ti_hits.append(
                {
                    "value": value,
                    "risk_score": round(risk, 1),
                    "malicious_votes": malicious_votes,
                    "tags": r.get("tags") or [],
                }
            )
            if malicious_votes > 0 and value:
                source_matches.setdefault("virustotal", set()).add(value)
            for src in r.get("sources") or []:
                name = str((src or {}).get("name", "")).strip().lower()
                key = _SOURCE_TO_TI_KEY.get(name)
                if key and value:
                    source_matches.setdefault(key, set()).add(value)

        for key, matches in source_matches.items():
            enrichments[key] = {"hit": True, "matches": sorted(m for m in matches if m)}
        if vulnerabilities:
            enrichments["vulnerabilities"] = vulnerabilities
        if brand_risk:
            enrichments["brand_risk"] = brand_risk
        if dark_web:
            enrichments["dark_web"] = dark_web
        if ti_hits or actors or max_risk > 0:
            enrichments["threat_intel"] = {
                "iocs": ti_hits,
                "max_risk_score": round(max_risk, 1),
                "threat_actors": sorted(actors),
                "sources": sorted(source_matches.keys()),
            }
        return enrichments


def _fingerprint_values(raw_event: Any) -> list[str]:
    """Every ``file.fingerprints[*].value`` in an OCSF event, order preserved.

    Read defensively: a missing or non-dict ``file``, a non-list
    ``fingerprints``, or a malformed entry (not a dict, no ``value``, an empty
    or non-string ``value``) contributes nothing rather than raising. The
    promoter stores the whole OCSF event as ``raw_event``, so this is where the
    file's full hash set lives after ingest projects it.
    """
    if not isinstance(raw_event, dict):
        return []
    file_obj = raw_event.get("file")
    if not isinstance(file_obj, dict):
        return []
    fingerprints = file_obj.get("fingerprints")
    if not isinstance(fingerprints, list):
        return []
    values: list[str] = []
    for fp in fingerprints:
        if not isinstance(fp, dict):
            continue
        value = fp.get("value")
        if isinstance(value, str) and value.strip():
            values.append(value.strip())
    return values


def _as_float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0
