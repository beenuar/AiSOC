"""Which internet-facing assets an AI attack agent gets the most from reaching.

An agentic framework does not pick targets the way a person does. It sweeps
the whole external surface at machine speed and spends its time where a
service answers without a credential, takes a guessed one, or carries a
vulnerability somebody has already weaponised. So the question this answers
is not "how risky is this asset" but "if an agent reached this asset in the
next minute, how much would it get", ranked so the top of the list is the
thing to close first.

Inputs, all the tenant's own:

* ``external_assets``: what attack-surface discovery found on the internet,
  with the ports each answered on.
* ``assets``: the internal inventory, matched to an external asset by
  address, FQDN or name. A match brings the asset's criticality.
* ``asset_vulnerabilities``: unremediated findings on the matched asset. The
  CISA KEV sweep sets ``is_exploited``, so "exploited" here means CISA or the
  scanner says so.
* ``auth_sweep_findings``: what the missing-authentication sweep
  (``auth_sweep``) last saw. A service it found answering without a login
  earns the confirmed factor instead of the by-default one; a port it found
  asking for a login earns nothing for being open by default.

Every point carries the factor and the detail that earned it, and the points
add up to the score, so nothing in the number is unexplained. Ports are
judged by what normally answers on them (Ollama on 11434, the Docker API on
2375); the score does not claim a service was fingerprinted, and the detail
says "by default" for that reason.

With no inventory there is nothing to rank. That is reported with the step
that fixes it, never as "nothing is exposed".
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

# Services that answer without a credential in their default configuration.
AI_SERVICES = {
    11434: "Ollama",
    8888: "Jupyter",
    8265: "Ray dashboard",
    7860: "Gradio",
    8188: "ComfyUI",
    6333: "Qdrant",
}
OPEN_SERVICES = {
    2375: "Docker API",
    2379: "etcd",
    10250: "kubelet",
    10255: "kubelet read-only port",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
    11211: "Memcached",
    5984: "CouchDB",
}
REMOTE_ACCESS = {22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM"}
DATABASES = {3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle"}
WEB_PORTS = {80, 443, 8080, 8443}

POINTS = {
    "internet_facing": 1,
    "ai_service_unauthenticated_by_default": 4,
    "service_unauthenticated_by_default": 4,
    "remote_access": 3,
    "database_listener": 2,
    "web_or_api": 2,
    "exploited_vulnerability": 5,
    "critical_cvss": 3,
    "likely_exploitation": 2,
    "confirmed_no_auth": 6,
}
CRITICALITY_POINTS = {"critical": 3, "high": 2, "medium": 1}
# A host with two hundred findings is not two hundred times as reachable:
# each vulnerability factor counts at most this many findings.
FINDINGS_COUNTED = 3
BANDS = ((12, "critical"), (7, "high"), (3, "medium"), (0, "low"))

_EXTERNAL_SQL = text("SELECT asset_type::text, value, metadata_json FROM external_assets WHERE tenant_id = CAST(:t AS uuid)")
_ASSETS_SQL = text(
    "SELECT id, name, fqdn, ip_addresses, criticality FROM assets "
    "WHERE tenant_id = CAST(:t AS uuid) "
    "AND (ip_addresses && CAST(:hosts AS text[]) OR lower(fqdn) = ANY(CAST(:hosts AS text[])) "
    "OR lower(name) = ANY(CAST(:hosts AS text[])))"
)
_VULNS_SQL = text(
    "SELECT asset_id, cve_id, cvss_score, epss_score, is_exploited FROM asset_vulnerabilities "
    "WHERE tenant_id = CAST(:t AS uuid) AND remediated_at IS NULL AND asset_id = ANY(CAST(:ids AS uuid[]))"
)
_SWEEP_SQL = text(
    "SELECT target, port, service, state, checked_at FROM auth_sweep_findings "
    "WHERE tenant_id = CAST(:t AS uuid) AND state IN ('no_auth', 'auth_required')"
)
_HAS_VULNS_SQL = text("SELECT EXISTS (SELECT 1 FROM asset_vulnerabilities WHERE tenant_id = CAST(:t AS uuid))")


def host_of(kind: str, value: str) -> str:
    """The address or name an external asset answers on, lower-cased."""
    value = (value or "").strip()
    if "://" in value:
        value = urlsplit(value).hostname or ""
    elif kind in ("web_service", "api_endpoint") and "/" in value:
        value = value.split("/", 1)[0]
    return value.lower().rstrip(".")


def _ports(meta: dict[str, Any]) -> set[int]:
    out = set()
    for p in (meta or {}).get("ports", []) or []:
        try:
            out.add(int(p))
        except (TypeError, ValueError):
            continue
    return out


def band(score: int) -> str:
    for floor, name in BANDS:
        if score >= floor:
            return name
    return "low"


def surface_reasons(kind: str, meta: dict[str, Any], swept: dict[int, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """The points an asset earns from what it answers on, before any inventory match.

    ``swept`` is the sweep's answer per port on this host. A port it checked
    is judged by that answer, not by what usually listens there.
    """
    swept = swept or {}
    ports = _ports(meta)
    unchecked = ports - set(swept)
    reasons: list[dict[str, Any]] = [
        {"factor": "internet_facing", "points": POINTS["internet_facing"], "detail": "found by attack-surface discovery"}
    ]

    def named(table: dict[int, str]) -> list[str]:
        return [f"{table[p]} on {p}" for p in sorted(unchecked & set(table))]

    for factor, table in (
        ("ai_service_unauthenticated_by_default", AI_SERVICES),
        ("service_unauthenticated_by_default", OPEN_SERVICES),
        ("remote_access", REMOTE_ACCESS),
        ("database_listener", DATABASES),
    ):
        hits = named(table)
        if hits:
            reasons.append({"factor": factor, "points": POINTS[factor], "detail": ", ".join(hits) + " (by default)"})
    confirmed = sorted(p for p, f in swept.items() if f["state"] == "no_auth")
    if confirmed:
        detail = ", ".join(f"{swept[p]['service']} on {p}" for p in confirmed)
        reasons.append(
            {"factor": "confirmed_no_auth", "points": POINTS["confirmed_no_auth"], "detail": detail + " answered without a login"}
        )
    if kind in ("web_service", "api_endpoint") or ports & WEB_PORTS:
        detail = "API endpoint" if kind == "api_endpoint" else "web service"
        web_ports = sorted(ports & WEB_PORTS)
        if web_ports:
            detail += " on " + ", ".join(str(p) for p in web_ports)
        reasons.append({"factor": "web_or_api", "points": POINTS["web_or_api"], "detail": detail})
    return reasons


def finding_reasons(findings: list[dict[str, Any]], criticality: str | None) -> list[dict[str, Any]]:
    """The points an asset earns from the matched inventory record and its open findings."""
    groups: dict[str, list[str]] = defaultdict(list)
    for f in findings:
        cve = str(f.get("cve_id") or "unnamed finding")
        if f.get("is_exploited"):
            groups["exploited_vulnerability"].append(cve)
        if (f.get("cvss_score") or 0) >= 9.0:
            groups["critical_cvss"].append(cve)
        if (f.get("epss_score") or 0) >= 0.5:
            groups["likely_exploitation"].append(cve)
    reasons = []
    for factor in ("exploited_vulnerability", "critical_cvss", "likely_exploitation"):
        cves = sorted(set(groups.get(factor, [])))
        if cves:
            counted = min(len(cves), FINDINGS_COUNTED)
            detail = ", ".join(cves[:5]) + (f" and {len(cves) - 5} more" if len(cves) > 5 else "")
            reasons.append({"factor": factor, "points": POINTS[factor] * counted, "detail": detail})
    crit = str(criticality or "").lower()
    if crit in CRITICALITY_POINTS:
        reasons.append({"factor": "asset_criticality", "points": CRITICALITY_POINTS[crit], "detail": crit})
    return reasons


async def score(db: AsyncSession, tenant_id: uuid.UUID, *, limit: int = 50) -> dict[str, Any]:
    t = str(tenant_id)
    external = (await db.execute(_EXTERNAL_SQL, {"t": t})).fetchall()
    has_vulns = bool((await db.execute(_HAS_VULNS_SQL, {"t": t})).scalar())
    sweep: dict[str, dict[int, dict[str, Any]]] = defaultdict(dict)
    for target, port, service, state, checked_at in (await db.execute(_SWEEP_SQL, {"t": t})).fetchall():
        sweep[str(target).lower()][int(port)] = {"service": service, "state": state, "checked_at": checked_at}

    hosts = sorted({h for kind, value, _m in external if (h := host_of(kind, value))})
    by_host: dict[str, dict[str, Any]] = {}
    if hosts:
        for aid, name, fqdn, ips, criticality in (await db.execute(_ASSETS_SQL, {"t": t, "hosts": hosts})).fetchall():
            record = {"id": str(aid), "name": name, "criticality": criticality}
            for key in [*(ips or []), fqdn, name]:
                if key:
                    by_host.setdefault(str(key).lower(), record)

    findings: dict[str, list[dict[str, Any]]] = defaultdict(list)
    ids = sorted({r["id"] for r in by_host.values()})
    if ids:
        for aid, cve, cvss, epss, exploited in (await db.execute(_VULNS_SQL, {"t": t, "ids": ids})).fetchall():
            findings[str(aid)].append({"cve_id": cve, "cvss_score": cvss, "epss_score": epss, "is_exploited": exploited})

    rows = []
    for kind, value, meta in external:
        host = host_of(kind, value)
        matched = by_host.get(host) or by_host.get(str((meta or {}).get("resolved_ip") or "").lower())
        reasons = surface_reasons(kind, meta or {}, sweep.get(host))
        if matched:
            reasons += finding_reasons(findings.get(matched["id"], []), matched["criticality"])
        total = sum(r["points"] for r in reasons)
        rows.append(
            {
                "value": value,
                "asset_type": kind,
                "host": host,
                "score": total,
                "band": band(total),
                "matched_asset": matched,
                "reasons": reasons,
            }
        )
    rows.sort(key=lambda r: (-r["score"], r["value"]))

    counts = {name: 0 for _floor, name in BANDS}
    for r in rows:
        counts[r["band"]] += 1
    if not rows:
        next_step = (
            "Nothing to rank yet: run attack surface discovery or import your external assets, "
            "then each one is scored by what an agent gets from reaching it."
        )
    elif counts["critical"] or counts["high"]:
        next_step = "Close the reasons on the top assets first: an unauthenticated service or an exploited finding is reached in minutes."
    else:
        next_step = "No asset scores high. Keep discovery running so a new listener is scored the day it appears."
    return {
        "assets": rows[: max(0, limit)],
        "summary": {
            "assets_scored": len(rows),
            "by_band": counts,
            "matched_to_inventory": sum(1 for r in rows if r["matched_asset"]),
            "with_vulnerability_data": has_vulns,
        },
        "next_step": next_step,
        "note": (
            "Ranks what an autonomous attacker gets from reaching each asset. Ports are judged by what normally "
            "answers on them; it is an order to work in, not a probability of compromise."
        ),
    }
