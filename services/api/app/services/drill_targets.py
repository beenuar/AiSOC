"""Which ATT&CK techniques a purple-team drill should exercise first.

A drill that runs whatever is in the Atomic Red Team catalogue validates
detections nobody is relying on. This ranks techniques by evidence that this
tenant is exposed to them, from three sources the API owns:

* **Incidents.** Techniques on the tenant's cases from the last 90 days. An
  attack path that reached a case is the strongest evidence there is.
* **Alerts.** Techniques on alerts from the last 30 days, which include the
  paths that never became a case.
* **External exposure.** Internet-facing web services and API endpoints the
  attack-surface inventory found are an initial-access path through
  ``T1190`` (Exploit Public-Facing Application); hosts answering on remote
  access ports (SSH, RDP, VNC, WinRM, Telnet) are one through ``T1133``
  (External Remote Services).

Each source contributes a severity-weighted count (critical 4, high 3,
medium 2, low 1, info 0) or, for exposure, one per exposed asset; a
technique's score is the sum, and every point keeps its reason.
Sub-techniques are scored as themselves; a parent is not credited with its
sub-techniques' evidence.

The score orders a drill. It is not a risk rating.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
REMOTE_ACCESS_PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM"}
CASE_WINDOW = timedelta(days=90)
ALERT_WINDOW = timedelta(days=30)


def _technique_ids(value: Any) -> list[str]:
    out = []
    for item in value or []:
        tid = str(item.get("id") if isinstance(item, dict) else item or "").strip().upper()
        if tid.startswith("T") and tid[1:5].isdigit():
            out.append(tid)
    return out


async def rank(db: AsyncSession, tenant_id: uuid.UUID, *, limit: int = 25, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    score: dict[str, int] = defaultdict(int)
    reasons: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

    cases = await db.execute(
        text("SELECT severity, mitre_techniques FROM aisoc_cases WHERE tenant_id = CAST(:t AS uuid) AND created_at >= :since"),
        {"t": str(tenant_id), "since": now - CASE_WINDOW},
    )
    case_count = 0
    for severity, techniques in cases.fetchall():
        case_count += 1
        w = SEVERITY_WEIGHT.get(str(severity or "").lower(), 1)
        for tid in set(_technique_ids(techniques)):
            score[tid] += w
            reasons[tid]["incidents"] += 1

    alerts = await db.execute(
        text(
            "SELECT severity, mitre_techniques FROM alerts "
            "WHERE tenant_id = CAST(:t AS uuid) AND created_at >= :since AND mitre_techniques <> '[]'::jsonb"
        ),
        {"t": str(tenant_id), "since": now - ALERT_WINDOW},
    )
    alert_count = 0
    for severity, techniques in alerts.fetchall():
        alert_count += 1
        w = SEVERITY_WEIGHT.get(str(severity or "").lower(), 1)
        for tid in set(_technique_ids(techniques)):
            score[tid] += w
            reasons[tid]["alerts"] += 1

    assets = await db.execute(
        text("SELECT asset_type, value, metadata_json FROM external_assets WHERE tenant_id = CAST(:t AS uuid)"),
        {"t": str(tenant_id)},
    )
    web, remote = 0, 0
    for asset_type, _value, meta in assets.fetchall():
        kind = str(getattr(asset_type, "value", asset_type) or "").lower()
        ports = {int(p) for p in (meta or {}).get("ports", []) if str(p).isdigit()}
        if kind in ("web_service", "api_endpoint") or ports & {80, 443, 8080, 8443}:
            web += 1
            score["T1190"] += 1
            reasons["T1190"]["internet-facing web or API assets"] += 1
        if ports & set(REMOTE_ACCESS_PORTS):
            remote += 1
            score["T1133"] += 1
            reasons["T1133"]["hosts with remote access ports open"] += 1

    order = sorted((tid for tid, s in score.items() if s > 0), key=lambda tid: (-score[tid], tid))
    ranked: list[dict[str, Any]] = [
        {
            "technique_id": tid,
            "score": score[tid],
            "reasons": [{"source": src, "count": n} for src, n in sorted(reasons[tid].items())],
        }
        for tid in order
    ]
    return {
        "generated_at": now.isoformat(),
        "evidence": {
            "cases_last_90_days": case_count,
            "alerts_with_techniques_last_30_days": alert_count,
            "internet_facing_web_assets": web,
            "hosts_with_remote_access_ports": remote,
        },
        "techniques": ranked[:limit],
        "note": (
            "Ranked by this tenant's own incidents, alerts and external exposure. With none of those, nothing is "
            "ranked: that is an absence of evidence, not a statement that nothing is exposed."
        ),
    }
