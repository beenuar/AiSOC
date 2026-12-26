"""SLA metrics computation service.

Computes MTTD, MTTR, and MTTC from alert_sla_events,
compares against tenant-configured targets, and returns
per-severity SLA compliance summaries.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Text, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from app.core.config import get_settings
from app.models.alert import Alert
from app.models.sla import AlertSLAEvent, TenantSLAConfig
from app.models.tenant import Tenant
from app.services.alert_disposition import decided_filter

# 2026 published KPI bar defaults (tenants can override via ``settings.kpi_bar``).
DEFAULT_KPI_BAR_TARGETS: dict[str, float] = {
    "false_positive_rate_max_pct": 5.0,
    "alert_to_incident_ratio_min": 50.0,
    "mitre_technique_tagging_min_pct": 85.0,
    "mitre_subtechnique_tagging_min_pct": 60.0,
}

# Default per-severity SLA targets (minutes), used when a tenant has no
# override row in ``tenant_sla_config``. They mirror the seed values in
# migrations 007 (critical/high/medium/low) and 040 (info) — `critical`
# carries the v1.5 P1 ≤15 min MTTD promise (W2 in the v1.5 SOC Console
# Parity plan), and `info` is the widest band because info-tier alerts are
# background context, not work items the analyst is on the clock for.
#
# The queue's `sla_due_at` expression also reads
# ``DEFAULT_SLA_TARGETS["info"]["mttd_target"]`` as the catch-all for
# severities outside the standard four-tier ladder, so this row decides a
# deadline even for alerts that never match a tier.
#
# This was declared twice, and the two bodies disagreed: the second — the
# one that actually won, being later in the file — put `info` at
# (480, 1440, 2880) against the first's (240, 960, 2880), and migration 040
# seeds (240, 1440, 4320). So all three disagreed, and a tenant's info-tier
# deadline depended on whether it had a seeded row (240 min) or fell back to
# Python (480 min). The migration is the source of truth here because it is
# what is in the database; the duplicate is gone and the values now match
# it. Found by mypy's `no-redef`, which had never been run.
DEFAULT_SLA_TARGETS: dict[str, dict[str, int]] = {
    "critical": {"mttd_target": 15, "mttr_target": 60, "mttc_target": 120},
    "high": {"mttd_target": 30, "mttr_target": 120, "mttc_target": 240},
    "medium": {"mttd_target": 60, "mttr_target": 240, "mttc_target": 480},
    "low": {"mttd_target": 120, "mttr_target": 480, "mttc_target": 1440},
    "info": {"mttd_target": 240, "mttr_target": 1440, "mttc_target": 4320},
}


def merge_kpi_bar_dict(existing: dict | None, patch: dict[str, float]) -> dict[str, float]:
    """Merge ``patch`` into stored ``kpi_bar`` and coerce to the four known keys + defaults."""
    kb = {**(existing or {}), **patch}
    out = {**DEFAULT_KPI_BAR_TARGETS}
    for k in DEFAULT_KPI_BAR_TARGETS:
        if k in kb:
            try:
                out[k] = float(kb[k])
            except (TypeError, ValueError):
                pass  # non-numeric value; skip key
    return out


def merge_tenant_settings_patch(existing: dict | None, patch: dict) -> dict:
    """Shallow-merge ``patch`` into tenant ``settings``; deep-merge only ``kpi_bar``."""
    out = dict(existing or {})
    for k, v in patch.items():
        if k == "kpi_bar" and isinstance(v, dict):
            prev = out.get("kpi_bar")
            base = prev if isinstance(prev, dict) else {}
            out["kpi_bar"] = merge_kpi_bar_dict(base, v)
        else:
            out[k] = v
    return out


async def load_kpi_bar_targets(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, float]:
    row = await db.execute(select(Tenant.settings).where(Tenant.id == tenant_id))
    raw = row.scalar_one_or_none() or {}
    # Fetched once and then tested; the two-`get` form guards one call's
    # result and uses another's.
    kb = raw.get("kpi_bar")
    return merge_kpi_bar_dict(kb if isinstance(kb, dict) else {}, {})


async def patch_tenant_kpi_bar_targets(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    patch: dict[str, float],
) -> dict[str, float]:
    """Stage the merged targets so the caller can commit them with the audit event."""
    result = await db.execute(select(Tenant).where(Tenant.id == tenant_id).with_for_update())
    tenant = result.scalar_one_or_none()
    if tenant is None:
        raise ValueError("tenant not found")
    settings = dict(tenant.settings or {})
    prev_bar = settings.get("kpi_bar")
    merged_bar = merge_kpi_bar_dict(prev_bar if isinstance(prev_bar, dict) else {}, patch)
    settings["kpi_bar"] = merged_bar
    tenant.settings = settings
    tenant.updated_at = datetime.now(UTC)
    flag_modified(tenant, "settings")
    await db.flush()
    return merged_bar


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


async def _get_sla_configs(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, dict[str, int]]:
    """Return {severity: {mttd_target, mttr_target, mttc_target}} for the tenant."""
    rows = await db.execute(select(TenantSLAConfig).where(TenantSLAConfig.tenant_id == tenant_id))
    configs = rows.scalars().all()
    return {
        c.severity: {
            "mttd_target": c.mttd_target,
            "mttr_target": c.mttr_target,
            "mttc_target": c.mttc_target,
        }
        for c in configs
    }


async def _fetch_alert_events(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    since: datetime | None = None,
) -> dict[str, list[AlertSLAEvent]]:
    """Return events grouped by alert_id."""
    q = select(AlertSLAEvent).where(AlertSLAEvent.tenant_id == tenant_id)
    if since:
        q = q.where(AlertSLAEvent.occurred_at >= since)
    q = q.order_by(AlertSLAEvent.occurred_at)
    rows = await db.execute(q)
    events = rows.scalars().all()

    grouped: dict[str, list[AlertSLAEvent]] = {}
    for ev in events:
        key = str(ev.alert_id)
        grouped.setdefault(key, []).append(ev)
    return grouped


def _compute_durations(
    events: list[AlertSLAEvent],
) -> dict[str, Any]:
    """Compute MTTD/MTTR/MTTC in minutes for a single alert lifecycle.

    The returned mapping is heterogeneous: three `int | None` durations and
    a `str` severity. It was annotated `dict[str, int | None]`, so every
    caller of `d["severity"]` was typed `int | None` — which is how
    `buckets.setdefault(sev, ...)` on a `dict[str, ...]` came to be four
    separate findings about a key that is always a string.
    """
    by_type: dict[str, datetime] = {e.event_type: e.occurred_at for e in events}

    detected_at = by_type.get("detected")
    acknowledged_at = by_type.get("acknowledged")
    resolved_at = by_type.get("resolved")
    closed_at = by_type.get("closed")

    def minutes_between(a: datetime | None, b: datetime | None) -> int | None:
        if a and b and b >= a:
            return int((b - a).total_seconds() / 60)
        return None

    return {
        "mttd": minutes_between(detected_at, acknowledged_at),
        "mttr": minutes_between(detected_at, resolved_at),
        "mttc": minutes_between(detected_at, closed_at),
        "severity": events[0].severity if events else "unknown",
    }


async def _compute_kpi_bar(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    since: datetime,
    targets: dict[str, float],
) -> dict[str, Any]:
    """Aggregate 2026 KPI bar metrics from ``alerts`` for the look-back window."""
    base = Alert.tenant_id == tenant_id, Alert.created_at >= since

    total_r = await db.execute(select(func.count()).select_from(Alert).where(*base))
    total = int(total_r.scalar_one() or 0)

    # False positives come from the **disposition**, not from a status.
    # This read `Alert.status == "fp"`, and no writer in the repository
    # writes that value -- the bulk-close endpoint writes `false_positive`,
    # and `fp` survives only in reader filters and in the normalisation
    # table's alias map. The count was therefore structurally zero, so the
    # KPI always read as comfortably meeting its target.
    fp_r = await db.execute(select(func.count()).select_from(Alert).where(*base, Alert.disposition == "false_positive"))
    fp = int(fp_r.scalar_one() or 0)

    # The denominator is alerts somebody reached a conclusion about. Over
    # *every* alert it is not a false-positive rate, it is a dilution of one:
    # a tenant with a large untriaged backlog scores well by not looking.
    decided_r = await db.execute(select(func.count()).select_from(Alert).where(*base, decided_filter(Alert.disposition)))
    decided = int(decided_r.scalar_one() or 0)

    cases_r = await db.execute(select(func.count(func.distinct(Alert.case_id))).select_from(Alert).where(*base, Alert.case_id.is_not(None)))
    distinct_cases = int(cases_r.scalar_one() or 0)

    tagged_r = await db.execute(
        select(func.count())
        .select_from(Alert)
        .where(
            *base,
            func.coalesce(func.jsonb_array_length(Alert.mitre_techniques), 0) > 0,
        )
    )
    tagged = int(tagged_r.scalar_one() or 0)

    sub_r = await db.execute(
        select(func.count())
        .select_from(Alert)
        .where(
            *base,
            func.coalesce(func.jsonb_array_length(Alert.mitre_techniques), 0) > 0,
            Alert.mitre_techniques.cast(Text).like("%.%"),
        )
    )
    sub_tagged = int(sub_r.scalar_one() or 0)

    fp_rate_pct = round(fp / decided * 100, 2) if decided else 0.0
    if distinct_cases > 0:
        alert_to_incident = round(total / distinct_cases, 2)
    else:
        alert_to_incident = float(total) if total else 0.0

    mitre_tag_pct = round(tagged / total * 100, 2) if total else 0.0
    mitre_sub_pct = round(sub_tagged / total * 100, 2) if total else 0.0

    # Alert-to-incident: only evaluate when there is at least one incident;
    # alerts with zero linked cases are treated as meeting the ratio bar.
    breaches = {
        # Only a rate that was computed over something can breach. Over an
        # empty denominator `fp_rate_pct` is 0.0, which passes every target
        # -- the KPI panel awarded "All KPIs met" for having decided nothing.
        "false_positive_rate": decided > 0 and fp_rate_pct > targets["false_positive_rate_max_pct"],
        "alert_to_incident_ratio": distinct_cases > 0 and alert_to_incident < targets["alert_to_incident_ratio_min"],
        "mitre_technique_tagging": mitre_tag_pct < targets["mitre_technique_tagging_min_pct"],
        "mitre_subtechnique_tagging": mitre_sub_pct < targets["mitre_subtechnique_tagging_min_pct"],
    }

    return {
        "targets": targets,
        "observed": {
            "total_alerts": total,
            "false_positives": fp,
            "false_positive_rate_pct": fp_rate_pct,
            # The rate's own denominator, so the panel can say "0 / 0 decided"
            # rather than "(0 / 9)", which invited the reader to divide by the
            # wrong number.
            "false_positive_rate_denominator": decided,
            "distinct_cases": distinct_cases,
            "alert_to_incident_ratio": alert_to_incident,
            "mitre_technique_tagging_pct": mitre_tag_pct,
            "mitre_subtechnique_tagging_pct": mitre_sub_pct,
        },
        "breaches": breaches,
        "breach_count": sum(1 for v in breaches.values() if v),
    }


async def compute_sla_metrics(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    days: int = 30,
) -> dict[str, Any]:
    """Compute aggregated SLA metrics for the last N days.

    Returns a dict with:
      - per_severity: {severity: {mttd_avg, mttr_avg, mttc_avg, breach_rate, total, breaches}}
      - overall: aggregated across all severities
      - targets: per-severity configured targets
    """
    since = datetime.utcnow() - timedelta(days=days)
    configs = await _get_sla_configs(db, tenant_id)
    grouped = await _fetch_alert_events(db, tenant_id, since=since)

    # Aggregate per severity
    buckets: dict[str, list[dict[str, Any]]] = {}
    for alert_events in grouped.values():
        d = _compute_durations(alert_events)
        sev = d["severity"]
        buckets.setdefault(sev, []).append(d)

    per_severity: dict[str, dict[str, Any]] = {}

    for sev in ["critical", "high", "medium", "low", "info"]:
        items = buckets.get(sev, [])
        targets = configs.get(sev) or DEFAULT_SLA_TARGETS.get(sev, {})

        mttd_vals = [i["mttd"] for i in items if i["mttd"] is not None]
        mttr_vals = [i["mttr"] for i in items if i["mttr"] is not None]
        mttc_vals = [i["mttc"] for i in items if i["mttc"] is not None]

        def avg(vals: list[int]) -> float | None:
            return round(sum(vals) / len(vals), 1) if vals else None

        mttd_avg = avg(mttd_vals)
        mttr_avg = avg(mttr_vals)
        mttc_avg = avg(mttc_vals)

        # Breaches: any metric exceeding its target
        breaches = sum(
            1
            for i in items
            if (
                (i["mttd"] is not None and i["mttd"] > targets.get("mttd_target", 9999))
                or (i["mttr"] is not None and i["mttr"] > targets.get("mttr_target", 9999))
                or (i["mttc"] is not None and i["mttc"] > targets.get("mttc_target", 9999))
            )
        )

        per_severity[sev] = {
            "total": len(items),
            "breaches": breaches,
            "breach_rate": round(breaches / len(items) * 100, 1) if items else 0.0,
            "mttd_avg": mttd_avg,
            "mttr_avg": mttr_avg,
            "mttc_avg": mttc_avg,
            "mttd_target": targets.get("mttd_target"),
            "mttr_target": targets.get("mttr_target"),
            "mttc_target": targets.get("mttc_target"),
        }

    # Overall aggregates
    all_items = [i for items in buckets.values() for i in items]
    all_mttd = [i["mttd"] for i in all_items if i["mttd"] is not None]
    all_mttr = [i["mttr"] for i in all_items if i["mttr"] is not None]
    all_mttc = [i["mttc"] for i in all_items if i["mttc"] is not None]
    total_breaches = sum(s["breaches"] for s in per_severity.values())
    total_alerts = sum(s["total"] for s in per_severity.values())

    # How many alerts exist in the window at all, independent of whether any
    # of them has a lifecycle event. The page rendered "Total Alerts 0"
    # directly above a panel reading "(0 / 9)" -- two counts of the same
    # tenant over the same window, disagreeing, because one counts alerts
    # and the other counts alerts *with SLA data*. Both are now reported,
    # named for what they count.
    alerts_in_window = int(
        await db.scalar(select(func.count()).select_from(Alert).where(Alert.tenant_id == tenant_id, Alert.created_at >= since)) or 0
    )

    overall = {
        #: Alerts with at least one `alert_sla_events` row. Not the tenant's
        #: alert count -- see `alerts_in_window`.
        "total_alerts": total_alerts,
        "alerts_in_window": alerts_in_window,
        #: False when no alert in the window is SLA-measurable. Every figure
        #: below is then undefined rather than good: a breach rate of 0%
        #: over zero measurable alerts reads as perfect compliance, and
        #: `alert_sla_events` is empty on any deployment where no analyst
        #: has acknowledged or dispositioned anything. `sla_events.py`
        #: explains why the pipeline does not write these itself.
        "measured": total_alerts > 0,
        "total_breaches": total_breaches,
        "breach_rate": round(total_breaches / total_alerts * 100, 1) if total_alerts else 0.0,
        "mttd_avg": round(sum(all_mttd) / len(all_mttd), 1) if all_mttd else None,
        "mttr_avg": round(sum(all_mttr) / len(all_mttr), 1) if all_mttr else None,
        "mttc_avg": round(sum(all_mttc) / len(all_mttc), 1) if all_mttc else None,
    }

    out: dict[str, Any] = {
        "period_days": days,
        "computed_at": datetime.utcnow().isoformat(),
        "overall": overall,
        "per_severity": per_severity,
    }
    if get_settings().AISOC_FEATURE_KPI_BAR:
        kpi_targets = await load_kpi_bar_targets(db, tenant_id)
        out["kpi_bar"] = await _compute_kpi_bar(db, tenant_id, since, kpi_targets)
    else:
        out["kpi_bar"] = None
    return out
