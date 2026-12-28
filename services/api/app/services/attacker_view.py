"""What an AI attack agent would find on this tenant, re-read on a schedule.

An agent re-reads its target's surface continuously, so the day a service
starts answering without a login, or an undeclared endpoint appears and is
asked for, is the day it is found. This re-reads the same surface for a
tenant that turns it on, from the three views that already exist:

* the exposure score (``agentic_exposure``): assets in the critical or high
  band;
* the missing-login sweep (``auth_sweep``): services that answered without a
  login. The sweep is re-run first when the tenant asks for it and the
  deployment allows active probing;
* shadow API discovery (``shadow_apis``): undeclared endpoints an AI agent
  asked for, and undeclared sensitive paths.

Each run is a snapshot. An item in this snapshot that was not in the one
before raises one alert, so what changed is what an analyst sees, not the
whole surface every day. The first snapshot is the baseline and raises
nothing. A view that could not be read (no lake, probing off) is recorded
as not read, and its items are carried over from the previous snapshot, so a
lake outage neither raises nor clears anything.

This reads and asks; it never attacks. No traffic is sent anywhere except
the sweep's one read-only question per service, under the sweep's own rules.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.alert import Alert
from app.services import agentic_exposure, auth_sweep, shadow_apis

RULE_PREFIX = "agentic-attacker-view"
SNAPSHOTS_KEPT = 30
SEVERITY = {"no_auth": "critical", "exposure": "high", "shadow_api": "high"}

_SETTINGS_SQL = text(
    "SELECT enabled, interval_hours, run_sweep, last_run_at FROM attacker_view_settings WHERE tenant_id = CAST(:t AS uuid)"
)
_UPSERT_SETTINGS_SQL = text(
    "INSERT INTO attacker_view_settings (tenant_id, enabled, interval_hours, run_sweep, updated_by, updated_at) "
    "VALUES (CAST(:t AS uuid), :enabled, :hours, :sweep, :by, now()) "
    "ON CONFLICT (tenant_id) DO UPDATE SET enabled = EXCLUDED.enabled, interval_hours = EXCLUDED.interval_hours, "
    "run_sweep = EXCLUDED.run_sweep, updated_by = EXCLUDED.updated_by, updated_at = now()"
)
_TOUCH_SQL = text(
    "INSERT INTO attacker_view_settings (tenant_id, last_run_at) VALUES (CAST(:t AS uuid), :at) "
    "ON CONFLICT (tenant_id) DO UPDATE SET last_run_at = EXCLUDED.last_run_at"
)
_LAST_SQL = text(
    "SELECT id, taken_at, items, summary FROM attacker_view_snapshots WHERE tenant_id = CAST(:t AS uuid) ORDER BY taken_at DESC LIMIT 1"
)
_INSERT_SNAPSHOT_SQL = text(
    "INSERT INTO attacker_view_snapshots (tenant_id, taken_at, items, summary) "
    "VALUES (CAST(:t AS uuid), :at, CAST(:items AS jsonb), CAST(:summary AS jsonb)) RETURNING id"
)
_PRUNE_SQL = text(
    "DELETE FROM attacker_view_snapshots WHERE tenant_id = CAST(:t AS uuid) AND id NOT IN ("
    "SELECT id FROM attacker_view_snapshots WHERE tenant_id = CAST(:t AS uuid) ORDER BY taken_at DESC LIMIT :keep)"
)


class SettingsError(ValueError):
    pass


async def get_settings(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    row = (await db.execute(_SETTINGS_SQL, {"t": str(tenant_id)})).first()
    if row is None:
        return {"enabled": False, "interval_hours": 24, "run_sweep": True, "last_run_at": None}
    return {
        "enabled": bool(row[0]),
        "interval_hours": int(row[1]),
        "run_sweep": bool(row[2]),
        "last_run_at": row[3].isoformat() if row[3] else None,
    }


async def set_settings(
    db: AsyncSession, tenant_id: uuid.UUID, *, enabled: bool, interval_hours: int, run_sweep: bool, updated_by: uuid.UUID | None
) -> dict[str, Any]:
    if not 1 <= interval_hours <= 168:
        raise SettingsError("interval_hours is between 1 and 168")
    await db.execute(
        _UPSERT_SETTINGS_SQL,
        {"t": str(tenant_id), "enabled": enabled, "hours": interval_hours, "sweep": run_sweep, "by": updated_by},
    )
    return await get_settings(db, tenant_id)


def _exposure_items(body: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "key": f"exposure:{a['value']}",
            "kind": "exposure",
            "title": f"{a['value']} is in the {a['band']} band ({a['score']} points)",
            "detail": "; ".join(f"+{r['points']} {r['factor']}: {r['detail']}" for r in a["reasons"])[:600],
        }
        for a in body["assets"]
        if a["band"] in ("critical", "high")
    ]


def _sweep_items(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "key": f"no_auth:{f['target']}:{f['port']}",
            "kind": "no_auth",
            "title": f"{f['service']} on {f['target']}:{f['port']} answers without a login",
            "detail": f["evidence"],
        }
        for f in findings
        if f["state"] == "no_auth"
    ]


def _shadow_items(body: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for e in body["endpoints"]:
        if e["documented"] or not (e["agent_hits"] or e["sensitive"]):
            continue
        why = f"{e['agent_hits']} request(s) from an AI agent" if e["agent_hits"] else f"sensitive: {e['sensitive']}"
        out.append(
            {
                "key": f"shadow_api:{e['host']}{e['path_template']}",
                "kind": "shadow_api",
                "title": f"Undeclared endpoint {e['host']}{e['path_template']}",
                "detail": f"{why}; {e['hits']} request(s), {e['refused']} refused",
            }
        )
    return out


def _key(tenant_id: uuid.UUID, item_key: str, snapshot_id: str) -> str:
    # The snapshot that first saw it is part of the key, so an item that goes
    # away and comes back raises again rather than colliding with the old alert.
    digest = hashlib.sha256(f"{tenant_id}:{item_key}:{snapshot_id}".encode()).hexdigest()
    return f"attacker-view:{digest[:64]}"


async def run(db: AsyncSession, tenant_id: uuid.UUID, *, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    cfg = await get_settings(db, tenant_id)
    previous = (await db.execute(_LAST_SQL, {"t": str(tenant_id)})).first()
    previous_items: list[dict[str, Any]] = list(previous[2]) if previous else []
    by_kind_before: dict[str, list[dict[str, Any]]] = {}
    for item in previous_items:
        by_kind_before.setdefault(item["kind"], []).append(item)

    views: dict[str, str] = {}
    items: list[dict[str, Any]] = []

    if cfg["run_sweep"] and settings.AISOC_EASM_ACTIVE_SCAN_ENABLED:
        await auth_sweep.sweep(db, tenant_id, now=now)
        views["sweep"] = "re-run"
    else:
        views["sweep"] = "last recorded answers (not re-run)"
    items += _sweep_items(await auth_sweep.findings(db, tenant_id))

    items += _exposure_items(await agentic_exposure.score(db, tenant_id, limit=500))
    views["exposure"] = "read"

    shadow = await shadow_apis.discover(db, tenant_id, days=7, now=now)
    if shadow["status"] == "measured":
        items += _shadow_items(shadow)
        views["shadow_apis"] = "read"
    else:
        items += by_kind_before.get("shadow_api", [])
        views["shadow_apis"] = f"not read, previous items carried over: {shadow['reason']}"

    seen = {i["key"] for i in previous_items}
    current = {i["key"] for i in items}
    baseline = previous is None
    new = [] if baseline else [i for i in items if i["key"] not in seen]
    gone = [] if baseline else sorted(seen - current)

    summary = {"items": len(items), "new": len(new), "gone": len(gone), "baseline": baseline, "views": views}
    snapshot_id = (
        await db.execute(
            _INSERT_SNAPSHOT_SQL,
            {"t": str(tenant_id), "at": now, "items": json.dumps(items), "summary": json.dumps(summary)},
        )
    ).scalar_one()
    alerts = []
    for item in new:
        alert = Alert(
            tenant_id=tenant_id,
            title=f"New for an attacker: {item['title']}",
            description=(
                f"{item['title']}.\n{item['detail']}\n\nIt was not in the previous attacker's-eye snapshot. "
                "An AI attack agent re-reads this surface continuously and finds a change like this the day it appears."
            ),
            severity=SEVERITY[item["kind"]],
            status="new",
            category="exposure",
            connector_type="attacker-view",
            rule_id=f"{RULE_PREFIX}:{item['kind']}",
            rule_name="Attacker's-eye view: newly reachable",
            entities=[{"type": "exposure", "value": item["key"]}],
            raw_event={"attacker_view": {**item, "snapshot_id": str(snapshot_id)}},
            tags=["agentic", "attacker-view", item["kind"]],
            idempotency_key=_key(tenant_id, item["key"], str(snapshot_id)),
            event_time=now,
            first_seen=now,
            last_seen=now,
        )
        db.add(alert)
        alerts.append(alert)
    await db.flush()
    await db.execute(_PRUNE_SQL, {"t": str(tenant_id), "keep": SNAPSHOTS_KEPT})
    await db.execute(_TOUCH_SQL, {"t": str(tenant_id), "at": now})
    return {
        "snapshot_id": str(snapshot_id),
        "taken_at": now.isoformat(),
        **summary,
        "new_items": new,
        "gone_keys": gone,
        "alert_ids": [str(a.id) for a in alerts],
    }


async def run_if_due(db: AsyncSession, tenant_id: uuid.UUID, *, now: datetime | None = None) -> dict[str, Any] | None:
    now = now or datetime.now(UTC)
    cfg = await get_settings(db, tenant_id)
    if not cfg["enabled"]:
        return None
    last = datetime.fromisoformat(cfg["last_run_at"]) if cfg["last_run_at"] else None
    if last and now - last < timedelta(hours=cfg["interval_hours"]):
        return None
    return await run(db, tenant_id, now=now)


async def latest(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    cfg = await get_settings(db, tenant_id)
    row = (await db.execute(_LAST_SQL, {"t": str(tenant_id)})).first()
    if row is None:
        return {"settings": cfg, "snapshot": None}
    return {
        "settings": cfg,
        "snapshot": {"id": str(row[0]), "taken_at": row[1].isoformat(), "items": row[2], "summary": row[3]},
    }
