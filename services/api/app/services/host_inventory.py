"""Which machines send telemetry, through which collectors, and which went quiet.

The alert view lists the hosts that alerted. A host that sends telemetry and
never alerts is invisible there, so "is every machine reporting?" had no
answer short of hand-written lake queries. This answers it from the lake:

* **hosts**: every host name that sent an event in the window, with its event
  count, first and last event, the sources and collectors it came through and
  the alerts that name it. Names are compared without case inside a tenant
  (the same Windows machine arrives as WS-01 and ws-01) and never across
  tenants: two customers' WS-01 are two machines.
* **collectors**: the forwarders that relayed events (an inbox or syslog
  token's label, stamped on ingest as ``metadata.collector.name``), with how
  many hosts each relayed for. A collector is not one of its hosts.
* **expected sources**: hosts and collectors an operator registered as
  expected to report. Each is ``reporting``; ``quiet`` (past its threshold but
  within three times its own usual gap, which for a source that logs every
  few hours is normal); ``stale`` (past both); or ``silent`` (nothing in the
  seven-day look-back). The usual gap is the look-back divided by the number
  of hours it logged in, so a low-volume source is judged against itself.

Every lake query binds the tenant; the MSSP view takes a resolved portfolio
scope and groups by tenant before it counts.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.clickhouse import execute_lake_query
from app.services.org_scope import PortfolioScope, require_scope

LAKE_TABLE = "aisoc.raw_events"
#: How far back an expected source's usual rhythm and last line are read.
LOOKBACK = timedelta(days=7)
#: A source past its threshold is quiet, not stale, until this many usual gaps.
QUIET_GAPS = 3
MAX_HOSTS = 1000

_COLLECTOR = "JSONExtractString(ocsf_json, 'metadata', 'collector', 'name')"

_HOSTS_SQL = f"""
    SELECT lower(src_hostname) AS key, any(src_hostname) AS host, count() AS events,
           min(event_time) AS first_seen, max(event_time) AS last_seen,
           groupUniqArray(10)(connector_type) AS sources,
           arrayFilter(x -> x != '', groupUniqArray(10)({_COLLECTOR})) AS collectors
      FROM {LAKE_TABLE}
     WHERE tenant_id = %(tenant_id)s AND event_time >= %(since)s AND src_hostname != ''
       AND (%(q)s = '' OR positionCaseInsensitive(src_hostname, %(q)s) > 0)
     GROUP BY key
     ORDER BY last_seen DESC
     LIMIT %(limit)s
"""
_TOTALS_SQL = f"""
    SELECT uniqExactIf(lower(src_hostname), src_hostname != '') AS hosts,
           count() AS events,
           countIf(src_hostname = '') AS events_without_host
      FROM {LAKE_TABLE}
     WHERE tenant_id = %(tenant_id)s AND event_time >= %(since)s
"""
_COLLECTORS_SQL = f"""
    SELECT {_COLLECTOR} AS name, any(JSONExtractString(ocsf_json, 'metadata', 'collector', 'kind')) AS kind,
           uniqExactIf(lower(src_hostname), src_hostname != '') AS hosts, count() AS events, max(event_time) AS last_seen
      FROM {LAKE_TABLE}
     WHERE tenant_id = %(tenant_id)s AND event_time >= %(since)s AND {_COLLECTOR} != ''
     GROUP BY name
     ORDER BY last_seen DESC
     LIMIT 200
"""
_RHYTHM_SQL = f"""
    SELECT 'host' AS kind, lower(src_hostname) AS key, max(event_time) AS last_seen,
           uniqExact(toStartOfHour(event_time)) AS active_hours
      FROM {LAKE_TABLE}
     WHERE tenant_id = %(tenant_id)s AND event_time >= %(since)s AND lower(src_hostname) IN %(hosts)s
     GROUP BY key
    UNION ALL
    SELECT 'collector' AS kind, lower({_COLLECTOR}) AS key, max(event_time) AS last_seen,
           uniqExact(toStartOfHour(event_time)) AS active_hours
      FROM {LAKE_TABLE}
     WHERE tenant_id = %(tenant_id)s AND event_time >= %(since)s AND lower({_COLLECTOR}) IN %(collectors)s
     GROUP BY key
"""
_PORTFOLIO_SQL = f"""
    SELECT tenant_id, uniqExactIf(lower(src_hostname), src_hostname != '') AS hosts, count() AS events,
           uniqExactIf({_COLLECTOR}, {_COLLECTOR} != '') AS collectors, max(event_time) AS last_seen
      FROM {LAKE_TABLE}
     WHERE tenant_id IN %(tenant_ids)s AND event_time >= %(since)s
     GROUP BY tenant_id
"""

_ALERTS_SQL = text("""
    SELECT lower(CASE WHEN jsonb_typeof(h) = 'string' THEN h #>> '{}' ELSE coalesce(h ->> 'name', h ->> 'hostname') END) AS key,
           count(*) AS alerts
      FROM alerts a, jsonb_array_elements(coalesce(a.affected_hosts, '[]'::jsonb)) AS h
     WHERE a.tenant_id = :t AND a.created_at >= :since
     GROUP BY 1
""")
_EXPECTED_SQL = text("""
    SELECT id::text AS id, kind, name, stale_after_minutes, note, created_at
      FROM expected_telemetry_sources WHERE tenant_id = :t ORDER BY kind, lower(name)
""")
_INSERT_EXPECTED_SQL = text("""
    INSERT INTO expected_telemetry_sources (tenant_id, kind, name, stale_after_minutes, note, created_by)
    VALUES (:t, :kind, :name, :stale, :note, :by)
    ON CONFLICT (tenant_id, kind, lower(name)) DO NOTHING
    RETURNING id::text AS id
""")
_DELETE_EXPECTED_SQL = text("DELETE FROM expected_telemetry_sources WHERE tenant_id = :t AND id = CAST(:id AS uuid) RETURNING id")
_PORTFOLIO_EXPECTED_SQL = text(
    "SELECT tenant_id, count(*) AS n FROM expected_telemetry_sources WHERE tenant_id = ANY(:ids) GROUP BY tenant_id"
)


class DuplicateExpected(ValueError):
    pass


def _rows(result: Any) -> list[dict[str, Any]]:
    columns = list(result.columns or [])
    return [dict(zip(columns, row, strict=False)) for row in result.rows or []]


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()
    return str(value)


def _aware(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    return None


def _status(row: dict[str, Any] | None, stale_after: int, now: datetime) -> tuple[str, str, dict[str, Any]]:
    last = _aware(row.get("last_seen")) if row else None
    if row is None or last is None:
        return "silent", "Nothing received in the last 7 days.", {"last_seen": None, "usual_gap_minutes": None}
    since_minutes = (now - last).total_seconds() / 60
    active_hours = int(row.get("active_hours") or 0)
    usual_gap = (LOOKBACK.total_seconds() / 60) / active_hours if active_hours else None
    facts = {
        "last_seen": _iso(last),
        "minutes_since_last": round(since_minutes),
        "usual_gap_minutes": round(usual_gap) if usual_gap else None,
    }
    if since_minutes <= stale_after:
        return "reporting", f"Last event {round(since_minutes)} minutes ago, within the {stale_after}-minute threshold.", facts
    if usual_gap is not None and since_minutes <= QUIET_GAPS * usual_gap:
        return (
            "quiet",
            f"Past its {stale_after}-minute threshold, but it usually logs about every {round(usual_gap)} minutes, "
            "so this is within its normal rhythm.",
            facts,
        )
    return "stale", f"No event for {round(since_minutes)} minutes: past its threshold and its usual rhythm.", facts


async def _expected(db: AsyncSession, tenant_id: uuid.UUID, now: datetime) -> list[dict[str, Any]]:
    registered = [dict(r) for r in (await db.execute(_EXPECTED_SQL, {"t": tenant_id})).mappings().all()]
    if not registered:
        return []
    hosts = tuple({r["name"].lower() for r in registered if r["kind"] == "host"}) or ("",)
    collectors = tuple({r["name"].lower() for r in registered if r["kind"] == "collector"}) or ("",)
    rhythm = _rows(
        await execute_lake_query(
            _RHYTHM_SQL, params={"tenant_id": str(tenant_id), "since": now - LOOKBACK, "hosts": hosts, "collectors": collectors}
        )
    )
    by_key = {(r["kind"], r["key"]): r for r in rhythm}
    out = []
    for r in registered:
        status, explanation, facts = _status(by_key.get((r["kind"], r["name"].lower())), int(r["stale_after_minutes"]), now)
        out.append(
            {
                "id": r["id"],
                "kind": r["kind"],
                "name": r["name"],
                "stale_after_minutes": int(r["stale_after_minutes"]),
                "note": r["note"],
                "status": status,
                "explanation": explanation,
                **facts,
            }
        )
    return out


async def inventory(
    db: AsyncSession, tenant_id: uuid.UUID, *, hours: int = 24, q: str = "", limit: int = 200, now: datetime | None = None
) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    since = now - timedelta(hours=hours)
    params = {"tenant_id": str(tenant_id), "since": since}
    hosts = _rows(await execute_lake_query(_HOSTS_SQL, params={**params, "q": q.strip(), "limit": min(limit, MAX_HOSTS)}))
    totals = _rows(await execute_lake_query(_TOTALS_SQL, params=params))
    collectors = _rows(await execute_lake_query(_COLLECTORS_SQL, params=params))
    alerts = {
        str(r["key"]): int(r["alerts"])
        for r in (await db.execute(_ALERTS_SQL, {"t": tenant_id, "since": since})).mappings().all()
        if r["key"]
    }
    expected = await _expected(db, tenant_id, now)
    total = totals[0] if totals else {"hosts": 0, "events": 0, "events_without_host": 0}
    return {
        "window_hours": hours,
        "totals": {
            "hosts": int(total["hosts"]),
            "events": int(total["events"]),
            "events_without_host": int(total["events_without_host"]),
            "collectors": len(collectors),
            "expected": len(expected),
            **{s: sum(1 for e in expected if e["status"] == s) for s in ("reporting", "quiet", "stale", "silent")},
        },
        "hosts": [
            {
                "host": h["host"],
                "events": int(h["events"]),
                "first_seen": _iso(h["first_seen"]),
                "last_seen": _iso(h["last_seen"]),
                "sources": sorted(h["sources"]),
                "collectors": sorted(h["collectors"]),
                "alerts": alerts.get(str(h["key"]), 0),
                "explore": f"/explore?host={quote(str(h['host']), safe='')}",
            }
            for h in hosts
        ],
        "collectors": [
            {
                "name": c["name"],
                "kind": c["kind"] or None,
                "hosts": int(c["hosts"]),
                "events": int(c["events"]),
                "last_seen": _iso(c["last_seen"]),
            }
            for c in collectors
        ],
        "expected": expected,
    }


async def add_expected(
    db: AsyncSession, tenant_id: uuid.UUID, user_id: uuid.UUID, *, kind: str, name: str, stale_after_minutes: int, note: str = ""
) -> str:
    row = (
        await db.execute(
            _INSERT_EXPECTED_SQL,
            {"t": tenant_id, "kind": kind, "name": name.strip(), "stale": stale_after_minutes, "note": note.strip(), "by": user_id},
        )
    ).first()
    if row is None:
        raise DuplicateExpected(name)
    return str(row.id)


async def remove_expected(db: AsyncSession, tenant_id: uuid.UUID, expected_id: str) -> bool:
    try:
        uuid.UUID(expected_id)
    except ValueError:
        return False
    return (await db.execute(_DELETE_EXPECTED_SQL, {"t": tenant_id, "id": expected_id})).first() is not None


async def portfolio(db: AsyncSession, scope: PortfolioScope, *, hours: int = 24) -> dict[str, Any]:
    """Per customer, never merged: the same host name in two tenants is two hosts."""
    ids = [str(t) for t in require_scope(scope)]
    now = datetime.now(UTC)
    rows = _rows(await execute_lake_query(_PORTFOLIO_SQL, params={"tenant_ids": tuple(ids), "since": now - timedelta(hours=hours)}))
    by_tenant = {str(r["tenant_id"]): r for r in rows}
    expected = {str(r.tenant_id): int(r.n) for r in (await db.execute(_PORTFOLIO_EXPECTED_SQL, {"ids": [uuid.UUID(i) for i in ids]})).all()}
    names = {
        str(r.id): str(r.name)
        for r in (await db.execute(text("SELECT id, name FROM tenants WHERE id = ANY(:ids)"), {"ids": [uuid.UUID(i) for i in ids]})).all()
    }
    tenants = []
    for t in ids:
        r = by_tenant.get(t, {})
        statuses = [e["status"] for e in await _expected(db, uuid.UUID(t), now)] if expected.get(t) else []
        tenants.append(
            {
                "tenant_id": t,
                "tenant_name": names.get(t, ""),
                "hosts": int(r.get("hosts") or 0),
                "events": int(r.get("events") or 0),
                "collectors": int(r.get("collectors") or 0),
                "last_seen": _iso(r.get("last_seen")),
                "expected": expected.get(t, 0),
                "stale": statuses.count("stale"),
                "silent": statuses.count("silent"),
            }
        )
    tenants.sort(key=lambda x: (x["hosts"] == 0, x["tenant_name"]))
    return {
        "window_hours": hours,
        "totals": {
            "tenants": len(tenants),
            "hosts": sum(t["hosts"] for t in tenants),
            "tenants_without_telemetry": sum(1 for t in tenants if t["events"] == 0),
        },
        "tenants": tenants,
    }
