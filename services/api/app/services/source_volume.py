"""How much each source sends, and where the month is heading.

Ingest volume decides what a SIEM costs to run and what a renewal costs, and
the per-source split is what an operator can act on: the source that sends
40% of the bytes and raises 2% of the alerts is the one to filter first.

What is measured
----------------
Rows in `aisoc.raw_events`, grouped by `connector_type`:

* `events`: rows stored. The table is a `ReplacingMergeTree`, so a replayed
  event is two rows until a background merge collapses them, exactly as
  `usage_metering.EVENTS_INGESTED` says of the same table.
* `bytes`: `length(raw_payload) + length(ocsf_json)`, the uncompressed size
  of what was stored for each event. Not the bytes on disk (ClickHouse
  compresses both columns with ZSTD) and not the bytes on the wire; it is
  the volume a per-GB ingest price is normally quoted against.

The forecast
------------
Month-to-date bytes divided by the days elapsed this month (today counted as
a full day) and multiplied by the days in the month. A straight line, stated
as one: it is wrong for a source that just started or just stopped, and the
response carries the method so nobody mistakes it for a model.

No pricing, for the same reason `usage_metering` has none: what a gigabyte
costs is the operator's contract, not something this code should assume.

Without a lake the answer is `None`, rendered as "not measured", never `0`.
"""

from __future__ import annotations

import calendar
import logging
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from app.db.clickhouse import LakeQueryError, LakeQueryNotConfiguredError, execute_lake_query
from app.db.clickhouse import lake_is_configured

logger = logging.getLogger(__name__)

__all__ = ["FORECAST_METHOD", "SOURCE_VOLUME_SQL", "SourceVolume", "VolumeReport", "source_volume_report"]

FORECAST_METHOD = (
    "Month-to-date bytes divided by the days elapsed this month (today counted as a full day), "
    "multiplied by the days in the month. A straight line: wrong for a source that just started or stopped."
)

#: One scan, grouped by source and day, over whichever is earlier: the start
#: of the requested window or the first of this month (the forecast needs the
#: whole month-to-date even when the window is shorter).
SOURCE_VOLUME_SQL = (
    "SELECT connector_type, toDate(ingest_time) AS day, count() AS events, "
    "sum(length(raw_payload) + length(ocsf_json)) AS bytes "
    "FROM aisoc.raw_events "
    "WHERE tenant_id = %(tenant_id)s AND ingest_time >= %(start)s AND ingest_time < %(end)s "
    "GROUP BY connector_type, day"
)

_GB = 1024**3


@dataclass(frozen=True)
class SourceVolume:
    source: str
    events: int
    bytes: int
    gigabytes: float
    share_of_bytes: float
    month_to_date_bytes: int
    forecast_month_bytes: int
    forecast_month_gigabytes: float

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VolumeReport:
    window_days: int
    month: str
    days_elapsed: int
    days_in_month: int
    total_bytes: int
    forecast_month_bytes: int
    sources: list[SourceVolume]


def _forecast(mtd: int, days_elapsed: int, days_in_month: int) -> int:
    return round(mtd / days_elapsed * days_in_month) if days_elapsed else 0


def build_report(rows: list[tuple[Any, Any, Any, Any]], *, today: date, window_days: int) -> VolumeReport:
    """The report from `(source, day, events, bytes)` rows. Pure, for testing."""
    window_start = today - timedelta(days=window_days - 1)
    month_start = today.replace(day=1)
    days_in_month = calendar.monthrange(today.year, today.month)[1]
    days_elapsed = today.day

    events: dict[str, int] = {}
    volume: dict[str, int] = {}
    mtd: dict[str, int] = {}
    for source, day, n_events, n_bytes in rows:
        name = str(source or "") or "(no connector type)"
        d = day if isinstance(day, date) else date.fromisoformat(str(day))
        if window_start <= d <= today:
            events[name] = events.get(name, 0) + int(n_events)
            volume[name] = volume.get(name, 0) + int(n_bytes)
        if month_start <= d <= today:
            mtd[name] = mtd.get(name, 0) + int(n_bytes)

    total = sum(volume.values())
    sources = []
    for name in sorted(set(volume) | set(mtd), key=lambda n: (-volume.get(n, 0), n)):
        forecast = _forecast(mtd.get(name, 0), days_elapsed, days_in_month)
        sources.append(
            SourceVolume(
                source=name,
                events=events.get(name, 0),
                bytes=volume.get(name, 0),
                gigabytes=round(volume.get(name, 0) / _GB, 3),
                share_of_bytes=round(volume.get(name, 0) / total, 4) if total else 0.0,
                month_to_date_bytes=mtd.get(name, 0),
                forecast_month_bytes=forecast,
                forecast_month_gigabytes=round(forecast / _GB, 3),
            )
        )
    return VolumeReport(
        window_days=window_days,
        month=month_start.strftime("%Y-%m"),
        days_elapsed=days_elapsed,
        days_in_month=days_in_month,
        total_bytes=total,
        forecast_month_bytes=sum(s.forecast_month_bytes for s in sources),
        sources=sources,
    )


async def source_volume_report(tenant_id: uuid.UUID, *, window_days: int = 30, now: datetime | None = None) -> VolumeReport | None:
    """Per-source volume over the window and this month, or `None` without a lake."""
    if not lake_is_configured():
        return None
    now = now or datetime.now(UTC)
    today = now.date()
    start_day = min(today - timedelta(days=window_days - 1), today.replace(day=1))
    start = datetime(start_day.year, start_day.month, start_day.day, tzinfo=UTC)
    end = datetime(today.year, today.month, today.day, tzinfo=UTC) + timedelta(days=1)
    try:
        result = await execute_lake_query(
            SOURCE_VOLUME_SQL,
            params={"tenant_id": str(tenant_id), "start": start, "end": end},
        )
    except (LakeQueryError, LakeQueryNotConfiguredError) as exc:
        # Not measured, not zero; logged because a deployed lake that does
        # not answer is an operational fault.
        logger.warning("source_volume.lake_unavailable tenant=%s error=%s", tenant_id, exc)
        return None
    return build_report([tuple(row) for row in result.rows], today=today, window_days=window_days)
