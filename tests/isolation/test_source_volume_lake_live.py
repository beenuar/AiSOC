"""Per-source ingest volume, read from a real ClickHouse.

`app.services.source_volume` groups `aisoc.raw_events` by `connector_type`
and day and sums the stored payload sizes. What a stub cannot show, and this
does: that the statement runs against the deployed DDL, that `length()` of
the two payload columns is the byte count the report claims, and that a
second tenant's rows in the same table are not counted.

The table is created from `services/api/clickhouse/001_init.sql`, the same
way `test_backtest_lake_live.py` does, and the read is the production
`source_volume_report` through the real `execute_lake_query`.

`SOURCE_VOLUME_LAKE_LIVE_REQUIRED=1` turns an unreachable warehouse into a
failure; `isolation-live.yml` sets it.
"""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import os
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NoReturn

import pytest
from service_packages import service_app_tree

REPO_ROOT = Path(__file__).resolve().parents[2]
ENTRY_POINT = "app.services.source_volume"

CLICKHOUSE_HOST = os.getenv("ISOLATION_CLICKHOUSE_HOST") or os.getenv("CLICKHOUSE_HOST") or "localhost"
CLICKHOUSE_PORT = int(os.getenv("ISOLATION_CLICKHOUSE_PORT") or os.getenv("CLICKHOUSE_PORT") or "9000")
os.environ["CLICKHOUSE_HOST"] = CLICKHOUSE_HOST
os.environ["CLICKHOUSE_PORT"] = str(CLICKHOUSE_PORT)

REQUIRED = os.getenv("SOURCE_VOLUME_LAKE_LIVE_REQUIRED", "").strip() not in ("", "0", "false")

TENANT = uuid.UUID("aaaaaaaa-0000-4000-8000-0000000050a1")
OTHER = uuid.UUID("bbbbbbbb-0000-4000-8000-0000000050b2")

#: `(tenant, connector, hours ago, raw_payload bytes, ocsf_json bytes)`.
SEED: tuple[tuple[uuid.UUID, str, int, int, int], ...] = (
    (TENANT, "okta_system_log", 1, 100, 50),
    (TENANT, "okta_system_log", 2, 100, 50),
    (TENANT, "aws_cloudtrail", 3, 1000, 0),
    # Another tenant's rows, much larger, in the same table and window.
    (OTHER, "okta_system_log", 1, 9999, 1),
)


def _unavailable(detail: str) -> NoReturn:
    if REQUIRED:
        pytest.fail(f"SOURCE_VOLUME_LAKE_LIVE_REQUIRED is set and {detail}")
    pytest.skip(detail)
    raise AssertionError("unreachable")


def _raw_events_ddl() -> str:
    """The deployed DDL up to `ORDER BY`, without TTL, SETTINGS or indexes."""
    sql = (REPO_ROOT / "services/api/clickhouse/001_init.sql").read_text(encoding="utf-8")
    match = re.search(r"(CREATE TABLE IF NOT EXISTS aisoc\.raw_events.*?ORDER BY \([^)]*\))", sql, re.DOTALL)
    assert match, "could not find the raw_events DDL; this test must not invent one"
    return "\n".join(line for line in match.group(1).splitlines() if not line.strip().startswith(("INDEX ", "--")))


@pytest.fixture(scope="module")
def clickhouse_client() -> Any:
    if importlib.util.find_spec("clickhouse_driver") is None:  # pragma: no cover - environment-specific
        _unavailable("clickhouse-driver is not installed")

    import clickhouse_driver  # noqa: PLC0415 - soft dependency, probed on the line above

    try:
        client = clickhouse_driver.Client(
            host=CLICKHOUSE_HOST,
            port=CLICKHOUSE_PORT,
            user=os.getenv("CLICKHOUSE_USER", "default"),
            password=os.getenv("CLICKHOUSE_PASSWORD", ""),
            connect_timeout=5,
        )
        client.execute("SELECT 1")
    except Exception as exc:  # noqa: BLE001 - absence is a skip unless the job requires the store
        _unavailable(f"no ClickHouse at {CLICKHOUSE_HOST}:{CLICKHOUSE_PORT} ({type(exc).__name__}: {exc})")
        raise exc from None
    return client


@pytest.fixture(scope="module")
def seeded(clickhouse_client: Any) -> Any:
    client = clickhouse_client
    client.execute("CREATE DATABASE IF NOT EXISTS aisoc")
    client.execute("DROP TABLE IF EXISTS aisoc.raw_events")
    client.execute(_raw_events_ddl())
    now = datetime.now(UTC)
    rows = [
        {
            "tenant_id": tenant,
            "event_time": now - timedelta(hours=hours),
            "ingest_time": now - timedelta(hours=hours),
            "connector_type": connector,
            "raw_payload": "r" * payload,
            "ocsf_json": "o" * ocsf,
        }
        for tenant, connector, hours, payload, ocsf in SEED
    ]
    client.execute(
        "INSERT INTO aisoc.raw_events (tenant_id, event_time, ingest_time, connector_type, raw_payload, ocsf_json) VALUES",
        rows,
        types_check=True,
    )
    stored = client.execute("SELECT count() FROM aisoc.raw_events")[0][0]
    assert stored == len(SEED), f"seeded {len(SEED)} rows but the warehouse holds {stored}"
    yield client
    client.execute("DROP TABLE IF EXISTS aisoc.raw_events")


@pytest.fixture(scope="module")
def report(seeded: Any) -> Any:
    with service_app_tree("api"):
        try:
            module = importlib.import_module(ENTRY_POINT)
        except ImportError as exc:
            _unavailable(f"{ENTRY_POINT} needs a dependency this environment lacks ({exc})")
        result = asyncio.run(module.source_volume_report(TENANT, window_days=30))
    assert result is not None, "the lake answered nothing; the report must be measured against a live warehouse"
    return result


def test_bytes_are_the_stored_payload_sizes_per_source(report: Any) -> None:
    by = {s.source: s for s in report.sources}
    assert set(by) == {"okta_system_log", "aws_cloudtrail"}
    assert (by["okta_system_log"].events, by["okta_system_log"].bytes) == (2, 300)
    assert (by["aws_cloudtrail"].events, by["aws_cloudtrail"].bytes) == (1, 1000)


def test_another_tenants_rows_are_not_counted(report: Any) -> None:
    assert report.total_bytes == 1300, "another tenant's 10,000 bytes in the same table were counted"


def test_this_month_feeds_the_forecast(report: Any) -> None:
    """Rows from earlier today count; a row seeded into yesterday (near
    midnight UTC) counts only if yesterday is still this month."""
    now = datetime.now(UTC)
    month_start = now.date().replace(day=1)
    expected = sum(
        payload + ocsf
        for tenant, connector, hours, payload, ocsf in SEED
        if tenant == TENANT and connector == "aws_cloudtrail" and (now - timedelta(hours=hours)).date() >= month_start
    )
    cloudtrail = next(s for s in report.sources if s.source == "aws_cloudtrail")
    assert cloudtrail.month_to_date_bytes == expected
