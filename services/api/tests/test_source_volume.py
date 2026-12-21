"""Per-source volume and the month-end forecast, from lake rows.

The query itself runs against a real warehouse in
`tests/isolation/test_source_volume_lake_live.py`; this file pins the
arithmetic and the "not measured" contract.
"""

from __future__ import annotations

import uuid
from datetime import date

import pytest
from app.services import source_volume
from app.services.source_volume import build_report

TODAY = date(2026, 12, 10)  # ten days into a 31-day month


def test_share_and_window_totals() -> None:
    rows = [
        ("okta", date(2026, 12, 9), 10, 3000),
        ("cloudtrail", date(2026, 12, 9), 5, 1000),
        # Outside a 7-day window but inside the month.
        ("cloudtrail", date(2026, 12, 2), 1, 500),
    ]
    report = build_report(rows, today=TODAY, window_days=7)
    by = {s.source: s for s in report.sources}
    assert report.total_bytes == 4000
    assert by["okta"].share_of_bytes == 0.75
    assert by["cloudtrail"].bytes == 1000, "a day outside the window was counted in it"
    assert by["cloudtrail"].month_to_date_bytes == 1500, "the forecast must use the whole month to date"
    assert [s.source for s in report.sources] == ["okta", "cloudtrail"], "largest source first"


def test_forecast_is_a_straight_line_over_the_month() -> None:
    rows = [("okta", date(2026, 12, d), 1, 100) for d in range(1, 11)]
    report = build_report(rows, today=TODAY, window_days=30)
    (okta,) = report.sources
    assert okta.month_to_date_bytes == 1000
    assert okta.forecast_month_bytes == 3100  # 1000 / 10 days * 31
    assert (report.days_elapsed, report.days_in_month) == (10, 31)


def test_last_month_does_not_enter_this_months_forecast() -> None:
    rows = [("okta", date(2026, 11, 30), 1, 9_999), ("okta", date(2026, 12, 10), 1, 100)]
    (okta,) = build_report(rows, today=TODAY, window_days=30).sources
    assert okta.bytes == 10_099
    assert okta.month_to_date_bytes == 100


def test_no_rows_is_an_empty_measured_report() -> None:
    report = build_report([], today=TODAY, window_days=30)
    assert report.sources == []
    assert report.total_bytes == 0


@pytest.mark.asyncio
async def test_without_a_lake_volume_is_not_measured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(source_volume, "lake_is_configured", lambda: False)
    assert await source_volume.source_volume_report(uuid.uuid4()) is None


@pytest.mark.asyncio
async def test_an_unreachable_lake_is_not_measured_rather_than_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.db.clickhouse import LakeQueryError

    async def boom(*_a, **_k):
        raise LakeQueryError("connection refused")

    monkeypatch.setattr(source_volume, "lake_is_configured", lambda: True)
    monkeypatch.setattr(source_volume, "execute_lake_query", boom)
    assert await source_volume.source_volume_report(uuid.uuid4()) is None
