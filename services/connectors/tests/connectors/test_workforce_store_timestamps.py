"""`workforce_devices.last_seen` is a `timestamptz`, so the store must bind a
real datetime, not the ISO string a connector carries.

The device upsert bound `CAST(:last_seen AS timestamptz)` with the raw string
off ``DeviceRecord.last_seen``. Under asyncpg (the engine the scheduler runs)
that parameter is typed as timestamptz, so a `str` is rejected with a
``DataError`` and every device sync carrying a `last_seen` raised — a crash no
test reached because the suite never ran the INSERT through asyncpg. The store
now parses the vendor's ISO-8601 string into an aware datetime at the boundary.
"""

from __future__ import annotations

from datetime import date, datetime

from app.workforce_store import _parse_date, _parse_timestamp


def test_parses_a_z_suffixed_microsecond_timestamp() -> None:
    parsed = _parse_timestamp("2026-12-05T20:41:39.065489Z")
    assert isinstance(parsed, datetime)
    # Aware: asyncpg needs the tz to bind a timestamptz without guessing.
    offset = parsed.utcoffset()
    assert offset is not None
    assert offset.total_seconds() == 0


def test_parses_an_explicit_offset() -> None:
    parsed = _parse_timestamp("2026-12-05T12:00:00+02:00")
    assert isinstance(parsed, datetime)
    offset = parsed.utcoffset()
    assert offset is not None
    assert offset.total_seconds() == 7200


def test_absent_is_none_not_a_crash() -> None:
    assert _parse_timestamp(None) is None
    assert _parse_timestamp("") is None


def test_unparseable_is_none_not_a_crash() -> None:
    # A placeholder must drop to None, never raise mid-sync.
    assert _parse_timestamp("never") is None
    assert _parse_timestamp("N/A") is None


# Worker start_date/end_date are `date` columns, bound the same broken way as
# last_seen was (`CAST(:x AS date)` with a string) -> the same asyncpg DataError
# on the first live HR sync. Parsed to a `datetime.date` (not a datetime: a
# termination date is a calendar date in a jurisdiction, not an instant, so it
# must not be tz-shifted).


def test_parses_a_plain_calendar_date() -> None:
    assert _parse_date("2021-03-01") == date(2021, 3, 1)


def test_takes_the_date_part_without_tz_shifting() -> None:
    # An ISO datetime must yield its literal calendar date, never move a day
    # across a timezone boundary.
    assert _parse_date("2021-03-01T23:30:00Z") == date(2021, 3, 1)


def test_date_absent_is_none() -> None:
    assert _parse_date(None) is None
    assert _parse_date("") is None


def test_date_unparseable_is_none() -> None:
    assert _parse_date("never") is None
    assert _parse_date("N/A") is None
