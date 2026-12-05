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

from datetime import datetime

from app.workforce_store import _parse_timestamp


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
