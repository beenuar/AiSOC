"""The incident-context endpoint's host extraction for the device dimension.

`_alert_hostnames` feeds the host-keyed `workforce_devices` read (issue
#2218). It reads the alert's own row: `entities` is the production field
(the fusion sink writes ``{"type": "host", "value": …}``) and
`affected_hosts` is the demo seeder's, unioned so seeded alerts resolve too.
It must never raise — device context is advisory.
"""

from __future__ import annotations

from typing import Any

import pytest
from app.api.v1.endpoints.graph import _alert_hostnames

TENANT = "11111111-1111-1111-1111-111111111111"
ALERT = "22222222-2222-2222-2222-222222222222"


class _Result:
    def __init__(self, row: dict[str, Any] | None) -> None:
        self._row = row

    def mappings(self) -> _Result:
        return self

    def first(self) -> dict[str, Any] | None:
        return self._row


class _Db:
    def __init__(self, row: dict[str, Any] | None) -> None:
        self.row = row
        self.calls = 0

    async def execute(self, _q: Any, _p: dict[str, Any]) -> _Result:
        self.calls += 1
        return _Result(self.row)


class _ExplodingDb:
    async def execute(self, _q: Any, _p: dict[str, Any]) -> _Result:
        raise RuntimeError("database unavailable")


@pytest.mark.asyncio
async def test_hosts_come_from_entities_and_affected_hosts() -> None:
    db = _Db(
        {
            "entities": [
                {"type": "host", "value": "WS-FIN-04"},
                {"type": "user", "value": "alice"},
                {"type": "host"},  # malformed: no value
                "not-a-dict",
            ],
            "affected_hosts": ["srv-db-01", "  ", 7],
        }
    )
    hosts = await _alert_hostnames(db, ALERT, TENANT)
    assert hosts == ["WS-FIN-04", "srv-db-01"]


@pytest.mark.asyncio
async def test_a_non_uuid_alert_id_is_a_skip_not_a_query() -> None:
    """The graph may still answer for it; this read has no row by construction."""
    db = _Db({"entities": [], "affected_hosts": []})
    assert await _alert_hostnames(db, "not-a-uuid", TENANT) == []
    assert db.calls == 0


@pytest.mark.asyncio
async def test_a_missing_row_yields_no_hosts() -> None:
    assert await _alert_hostnames(_Db(None), ALERT, TENANT) == []


@pytest.mark.asyncio
async def test_a_database_failure_degrades_to_empty_not_raised() -> None:
    assert await _alert_hostnames(_ExplodingDb(), ALERT, TENANT) == []
