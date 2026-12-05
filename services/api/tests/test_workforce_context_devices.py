"""The host-keyed device read: `workforce_devices` must reach triage by hostname.

Issue #2218: migration 131 indexed `lower(hostname)` on `workforce_devices`
and nothing ever issued the query — the table's only reader was keyed on
`owner_email`, so an EDR whose inventory carries no per-device owner
(SentinelOne reports a last-logged-in username, not ownership) could write
rows that no investigation would ever see. The reader under test here is the
host-keyed sibling, and the single most load-bearing assertion in this file
is that a row whose ``owner_email`` is ``NULL`` comes back.
"""

from __future__ import annotations

from typing import Any

import pytest
from app.services.workforce_context import (
    device_narrative_lines,
    get_device_context_for_hosts,
)

TENANT = "11111111-1111-1111-1111-111111111111"


class _Result:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def mappings(self) -> list[dict[str, Any]]:
        return self._rows


class _Session:
    """Records the bind parameters and answers with canned rows."""

    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows
        self.calls: list[dict[str, Any]] = []

    async def execute(self, _query: Any, params: dict[str, Any]) -> _Result:
        self.calls.append(params)
        return _Result(self.rows)


class _ExplodingSession:
    async def execute(self, _query: Any, _params: dict[str, Any]) -> _Result:
        raise RuntimeError("relation does not exist")


def _s1_row(**overrides: Any) -> dict[str, Any]:
    """A SentinelOne-shaped inventory row: real host state, no owner."""
    row = {
        "owner_email": None,
        "hostname": "WS-FIN-04",
        "compliance_state": "non_compliant",
        "os_name": "Windows 11",
        "os_version": "23H2",
        "encrypted": False,
        "edr_agent_health": "degraded",
        "connector_type": "sentinelone",
        "last_seen": "2026-12-04T09:00:00+00:00",
    }
    row.update(overrides)
    return row


@pytest.mark.asyncio
async def test_an_ownerless_device_row_is_returned_by_hostname() -> None:
    """The #2218 pin: no owner_email must not mean invisible to triage."""
    session = _Session([_s1_row()])
    rows = await get_device_context_for_hosts(session, TENANT, ["ws-fin-04"])
    assert len(rows) == 1
    assert rows[0]["hostname"] == "WS-FIN-04"
    assert rows[0]["owner_email"] is None
    assert rows[0]["compliance_state"] == "non_compliant"
    assert rows[0]["match"] == "hostname"


@pytest.mark.asyncio
async def test_hostnames_are_normalised_before_binding() -> None:
    """Lowered, trimmed, deduplicated — the index is on lower(hostname)."""
    session = _Session([])
    await get_device_context_for_hosts(session, TENANT, ["  WS-FIN-04 ", "ws-fin-04", "", "HOST-B"])
    assert session.calls[0]["hosts"] == ["host-b", "ws-fin-04"]


@pytest.mark.asyncio
async def test_no_hosts_asks_the_database_nothing() -> None:
    session = _Session([_s1_row()])
    assert await get_device_context_for_hosts(session, TENANT, ["", "   "]) == []
    assert session.calls == []


@pytest.mark.asyncio
async def test_non_string_hosts_are_ignored() -> None:
    session = _Session([])
    await get_device_context_for_hosts(session, TENANT, [None, 42, "host-a"])  # type: ignore[list-item]
    assert session.calls[0]["hosts"] == ["host-a"]


@pytest.mark.asyncio
async def test_an_unreadable_table_degrades_to_empty_not_raised() -> None:
    """Advisory context: a failed read must not take the bundle with it."""
    assert await get_device_context_for_hosts(_ExplodingSession(), TENANT, ["ws-fin-04"]) == []


def test_narrative_bolds_the_verdict_changing_facts() -> None:
    lines = device_narrative_lines(
        [
            _s1_row(),
            {
                "hostname": "WS-OK-01",
                "owner_email": "alice@example.test",
                "compliance_state": "compliant",
                "encrypted": True,
                "edr_agent_health": "healthy",
                "connector_type": "intune",
                "last_seen": "2026-12-05T00:00:00+00:00",
            },
        ]
    )
    assert len(lines) == 2
    bad, good = lines
    assert "**compliance non_compliant**" in bad
    assert "**disk not encrypted**" in bad
    assert "**EDR agent degraded**" in bad
    # A healthy device states its facts without shouting them.
    assert "compliance compliant" in good
    assert "**" not in good
    assert "owned by alice@example.test" in good


def test_narrative_is_capped_at_five_devices() -> None:
    lines = device_narrative_lines([_s1_row(hostname=f"h-{i}") for i in range(9)])
    assert len(lines) == 5
