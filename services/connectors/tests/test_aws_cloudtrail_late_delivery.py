"""CloudTrail event history publishes late and out of order.

``LookupEvents`` stamps each event with the time of the API call, but the
event only becomes queryable once CloudTrail delivers it: about five minutes
on average, with no guarantee. Two calls a few seconds apart can therefore
appear in event history in either order, minutes apart.

Found running AiSOC against a live account: ``CreateUser`` at 22:03:07 and
``CreateAccessKey`` at 22:03:10 were made back to back, but the access key
event was queryable first. Two things then lost events:

* the request window was the poll interval alone, ``[now - interval, now]``,
  so an event that became visible after its own window had slid past was
  never asked for again; and
* the cursor was an event-time high-water mark, so even when a wider window
  did return the late event, its time was older than the mark the earlier
  arrival had set, and it was dropped as already seen.

These tests drive the real connector across consecutive polls, carrying the
cursor between them the way the scheduler does, against a fake event history
that answers ``LookupEvents`` the way CloudTrail does: filtered by attribute
and time range, and only for events already delivered.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from app.connectors.aws_cloudtrail import AWSCloudTrailConnector


class _EventHistory:
    """In-memory CloudTrail event history with a delivery delay per event."""

    def __init__(self) -> None:
        self.now = datetime(2026, 12, 10, 22, 0, 0, tzinfo=UTC)
        self._events: list[tuple[datetime, dict[str, Any]]] = []
        self.requests: list[dict[str, Any]] = []

    def record(self, event_id: str, name: str, at: datetime, delivered_after: timedelta) -> None:
        event = {
            "EventId": event_id,
            "EventName": name,
            "EventTime": at,
            "CloudTrailEvent": json.dumps({"eventName": name, "eventSource": "iam.amazonaws.com"}),
        }
        self._events.append((at + delivered_after, event))

    # boto3 surface used by the connector -------------------------------
    def get_paginator(self, name: str) -> _EventHistory:
        assert name == "lookup_events"
        return self

    def paginate(self, **kwargs: Any):
        self.requests.append(kwargs)
        # The connector asks in real time; this history lives in virtual time.
        shift = self.now - datetime.now(UTC)
        start, end = kwargs["StartTime"] + shift, kwargs["EndTime"] + shift
        wanted = None
        for attr in kwargs.get("LookupAttributes") or []:
            if attr["AttributeKey"] == "EventName":
                wanted = attr["AttributeValue"]
        hits = [
            e
            for visible_at, e in self._events
            if visible_at <= self.now and start <= e["EventTime"] <= end and (wanted is None or e["EventName"] == wanted)
        ]
        hits.sort(key=lambda e: e["EventTime"], reverse=True)  # newest first, as CloudTrail returns them
        yield {"Events": [{**e, "EventTime": e["EventTime"] - shift} for e in hits]}


def _poll(connector: AWSCloudTrailConnector, history: _EventHistory, cursor: dict | None, interval: int) -> tuple[list, dict | None]:
    """One scheduler tick: seed the cursor, fetch, persist the advance."""
    connector.set_checkpoint(cursor)
    with patch.object(connector, "_get_client", return_value=history):
        rows = _run(connector.fetch_alerts(since_seconds=interval))
    advanced = connector.get_checkpoint()
    return rows, (advanced if advanced is not None else cursor)


def _run(coro):
    import asyncio

    return asyncio.new_event_loop().run_until_complete(coro)


def test_an_event_delivered_after_a_later_one_is_still_ingested() -> None:
    history = _EventHistory()
    t0 = history.now
    # Made three seconds apart; the earlier call is delivered four minutes later.
    history.record("create-user", "CreateUser", t0 + timedelta(seconds=7), delivered_after=timedelta(minutes=9))
    history.record("create-key", "CreateAccessKey", t0 + timedelta(seconds=10), delivered_after=timedelta(minutes=5))

    connector = AWSCloudTrailConnector(event_names="CreateUser,CreateAccessKey")
    interval = 300
    cursor: dict | None = None
    seen: list[str] = []
    for minute in (5, 10, 15, 20, 25):
        history.now = t0 + timedelta(minutes=minute, seconds=30)
        rows, cursor = _poll(connector, history, cursor, interval)
        seen.extend(r["external_id"] for r in rows)

    assert sorted(seen) == ["create-key", "create-user"], seen


def test_no_event_is_emitted_twice_across_overlapping_polls() -> None:
    history = _EventHistory()
    t0 = history.now
    for i in range(5):
        history.record(f"summary-{i}", "GetAccountSummary", t0 + timedelta(seconds=6 * i), delivered_after=timedelta(minutes=2))

    connector = AWSCloudTrailConnector(event_names="GetAccountSummary")
    cursor: dict | None = None
    seen: list[str] = []
    for minute in range(3, 40, 5):
        history.now = t0 + timedelta(minutes=minute)
        rows, cursor = _poll(connector, history, cursor, 300)
        seen.extend(r["external_id"] for r in rows)

    assert sorted(seen) == [f"summary-{i}" for i in range(5)]


def test_the_window_reaches_back_past_the_delivery_delay() -> None:
    history = _EventHistory()
    connector = AWSCloudTrailConnector(event_names="CreateUser")
    _poll(connector, history, None, 300)

    (request,) = history.requests
    reach = request["EndTime"] - request["StartTime"]
    assert reach >= timedelta(seconds=300) + timedelta(seconds=connector.delivery_lag_seconds)
    assert connector.delivery_lag_seconds >= 900


def test_delivery_lag_is_configurable() -> None:
    assert AWSCloudTrailConnector(delivery_lag_seconds="1800").delivery_lag_seconds == 1800
    # Nonsense falls back to the default rather than shrinking the window to nothing.
    assert AWSCloudTrailConnector(delivery_lag_seconds="-5").delivery_lag_seconds == AWSCloudTrailConnector().delivery_lag_seconds


@pytest.mark.parametrize("stored", [{"time": "2026-12-10 21:19:40+00:00", "id": "7b47dd7c"}, None])
def test_a_cursor_written_by_the_old_watermark_does_not_drop_events(stored: dict | None) -> None:
    """Upgrading in place: the old ``{"time", "id"}`` cursor must not reinstate the watermark."""
    history = _EventHistory()
    history.record("late", "CreateUser", history.now - timedelta(minutes=12), delivered_after=timedelta(minutes=10))
    connector = AWSCloudTrailConnector(event_names="CreateUser")
    # A watermark one minute in the past (in the connector's real clock) would hide the late event.
    stored = {"time": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(), "id": "zzz"} if stored else None

    rows, _ = _poll(connector, history, stored, 300)

    assert [r["external_id"] for r in rows] == ["late"]
