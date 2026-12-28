"""JumpCloud Directory Insights polling reads every page of the poll window.

The Directory Insights API paginates with a cursor: each response carries an
``X-Search_after`` header whose value is sent back as ``search_after`` in the
next request body. A connector that reads only the first response drops every
event past the page limit, and because poll windows abut, those events fall
below the next window's lower bound and are never requested again.
"""

from __future__ import annotations

import json

import httpx
import pytest
from app.connectors import jumpcloud
from app.connectors.jumpcloud import JumpCloudConnector


def _event(i: int) -> dict:
    return {
        "id": f"evt-{i}",
        "event_type": "user_login_attempt",
        "success": i % 2 == 0,
        "timestamp": "2099-01-01T00:00:00Z",
    }


def _patch_client(monkeypatch: pytest.MonkeyPatch, handler) -> None:  # noqa: ANN001
    real_client = httpx.AsyncClient

    def factory(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(jumpcloud.httpx, "AsyncClient", factory)


@pytest.mark.asyncio
async def test_fetch_alerts_follows_search_after_cursor(monkeypatch: pytest.MonkeyPatch) -> None:
    # Three pages keyed by the cursor the previous response handed back.
    pages = {
        None: ([_event(i) for i in range(200)], [1700000000000, "evt-199"]),
        (1700000000000, "evt-199"): ([_event(i) for i in range(200, 400)], [1700000001000, "evt-399"]),
        (1700000001000, "evt-399"): ([_event(i) for i in range(400, 437)], None),
    }
    seen_cursors: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        cursor = body.get("search_after")
        seen_cursors.append(cursor)
        events, next_cursor = pages[tuple(cursor) if cursor else None]
        headers = {"X-Result-Count": str(len(events))}
        if next_cursor is not None:
            headers["X-Search_after"] = json.dumps(next_cursor)
        return httpx.Response(200, json=events, headers=headers)

    _patch_client(monkeypatch, handler)
    out = await JumpCloudConnector(api_key="k").fetch_alerts()  # noqa: S106 — test

    assert len(seen_cursors) == 3, "the X-Search_after cursor must be followed to the end of the window"
    assert len(out) == 437
    assert {row["external_id"] for row in out} == {f"evt-{i}" for i in range(437)}


@pytest.mark.asyncio
async def test_a_later_page_failure_keeps_earlier_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(
                200,
                json=[_event(i) for i in range(200)],
                headers={"X-Search_after": json.dumps([1700000000000, "evt-199"])},
            )
        return httpx.Response(503, json={"error": "unavailable"})

    _patch_client(monkeypatch, handler)
    out = await JumpCloudConnector(api_key="k").fetch_alerts()  # noqa: S106 — test

    assert len(out) == 200, "a transient failure on page two must not discard page one"
