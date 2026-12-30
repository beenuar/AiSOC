"""ServiceNow polling reads every page of the poll window.

The Table API pages with ``sysparm_limit`` / ``sysparm_offset``. A connector
that requests one capped page and stops drops every incident past the limit,
and because poll windows abut, those incidents fall below the next window's
lower bound and are never requested again.
"""

from __future__ import annotations

import httpx
import pytest
from app.connectors import servicenow
from app.connectors.servicenow import ServiceNowConnector


def _incident(i: int) -> dict:
    return {
        "sys_id": f"{i:032x}",
        "number": f"INC{i:07d}",
        "short_description": f"incident {i}",
        "description": "",
        "priority": "3",
        "impact": "2",
        "sys_created_on": "2099-01-01 00:00:00",
    }


def _patch_client(monkeypatch: pytest.MonkeyPatch, handler) -> None:  # noqa: ANN001
    real_client = httpx.AsyncClient

    def factory(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(servicenow.httpx, "AsyncClient", factory)


def _connector() -> ServiceNowConnector:
    return ServiceNowConnector(
        instance_url="https://example.service-now.com",
        username="svc",
        password="test",  # noqa: S106 — test credential
    )


@pytest.mark.asyncio
async def test_fetch_alerts_follows_sysparm_offset(monkeypatch: pytest.MonkeyPatch) -> None:
    total = 237
    seen_offsets: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        offset = int(request.url.params.get("sysparm_offset", "0"))
        limit = int(request.url.params.get("sysparm_limit", "0"))
        seen_offsets.append(offset)
        page = [_incident(i) for i in range(offset, min(offset + limit, total))]
        return httpx.Response(200, json={"result": page})

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert seen_offsets == [0, 100, 200], "sysparm_offset must be followed to the end of the window"
    assert len(out) == total
    assert {row["external_id"] for row in out} == {f"{i:032x}" for i in range(total)}


@pytest.mark.asyncio
async def test_a_later_page_failure_keeps_earlier_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(200, json={"result": [_incident(i) for i in range(100)]})
        return httpx.Response(503, json={"error": "unavailable"})

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert len(out) == 100, "a transient failure on page two must not discard page one"


@pytest.mark.asyncio
async def test_first_page_failure_still_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "unauthorized"})

    _patch_client(monkeypatch, handler)
    with pytest.raises(httpx.HTTPStatusError):
        await _connector().fetch_alerts()


@pytest.mark.asyncio
async def test_every_page_is_read_in_one_stable_order(monkeypatch: pytest.MonkeyPatch) -> None:
    """Offset paging needs a fixed order, or a row can move between pages.

    Without an ORDERBY the instance may return rows in any order, so an
    incident updated while the poll pages through the window can slide from
    page two to page one and be skipped. Sorting on the immutable creation time,
    with the unique sys_id breaking ties, keeps every page aligned.
    """
    queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        queries.append(request.url.params["sysparm_query"])
        offset = int(request.url.params["sysparm_offset"])
        batch = [_incident(i) for i in range(offset, min(offset + 100, 150))]
        return httpx.Response(200, json={"result": batch})

    _patch_client(monkeypatch, handler)
    await _connector().fetch_alerts(since_seconds=300)

    assert len(queries) == 2
    assert len(set(queries)) == 1
    assert queries[0].endswith("^ORDERBYsys_created_on^ORDERBYsys_id")
