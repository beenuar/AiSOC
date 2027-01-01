"""Netskope alert polling reads every page of the poll window.

The alerts endpoint pages with ``limit``/``offset``: one response carries
at most ``limit`` alerts, and the remaining alerts are only reachable by
asking again with a larger ``offset``. A connector that requests one
capped page and stops drops every alert past the cap, and because poll
windows abut, those alerts fall below the next window's ``timeperiod``
bound and are never requested again.
"""

from __future__ import annotations

import httpx
import pytest
from app.connectors import netskope
from app.connectors.netskope import NetskopeConnector


def _alert(i: int) -> dict:
    return {
        "_id": f"alert-{i}",
        "alert_name": "Malware detected",
        "alert_type": "malware",
        "severity": "high",
        "action": "block",
        "app": "example",
        "user": "user@example.com",
        "srcip": "203.0.113.10",
        "timestamp": 2099_000_000,
    }


def _patch_client(monkeypatch: pytest.MonkeyPatch, handler) -> None:  # noqa: ANN001
    real_client = httpx.AsyncClient

    def factory(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(netskope.httpx, "AsyncClient", factory)


def _connector() -> NetskopeConnector:
    return NetskopeConnector(tenant_url="https://tenant.goskope.com", api_token="test-token")


@pytest.mark.asyncio
async def test_fetch_alerts_follows_offset_to_the_end(monkeypatch: pytest.MonkeyPatch) -> None:
    total = 437
    seen_offsets: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v2/events/data/alert"
        limit = int(request.url.params.get("limit", "0"))
        offset = int(request.url.params.get("offset", "0"))
        seen_offsets.append(offset)
        alerts = [_alert(i) for i in range(offset, min(offset + limit, total))]
        return httpx.Response(200, json={"result": alerts, "status": "success"})

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert len(out) == total
    assert [o["external_id"] for o in out] == [f"alert-{i}" for i in range(total)]
    assert seen_offsets == [0, 200, 400]


@pytest.mark.asyncio
async def test_a_later_page_failure_keeps_the_pages_already_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if int(request.url.params.get("offset", "0")) > 0:
            return httpx.Response(502, json={"status": "error"})
        return httpx.Response(200, json={"result": [_alert(i) for i in range(200)], "status": "success"})

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert len(out) == 200
