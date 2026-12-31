"""Cloudflare audit-log polling reads every page of the poll window.

The account audit-log endpoint pages with ``page``/``per_page``: one
response carries at most ``per_page`` entries, and the remaining entries
are only reachable by asking for the next page. A connector that requests
one capped page and stops drops every entry past the cap, and because
poll windows abut, those entries fall below the next window's ``since``
bound and are never requested again. Ordering is newest-first, so the
entries discarded are the oldest in the window.
"""

from __future__ import annotations

import httpx
import pytest
from app.connectors import cloudflare
from app.connectors.cloudflare import CloudflareConnector


def _entry(i: int) -> dict:
    return {
        "id": f"entry-{i}",
        "action": {"type": "zoneUpdate", "result": True},
        "actor": {"id": "actor-1", "email": "admin@example.com"},
        "resource": {"type": "zone", "id": "zone-1"},
        "when": "2099-01-01T00:00:00Z",
    }


def _patch_client(monkeypatch: pytest.MonkeyPatch, handler) -> None:  # noqa: ANN001
    real_client = httpx.AsyncClient

    def factory(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(cloudflare.httpx, "AsyncClient", factory)


def _connector() -> CloudflareConnector:
    return CloudflareConnector(account_id="acct-1", api_token="test-token")


@pytest.mark.asyncio
async def test_fetch_alerts_follows_page_to_the_end(monkeypatch: pytest.MonkeyPatch) -> None:
    total = 237
    seen_pages: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/client/v4/accounts/acct-1/audit_logs"
        per_page = int(request.url.params.get("per_page", "0"))
        page = int(request.url.params.get("page", "1"))
        seen_pages.append(page)
        start = (page - 1) * per_page
        entries = [_entry(i) for i in range(start, min(start + per_page, total))]
        return httpx.Response(
            200,
            json={
                "success": True,
                "result": entries,
                "result_info": {
                    "page": page,
                    "per_page": per_page,
                    "count": len(entries),
                    "total_count": total,
                    "total_pages": 3,
                },
            },
        )

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert len(out) == total
    assert [o["external_id"] for o in out] == [f"entry-{i}" for i in range(total)]
    assert seen_pages == [1, 2, 3]


@pytest.mark.asyncio
async def test_a_later_page_failure_keeps_the_pages_already_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if int(request.url.params.get("page", "1")) > 1:
            return httpx.Response(502, json={"success": False, "errors": [{"message": "bad gateway"}]})
        return httpx.Response(
            200,
            json={
                "success": True,
                "result": [_entry(i) for i in range(100)],
                "result_info": {"page": 1, "per_page": 100, "count": 100, "total_count": 237, "total_pages": 3},
            },
        )

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert len(out) == 100
