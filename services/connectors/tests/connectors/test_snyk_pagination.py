"""Snyk polling reads every page of the poll window.

The Snyk REST API pages every collection with a cursor: a response carries
``links.next`` with a ``starting_after`` cursor while more rows remain, and
``limit`` caps one page at 100. A connector that requests one capped page
and stops drops every issue past the limit, and because poll windows abut,
those issues fall below the next window's ``created_after`` bound and are
never requested again.
"""

from __future__ import annotations

import httpx
import pytest
from app.connectors import snyk
from app.connectors.snyk import SnykConnector

_ORG = "123-abc-def-456"


def _issue(i: int) -> dict:
    return {
        "id": f"issue-{i}",
        "type": "issue",
        "attributes": {
            "title": f"issue {i}",
            "effective_severity_level": "high",
            "created_at": "2099-01-01T00:00:00Z",
        },
    }


def _patch_client(monkeypatch: pytest.MonkeyPatch, handler) -> None:  # noqa: ANN001
    real_client = httpx.AsyncClient

    def factory(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(snyk.httpx, "AsyncClient", factory)


def _connector() -> SnykConnector:
    return SnykConnector(api_token="test-token", org_id=_ORG)  # noqa: S106 — test


@pytest.mark.asyncio
async def test_fetch_alerts_follows_starting_after_cursor(monkeypatch: pytest.MonkeyPatch) -> None:
    total = 237
    seen_cursors: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == f"/rest/orgs/{_ORG}/issues"
        limit = int(request.url.params.get("limit", "0"))
        cursor = request.url.params.get("starting_after")
        seen_cursors.append(cursor)
        start = int(cursor) if cursor else 0
        page = [_issue(i) for i in range(start, min(start + limit, total))]
        body: dict = {"data": page, "links": {}}
        if start + limit < total:
            body["links"]["next"] = (
                f"/orgs/{_ORG}/issues?version=2024-10-15&limit={limit}&starting_after={start + limit}"
            )
        return httpx.Response(200, json=body)

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert len(out) == total
    assert [o["external_id"] for o in out] == [f"issue-{i}" for i in range(total)]
    assert seen_cursors == [None, "100", "200"]


@pytest.mark.asyncio
async def test_a_later_page_failure_keeps_the_pages_already_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params.get("starting_after"):
            return httpx.Response(502, json={"errors": [{"detail": "bad gateway"}]})
        return httpx.Response(
            200,
            json={
                "data": [_issue(i) for i in range(100)],
                "links": {"next": f"/orgs/{_ORG}/issues?version=2024-10-15&starting_after=100"},
            },
        )

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert len(out) == 100
