"""Jira polling reads every page of the poll window.

The enhanced JQL search endpoint (``/rest/api/3/search/jql``) pages with an
opaque ``nextPageToken``: a response carries one while more issues remain,
and ``maxResults`` caps one page. A connector that requests one capped page
and stops drops every issue past the cap, and because poll windows abut,
those issues fall below the next window's ``updated`` bound and are never
requested again. Ordering is newest-first, so the issues discarded are the
oldest in the window.
"""

from __future__ import annotations

import httpx
import pytest
from app.connectors import jira_connector
from app.connectors.jira_connector import JiraConnector


def _issue(i: int) -> dict:
    return {
        "key": f"SEC-{i}",
        "fields": {
            "summary": f"issue {i}",
            "priority": {"name": "High"},
            "status": {"name": "Open"},
            "creator": {"displayName": "analyst"},
            "created": "2099-01-01T00:00:00.000+0000",
            "updated": "2099-01-01T00:00:00.000+0000",
        },
    }


def _patch_client(monkeypatch: pytest.MonkeyPatch, handler) -> None:  # noqa: ANN001
    real_client = httpx.AsyncClient

    def factory(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(jira_connector.httpx, "AsyncClient", factory)


def _connector() -> JiraConnector:
    return JiraConnector(base_url="https://example.atlassian.net", email="a@example.com", api_token="token")


@pytest.mark.asyncio
async def test_fetch_alerts_follows_next_page_token(monkeypatch: pytest.MonkeyPatch) -> None:
    total = 237
    seen_tokens: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/rest/api/3/search/jql"
        limit = int(request.url.params.get("maxResults", "0"))
        token = request.url.params.get("nextPageToken")
        seen_tokens.append(token)
        start = int(token) if token else 0
        page = [_issue(i) for i in range(start, min(start + limit, total))]
        body: dict = {"issues": page, "isLast": start + limit >= total}
        if start + limit < total:
            body["nextPageToken"] = str(start + limit)
        return httpx.Response(200, json=body)

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert len(out) == total
    assert [o["external_id"] for o in out] == [f"SEC-{i}" for i in range(total)]
    assert seen_tokens == [None, "100", "200"]


@pytest.mark.asyncio
async def test_a_later_page_failure_keeps_the_pages_already_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params.get("nextPageToken"):
            return httpx.Response(502, json={"errorMessages": ["bad gateway"]})
        return httpx.Response(
            200,
            json={"issues": [_issue(i) for i in range(100)], "isLast": False, "nextPageToken": "100"},
        )

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert len(out) == 100
