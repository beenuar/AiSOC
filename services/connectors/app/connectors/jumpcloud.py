"""JumpCloud connector.

Pulls Directory Insights events (auth + admin activity) from the JumpCloud API
as an alert stream. Auth is a simple API key header (x-api-key).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog

from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field

logger = structlog.get_logger()

_PAGE_LIMIT = 200
#: Pages one poll may read. At the page limit above this is 5,000 events,
#: far above a normal window; it exists so a misbehaving cursor cannot spin
#: a poll forever. Reaching it is logged.
_MAX_PAGES = 25


def _search_after(header: str | None) -> list[Any] | None:
    """The ``X-Search_after`` cursor as a JSON array, or None at the end."""
    if not header:
        return None
    try:
        cursor = json.loads(header)
    except ValueError:
        logger.warning("jumpcloud.search_after_unparseable")
        return None
    return cursor if isinstance(cursor, list) and cursor else None


class JumpCloudConnector(BaseConnector):
    connector_id = "jumpcloud"
    connector_name = "JumpCloud"
    connector_category = "iam"

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description="JumpCloud Directory Insights — authentication and admin events as alerts.",
            docs_url="/docs/connectors/jumpcloud",
            fields=[Field("api_key", "secret", "API Key")],
        )

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        return (Capability.PULL_ALERTS, Capability.PIVOT_USER)

    def __init__(self, api_key: str):
        self._api_key = api_key

    def _headers(self) -> dict[str, str]:
        return {"x-api-key": self._api_key, "Content-Type": "application/json", "Accept": "application/json"}

    async def test_connection(self) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get("https://console.jumpcloud.com/api/systemusers", headers=self._headers(), params={"limit": 1})
                return {"success": resp.status_code < 400, "connector": self.connector_id}
        except Exception as exc:
            logger.warning("jumpcloud.test_connection.failed", error=str(exc))
            return {"success": False, "connector": self.connector_id, "error": str(exc)}

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        start = (datetime.now(UTC) - timedelta(seconds=max(1, since_seconds))).strftime("%Y-%m-%dT%H:%M:%SZ")
        body: dict[str, Any] = {"service": ["all"], "start_time": start, "limit": _PAGE_LIMIT, "sort": "DESC"}
        events: list[dict[str, Any]] = []
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                for _page in range(_MAX_PAGES):
                    resp = await client.post(
                        "https://api.jumpcloud.com/insights/directory/v1/events",
                        headers=self._headers(),
                        json=body,
                    )
                    resp.raise_for_status()
                    payload = resp.json()
                    if not isinstance(payload, list):
                        payload = payload.get("results", []) if isinstance(payload, dict) else []
                    events.extend(e for e in payload if isinstance(e, dict))
                    # Directory Insights paginates by cursor: the response
                    # header carries the token for the next page, sent back
                    # as ``search_after``. Reading only the first page drops
                    # every event past the limit, and abutting poll windows
                    # never request them again.
                    cursor = _search_after(resp.headers.get("x-search_after"))
                    if cursor is None:
                        break
                    body = {**body, "search_after": cursor}
                else:
                    logger.warning("jumpcloud.page_cap_reached", pages=_MAX_PAGES, events=len(events))
        except Exception as exc:
            # Keep the pages already read: a transient failure on a later
            # page is not a reason to discard the earlier ones.
            logger.warning("jumpcloud.fetch_failed", error=str(exc), events=len(events))
        return [self.normalize(e) for e in events]

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        if isinstance(raw, dict) and "raw_event" in raw and raw.get("source") == self.connector_id:
            return raw
        success = raw.get("success")
        event_type = str(raw.get("event_type", ""))
        # Failed auth / admin changes are the security-relevant ones.
        severity = "high" if success is False else ("medium" if "admin" in event_type else "low")
        return {
            "source": self.connector_id,
            "external_id": str(raw.get("id") or raw.get("_id") or ""),
            "title": event_type or "JumpCloud event",
            "description": raw.get("message") or "",
            "severity": severity,
            "src_ip": raw.get("client_ip"),
            "actor": (raw.get("initiated_by") or {}).get("username") if isinstance(raw.get("initiated_by"), dict) else None,
            "raw_event": raw,
            "created_at": raw.get("timestamp"),
        }
