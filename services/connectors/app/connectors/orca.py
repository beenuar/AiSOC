"""
Orca Security connector.

Pulls security alerts from an Orca Security tenant through the serving
layer query API (``POST /api/serving-layer/query``). Like the other CNAPP
integrations in this release, one Orca connector instance covers every
Orca surface — workload, container, cloud configuration, identity, and
data risks — because the ``Alert`` model is unified across products.

Paging:
    The serving layer pages by offset (``start_at_index`` + ``limit``) and
    has no cursor or next-page token, so the read goes through
    ``read_offset_pages``. Rows are requested oldest first by creation time
    so an alert created mid-read joins the end instead of shifting the
    offsets of pages still to be read. The poll window is widened with
    ``contiguous_since_seconds`` and rows are de-duplicated against the
    persisted cursor with ``apply_checkpoint``, so a skipped or failed poll
    is re-read by the next one rather than lost.

Auth model:
    Long-lived API token, sent as ``Authorization: Token <token>``.
    Tokens are minted in the Orca console under
    Settings → Users & Permissions → API Tokens.

Severity mapping:
    Orca uses a 5-tier ladder (``hazardous, critical, high, medium,
    informational``). AiSOC also exposes 5 tiers (``critical, high,
    medium, low, info``). Both ``hazardous`` (Orca's "actively exploited /
    active threat" band) and ``critical`` map into AiSOC ``critical`` so
    P1 cloud findings keep their original priority. The original Orca
    tier is preserved on ``raw_event.state.severity``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog

from app.connectors._paging import read_offset_pages
from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field

logger = structlog.get_logger()

_DEFAULT_API_URL = "https://api.orcasecurity.io"
_QUERY_PATH = "/api/serving-layer/query"

#: Rows requested per page. The same value is the stop rule's page size: a
#: page shorter than this ends the read, so it must equal the ``limit`` sent.
_PAGE_SIZE = 200

#: Serving-layer field the window filter, the ordering and the checkpoint all
#: use. Creation time rather than a last-updated field: a rescan-driven field
#: would re-surface old alerts on every poll.
_TIME_FIELD = "CreatedAt"
_ID_FIELD = "AlertId"

# Orca's 5-tier ladder mapped into AiSOC's 5-tier canonical set.
# ``hazardous`` is Orca-internal terminology for "actively exploited /
# active threat" and is the most severe band — escalate it to AiSOC
# ``critical`` so the SOC P1 SLA fires. ``critical`` stays ``critical``.
_SEVERITY_MAP: dict[str, str] = {
    "hazardous": "critical",
    "imminent_compromise": "critical",
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "info",
    "info": "info",
}

_HTML_ERROR = (
    "the response was an HTML page: api_url looks like the Orca web console; "
    "use the API address (for example https://api.{region}.orcasecurity.io)"
)


def _is_html_response(resp: httpx.Response) -> bool:
    """True when the body is an HTML page rather than an API payload.

    The Orca web console serves its single-page app with HTTP 200 for every
    path, so a mis-entered console address looks healthy unless the body is
    inspected.
    """
    content_type = resp.headers.get("content-type", "").lower()
    return "text/html" in content_type or resp.text.lstrip().startswith("<")


def _flatten(item: dict[str, Any]) -> dict[str, Any]:
    """One flat dict per serving-layer row.

    The serving layer returns ``{"id", "type", "name", "data": {"<Field>":
    {"value": ...}}}``. The fields are unwrapped to the top level, and the
    rest of the envelope is kept under ``_envelope`` so nothing the server
    sent is lost.
    """
    flat: dict[str, Any] = {}
    data = item.get("data")
    if isinstance(data, dict):
        for key, wrapped in data.items():
            flat[key] = wrapped["value"] if isinstance(wrapped, dict) and "value" in wrapped else wrapped
    flat["_envelope"] = {k: v for k, v in item.items() if k != "data"}
    return flat


def _first_region(asset: dict[str, Any]) -> str | None:
    regions = asset.get("asset_regions")
    if isinstance(regions, str):
        return regions or None
    if isinstance(regions, list):
        return next((r for r in regions if isinstance(r, str) and r), None)
    return None


class OrcaConnector(BaseConnector):
    """Orca Security cloud-native application protection platform."""

    connector_id = "orca"
    connector_name = "Orca Security"
    connector_category = "cloud"

    #: The cursor resumes on the alert's creation time, with the alert id
    #: breaking ties within one instant.
    checkpoint_time_field = (_TIME_FIELD,)
    checkpoint_id_field = (_ID_FIELD,)

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description=(
                "Orca Security CNAPP. Pulls open alerts across workload, "
                "container, cloud configuration, identity, and data risk "
                "surfaces from the serving layer query API."
            ),
            docs_url="/docs/connectors/orca",
            fields=[
                Field("api_token", "secret", "API Token"),
                Field(
                    "api_url",
                    "string",
                    "API URL",
                    required=False,
                    default=_DEFAULT_API_URL,
                    placeholder=_DEFAULT_API_URL,
                    help_text=(
                        "Override only if your tenant lives on a region-specific "
                        "Orca endpoint. The default works for the standard "
                        "commercial cloud. Use the API address "
                        "(https://api.{region}.orcasecurity.io), not the web "
                        "console address."
                    ),
                ),
            ],
        )

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        return (Capability.PULL_ALERTS,)

    def __init__(self, api_token: str, api_url: str | None = None):
        self._api_token = api_token
        self._api_url = (api_url or _DEFAULT_API_URL).rstrip("/")

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Token {self._api_token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    async def test_connection(self) -> dict[str, Any]:
        def fail(error: str) -> dict[str, Any]:
            return {"success": False, "connector": self.connector_id, "error": error}

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                # A limit-1 serving-layer query is an authenticated, cheap
                # read that answers JSON on the API host: 200 for a valid
                # token, 401/403 for an unknown one. ``/api/user/session``
                # is not used because it answers 400 for valid tokens.
                resp = await client.post(
                    f"{self._api_url}/api/serving-layer/query",
                    headers=self._headers(),
                    json={"query": {"models": ["Alert"], "type": "object_set"}, "limit": 1},
                )
        except Exception as exc:
            return fail(str(exc))

        if _is_html_response(resp):
            return fail(_HTML_ERROR)
        if resp.status_code in (401, 403):
            return fail(f"orca auth failed: HTTP {resp.status_code}: API token not recognised or lacks access")
        if resp.status_code != 200:
            return fail(f"orca auth failed: HTTP {resp.status_code}")
        try:
            body = resp.json()
        except ValueError:
            return fail("orca returned HTTP 200 but the body was not valid JSON")
        if not isinstance(body, dict):
            return fail("orca returned HTTP 200 with an unexpected response body")
        return {
            "success": True,
            "connector": self.connector_id,
            "api_url": self._api_url,
        }

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        window_end = datetime.now(UTC)
        # Two intervals of overlap plus the persisted cursor: the scheduler
        # drops a run when the previous poll is still active, and a failed
        # poll raises without reading anything, so without the overlap the
        # interval between two good polls would never be requested. apply_checkpoint below
        # drops the rows the overlap re-reads.
        effective_since = self.contiguous_since_seconds(since_seconds, now=window_end)
        window_start = (window_end - timedelta(seconds=effective_since)).strftime("%Y-%m-%dT%H:%M:%SZ")

        def body(start_at_index: int) -> dict[str, Any]:
            return {
                "query": {
                    "models": ["Alert"],
                    "type": "object_set",
                    "with": {
                        "type": "operation",
                        "operator": "and",
                        "values": [
                            {
                                "key": _TIME_FIELD,
                                "values": [window_start],
                                "type": "datetime",
                                "operator": "gte",
                            }
                        ],
                    },
                },
                "limit": _PAGE_SIZE,
                "start_at_index": start_at_index,
                # Oldest first: see the module docstring.
                "order_by[]": [_TIME_FIELD],
            }

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:

                async def page(start_at_index: int) -> httpx.Response:
                    return await client.post(
                        f"{self._api_url}{_QUERY_PATH}",
                        headers=self._headers(),
                        json=body(start_at_index),
                    )

                first = await page(0)
                if first.status_code == 429:
                    logger.warning(
                        "orca.fetch_failed",
                        reason="rate_limited",
                        status=429,
                        retry_after=first.headers.get("retry-after"),
                    )
                    raise RuntimeError("Orca rate limited the poll (HTTP 429)")
                # An empty list is a successful poll to the scheduler. Raise on
                # failures so it records unhealthy and does not advance last_sync.
                if _is_html_response(first):
                    logger.warning("orca.fetch_failed", reason="html_response", status=first.status_code, error=_HTML_ERROR)
                    raise RuntimeError(_HTML_ERROR)
                if first.status_code != 200:
                    logger.warning("orca.fetch_failed", status=first.status_code)
                    raise RuntimeError(f"Orca poll failed with HTTP {first.status_code}")
                try:
                    first.json()
                except ValueError:
                    logger.warning("orca.fetch_failed", reason="invalid_json")
                    raise RuntimeError("Orca returned invalid JSON") from None

                items = await read_offset_pages(
                    first,
                    request=page,
                    items_field="data",
                    page_size=_PAGE_SIZE,
                    feed="orca.alerts",
                )
        except httpx.HTTPError as exc:
            # The type only: an httpx message can repeat the request URL.
            logger.warning("orca.fetch_exception", error=type(exc).__name__)
            raise RuntimeError(f"Orca request failed: {type(exc).__name__}") from None

        rows = self.apply_checkpoint([_flatten(i) for i in items])
        return [self.normalize(r) for r in rows]

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        # Serving-layer rows are flat with CamelCase field names (see
        # ``_flatten``); the legacy REST shape nests ``state`` / ``asset``
        # in snake_case. Both are read so a stored legacy payload still
        # normalizes.
        state = raw.get("state") or {}
        asset = raw.get("AssetData") or raw.get("asset") or raw.get("source_asset") or {}
        cloud_account = raw.get("cloud_account") or {}
        envelope = raw.get("_envelope") or {}

        sev_raw = str(state.get("severity") or raw.get("RiskLevel") or raw.get("severity") or raw.get("priority") or "medium").lower()
        severity = _SEVERITY_MAP.get(sev_raw, "medium")
        description = raw.get("description") or raw.get("Description")

        return {
            "source": self.connector_id,
            "category": "cloud",
            "external_id": raw.get("alert_id") or raw.get("AlertId") or raw.get("id") or envelope.get("id"),
            "title": raw.get("Title") or raw.get("AlertType") or description or raw.get("rule_name") or "Orca alert",
            "description": raw.get("recommendation") or description or "",
            "severity": severity,
            "hostname": asset.get("name") or asset.get("asset_name"),
            "cloud_resource": asset.get("vendor_id") or asset.get("asset_vendor_id") or asset.get("asset_unique_id"),
            "cloud_platform": asset.get("vendor")
            or asset.get("cloud_provider")
            or cloud_account.get("vendor")
            or raw.get("cloud_provider"),
            "cloud_region": asset.get("region") or asset.get("cloud_region") or _first_region(asset),
            "rule_name": raw.get("rule_name") or raw.get("AlertType") or raw.get("type"),
            "raw_event": raw,
            "created_at": raw.get("created_at") or raw.get("CreatedAt") or raw.get("source_event_time"),
        }
