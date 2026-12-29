"""Tests for the Orca Security connector."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx
import structlog.testing
from app.connectors._paging import DEFAULT_MAX_PAGES
from app.connectors.orca import OrcaConnector


def test_schema():
    schema = OrcaConnector.schema()
    assert schema.connector_id == "orca"
    assert schema.connector_name == "Orca Security"
    assert schema.category == "cloud"
    field_names = {f.name for f in schema.fields}
    assert {"api_token", "api_url"}.issubset(field_names)
    api_token_field = next(f for f in schema.fields if f.name == "api_token")
    assert api_token_field.type == "secret"
    api_url_field = next(f for f in schema.fields if f.name == "api_url")
    assert api_url_field.required is False
    assert api_url_field.default == "https://api.orcasecurity.io"


def test_capabilities():
    from app.connectors.base import Capability

    caps = OrcaConnector.capabilities()
    assert Capability.PULL_ALERTS in caps


def test_normalize_severity_hazardous_is_critical():
    """Orca's ``hazardous`` tier (also known as ``imminent_compromise``)
    represents active exploitation and maps to AiSOC's P1 ``critical`` tier
    so it lands in the 15-minute MTTD lane."""
    conn = OrcaConnector(api_token="t")
    raw = {
        "alert_id": "alert-1",
        "description": "Public S3 bucket exposed",
        "state": {"severity": "hazardous"},
        "asset": {
            "name": "my-bucket",
            "vendor": "aws",
            "region": "us-east-1",
            "vendor_id": "arn:aws:s3:::my-bucket",
        },
        "rule_name": "Bucket public",
    }
    norm = conn.normalize(raw)
    assert norm["source"] == "orca"
    assert norm["category"] == "cloud"
    assert norm["external_id"] == "alert-1"
    assert norm["severity"] == "critical"
    assert norm["hostname"] == "my-bucket"
    assert norm["cloud_platform"] == "aws"
    assert norm["cloud_region"] == "us-east-1"
    assert norm["raw_event"] is raw


def test_normalize_severity_critical_preserves_critical():
    # Orca's ``critical`` tier mirrors directly into AiSOC's ``critical`` —
    # never silently downgrade a P1 finding.
    conn = OrcaConnector(api_token="t")
    raw = {"alert_id": "c1", "state": {"severity": "critical"}}
    assert conn.normalize(raw)["severity"] == "critical"


def test_normalize_severity_informational():
    conn = OrcaConnector(api_token="t")
    raw = {"alert_id": "i1", "state": {"severity": "informational"}}
    assert conn.normalize(raw)["severity"] == "info"


def test_normalize_severity_unknown_defaults_medium():
    conn = OrcaConnector(api_token="t")
    raw = {"alert_id": "u1", "state": {"severity": "weird"}}
    assert conn.normalize(raw)["severity"] == "medium"


def test_normalize_severity_from_top_level():
    """If state.severity is missing, fall back to top-level severity."""
    conn = OrcaConnector(api_token="t")
    raw = {"alert_id": "t1", "severity": "low"}
    assert conn.normalize(raw)["severity"] == "low"


def test_normalize_handles_missing_asset():
    conn = OrcaConnector(api_token="t")
    raw = {"alert_id": "n1", "state": {"severity": "medium"}}
    norm = conn.normalize(raw)
    assert norm["hostname"] is None
    assert norm["cloud_platform"] is None
    assert norm["severity"] == "medium"


def test_normalize_uses_recommendation_for_description():
    conn = OrcaConnector(api_token="t")
    raw = {
        "alert_id": "d1",
        "description": "title",
        "recommendation": "remediation steps",
    }
    norm = conn.normalize(raw)
    assert norm["title"] == "title"
    assert norm["description"] == "remediation steps"


def test_normalize_falls_back_to_id():
    """Some Orca payloads use ``id`` rather than ``alert_id``."""
    conn = OrcaConnector(api_token="t")
    raw = {"id": "fallback-id", "state": {"severity": "high"}}
    assert conn.normalize(raw)["external_id"] == "fallback-id"


_PROBE_URL = "https://api.orcasecurity.io/api/serving-layer/query"
_HTML_PAGE = "<!doctype html><html><body><div id='root'></div></body></html>"


@respx.mock
@pytest.mark.asyncio
async def test_test_connection_success():
    route = respx.post(_PROBE_URL).mock(return_value=httpx.Response(200, json={"status": "success", "data": []}))
    conn = OrcaConnector(api_token="t")
    result = await conn.test_connection()
    assert result["success"] is True
    assert result["connector"] == "orca"
    request = route.calls[0].request
    assert request.headers["Authorization"] == "Token t"
    assert json.loads(request.content) == {
        "query": {"models": ["Alert"], "type": "object_set"},
        "limit": 1,
    }


@respx.mock
@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403])
async def test_test_connection_unauthorized(status):
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(status, json={"error": "api_token_not_found"}))
    conn = OrcaConnector(api_token="bad")
    result = await conn.test_connection()
    assert result["success"] is False
    assert str(status) in result["error"]
    assert "token" in result["error"].lower()


@respx.mock
@pytest.mark.asyncio
async def test_test_connection_rejects_html_console_page():
    """The web console serves its SPA with HTTP 200 for every path."""
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(200, text=_HTML_PAGE, headers={"content-type": "text/html; charset=utf-8"}))
    conn = OrcaConnector(api_token="t")
    result = await conn.test_connection()
    assert result["success"] is False
    assert "HTML page" in result["error"]
    assert "web console" in result["error"]


@respx.mock
@pytest.mark.asyncio
async def test_test_connection_rejects_html_without_content_type():
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(200, content=b"  <html></html>", headers={"content-type": "application/json"}))
    conn = OrcaConnector(api_token="t")
    result = await conn.test_connection()
    assert result["success"] is False
    assert "HTML page" in result["error"]


@respx.mock
@pytest.mark.asyncio
async def test_test_connection_rejects_non_dict_json():
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(200, json=["x"]))
    conn = OrcaConnector(api_token="t")
    result = await conn.test_connection()
    assert result["success"] is False
    assert "unexpected" in result["error"]


@respx.mock
@pytest.mark.asyncio
async def test_test_connection_rejects_invalid_json():
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(200, text="not json", headers={"content-type": "application/json"}))
    conn = OrcaConnector(api_token="t")
    result = await conn.test_connection()
    assert result["success"] is False
    assert "not valid JSON" in result["error"]


@respx.mock
@pytest.mark.asyncio
async def test_test_connection_other_status():
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(500, text="boom"))
    conn = OrcaConnector(api_token="t")
    result = await conn.test_connection()
    assert result["success"] is False
    assert "500" in result["error"]


@respx.mock
@pytest.mark.asyncio
async def test_test_connection_html_error_status_names_wrong_host():
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(404, text=_HTML_PAGE, headers={"content-type": "text/html"}))
    conn = OrcaConnector(api_token="t")
    result = await conn.test_connection()
    assert result["success"] is False
    assert "HTML page" in result["error"]


def _row(alert_id: str, created_at: str, risk: str = "high") -> dict:
    """A synthetic serving-layer row: fields wrapped in ``{"value": ...}``."""
    return {
        "id": f"orca-{alert_id}",
        "type": "alert",
        "name": alert_id,
        "data": {
            "AlertId": {"value": alert_id},
            "AlertType": {"value": "Example rule"},
            "Description": {"value": f"Example finding {alert_id}"},
            "RiskLevel": {"value": risk},
            "CreatedAt": {"value": created_at},
            "AssetData": {
                "value": {
                    "asset_name": "example-host",
                    "cloud_provider": "aws",
                    "asset_vendor_id": "i-0example",
                    "asset_regions": ["eu-west-1"],
                }
            },
        },
    }


def _rows(start: int, count: int) -> list[dict]:
    return [_row(f"a{n:04d}", f"2026-01-01T00:{n // 60:02d}:{n % 60:02d}+00:00") for n in range(start, start + count)]


def _paged(pages: list[list[dict]]):
    """A side-effect serving a page per call, in order, with an empty tail."""
    calls = iter(pages)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": next(calls, [])})

    return handler


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_html_response_logs_distinct_reason():
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(200, text=_HTML_PAGE, headers={"content-type": "text/html"}))
    conn = OrcaConnector(api_token="t")
    with structlog.testing.capture_logs() as logs, pytest.raises(RuntimeError):
        await conn.fetch_alerts()
    assert any(e["event"] == "orca.fetch_failed" and e.get("reason") == "html_response" for e in logs)
    assert not any(e["event"] == "orca.fetch_exception" for e in logs)


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_invalid_json_logs_distinct_reason():
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(200, text="not json", headers={"content-type": "application/json"}))
    conn = OrcaConnector(api_token="t")
    with structlog.testing.capture_logs() as logs, pytest.raises(RuntimeError):
        await conn.fetch_alerts()
    assert any(e["event"] == "orca.fetch_failed" and e.get("reason") == "invalid_json" for e in logs)


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_handles_error():
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(500, text="boom"))
    conn = OrcaConnector(api_token="t")
    with structlog.testing.capture_logs() as logs, pytest.raises(RuntimeError):
        await conn.fetch_alerts()
    assert any(e["event"] == "orca.fetch_failed" and e.get("status") == 500 for e in logs)


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_rate_limit_is_logged_distinctly():
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(429, text="slow down", headers={"retry-after": "30"}))
    conn = OrcaConnector(api_token="t")
    with structlog.testing.capture_logs() as logs, pytest.raises(RuntimeError):
        await conn.fetch_alerts()
    assert any(e["event"] == "orca.fetch_failed" and e.get("reason") == "rate_limited" and e.get("retry_after") == "30" for e in logs)


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_missing_or_empty_data_is_tolerated():
    route = respx.post(_PROBE_URL).mock(return_value=httpx.Response(200, json={"status": "success"}))
    conn = OrcaConnector(api_token="t")
    assert await conn.fetch_alerts() == []
    route.mock(return_value=httpx.Response(200, json={"data": None}))
    assert await conn.fetch_alerts() == []


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_single_page_normalizes_serving_layer_rows():
    respx.post(_PROBE_URL).mock(
        side_effect=_paged([[_row("a1", "2026-01-01T00:00:01+00:00", "critical"), _row("a2", "2026-01-01T00:00:02+00:00", "medium")]])
    )
    conn = OrcaConnector(api_token="t")
    alerts = await conn.fetch_alerts(since_seconds=300)
    assert [a["external_id"] for a in alerts] == ["a1", "a2"]
    assert alerts[0]["severity"] == "critical"
    assert alerts[1]["severity"] == "medium"


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_pages_until_a_short_page_in_order():
    route = respx.post(_PROBE_URL).mock(side_effect=_paged([_rows(0, 200), _rows(200, 200), _rows(400, 7)]))
    conn = OrcaConnector(api_token="t")
    alerts = await conn.fetch_alerts()
    assert [a["external_id"] for a in alerts] == [f"a{n:04d}" for n in range(407)]
    assert route.call_count == 3


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_stops_after_a_page_shorter_than_limit():
    route = respx.post(_PROBE_URL).mock(side_effect=_paged([_rows(0, 199), _rows(199, 5)]))
    conn = OrcaConnector(api_token="t")
    alerts = await conn.fetch_alerts()
    assert len(alerts) == 199
    assert route.call_count == 1


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_request_body_shape_and_offsets():
    route = respx.post(_PROBE_URL).mock(side_effect=_paged([_rows(0, 200), _rows(200, 200), []]))
    conn = OrcaConnector(api_token="t")
    await conn.fetch_alerts(since_seconds=300)
    assert route.call_count == 3
    bodies = [json.loads(c.request.content) for c in route.calls]
    assert [b["start_at_index"] for b in bodies] == [0, 200, 400]
    assert {b["limit"] for b in bodies} == {200}
    first = bodies[0]
    assert first["query"]["models"] == ["Alert"]
    assert first["query"]["type"] == "object_set"
    assert first["order_by[]"] == ["CreatedAt"]
    condition = first["query"]["with"]["values"][0]
    assert condition["key"] == "CreatedAt"
    assert condition["operator"] == "gte"
    assert condition["type"] == "datetime"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", condition["values"][0])
    # The window start is identical on every page so the offsets stay valid.
    assert {json.loads(c.request.content)["query"]["with"]["values"][0]["values"][0] for c in route.calls} == {condition["values"][0]}
    request = route.calls[0].request
    assert request.method == "POST"
    assert request.headers["Authorization"] == "Token t"


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_logs_a_warning_when_the_page_cap_is_hit():
    cap = DEFAULT_MAX_PAGES
    route = respx.post(_PROBE_URL).mock(side_effect=lambda request: httpx.Response(200, json={"data": _rows(0, 200)}))
    conn = OrcaConnector(api_token="t")
    with structlog.testing.capture_logs() as logs:
        alerts = await conn.fetch_alerts()
    assert route.call_count == cap
    assert len(alerts) == cap * 200
    warning = next(e for e in logs if e["event"] == "connector.paging.page_cap_reached")
    assert warning["log_level"] == "warning"
    assert warning["feed"] == "orca.alerts"
    assert warning["pages"] == cap
    assert warning["rows"] == cap * 200


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_keeps_earlier_pages_when_a_later_page_fails():
    calls = iter([httpx.Response(200, json={"data": _rows(0, 200)}), httpx.Response(500, text="boom")])
    respx.post(_PROBE_URL).mock(side_effect=lambda request: next(calls))
    conn = OrcaConnector(api_token="t")
    alerts = await conn.fetch_alerts()
    assert len(alerts) == 200


def _window_start_seconds_ago(route) -> float:
    value = json.loads(route.calls[0].request.content)["query"]["with"]["values"][0]["values"][0]
    start = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    return (datetime.now(UTC) - start).total_seconds()


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_window_covers_one_skipped_poll():
    """Two intervals are requested, so a skipped run is re-read, not lost."""
    route = respx.post(_PROBE_URL).mock(return_value=httpx.Response(200, json={"data": []}))
    conn = OrcaConnector(api_token="t")
    await conn.fetch_alerts(since_seconds=300)
    assert 595 <= _window_start_seconds_ago(route) <= 610


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_window_opens_at_the_persisted_cursor():
    route = respx.post(_PROBE_URL).mock(return_value=httpx.Response(200, json={"data": []}))
    conn = OrcaConnector(api_token="t")
    cursor = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    conn.set_checkpoint({"time": cursor, "id": "a0001"})
    await conn.fetch_alerts(since_seconds=300)
    # cursor age plus the overlap cushion, far wider than two intervals
    assert 2 * 3600 <= _window_start_seconds_ago(route) <= 2 * 3600 + 120


@respx.mock
@pytest.mark.asyncio
async def test_fetch_alerts_drops_rows_at_or_before_the_cursor_and_stages_the_advance():
    rows = [
        _row("a1", "2026-01-01T00:00:01+00:00"),
        _row("a2", "2026-01-01T00:00:02+00:00"),
        _row("a3", "2026-01-01T00:00:03+00:00"),
    ]
    respx.post(_PROBE_URL).mock(side_effect=_paged([rows]))
    conn = OrcaConnector(api_token="t")
    conn.set_checkpoint({"time": "2026-01-01T00:00:02+00:00", "id": "a2"})
    alerts = await conn.fetch_alerts()
    assert [a["external_id"] for a in alerts] == ["a3"]
    assert conn.get_checkpoint() == {"time": "2026-01-01T00:00:03+00:00", "id": "a3"}


@respx.mock
@pytest.mark.asyncio
async def test_failed_poll_does_not_advance_the_checkpoint():
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(500, text="boom"))
    conn = OrcaConnector(api_token="t")
    conn.set_checkpoint({"time": "2026-01-01T00:00:02+00:00", "id": "a2"})
    with pytest.raises(RuntimeError, match="HTTP 500"):
        await conn.fetch_alerts()
    assert conn.get_checkpoint() is None


def test_normalize_serving_layer_alert():
    conn = OrcaConnector(api_token="t")
    from app.connectors.orca import _flatten

    raw = _flatten(_row("alert-9", "2026-01-01T00:00:09+00:00", "hazardous"))
    norm = conn.normalize(raw)
    assert norm == {
        "source": "orca",
        "category": "cloud",
        "external_id": "alert-9",
        "title": "Example rule",
        "description": "Example finding alert-9",
        "severity": "critical",
        "hostname": "example-host",
        "cloud_resource": "i-0example",
        "cloud_platform": "aws",
        "cloud_region": "eu-west-1",
        "rule_name": "Example rule",
        "raw_event": raw,
        "created_at": "2026-01-01T00:00:09+00:00",
    }
    assert raw["_envelope"] == {"id": "orca-alert-9", "type": "alert", "name": "alert-9"}


def test_normalize_serving_layer_alert_prefers_title_and_tolerates_gaps():
    conn = OrcaConnector(api_token="t")
    norm = conn.normalize({"AlertId": "x", "Title": "Named", "RiskLevel": "informational", "AssetData": {"asset_regions": []}})
    assert norm["title"] == "Named"
    assert norm["severity"] == "info"
    assert norm["cloud_region"] is None
    assert norm["description"] == ""


def test_custom_api_url_strips_trailing_slash():
    conn = OrcaConnector(api_token="t", api_url="https://api.eu.orcasecurity.io/")
    assert conn._api_url == "https://api.eu.orcasecurity.io"


@respx.mock
@pytest.mark.asyncio
@pytest.mark.parametrize("error", [httpx.ConnectError, httpx.ReadTimeout])
async def test_transport_error_fails_the_poll_and_names_its_type(error):
    respx.post(_PROBE_URL).mock(side_effect=error("detail that stays out of the log"))
    with structlog.testing.capture_logs() as logs, pytest.raises(RuntimeError, match=error.__name__):
        await OrcaConnector(api_token="t").fetch_alerts()
    assert [(e["event"], e["error"]) for e in logs] == [("orca.fetch_exception", error.__name__)]


@respx.mock
@pytest.mark.asyncio
async def test_console_forbidden_fails_poll_without_logging_body():
    respx.post(_PROBE_URL).mock(return_value=httpx.Response(403, text=_HTML_PAGE, headers={"content-type": "text/html"}))
    with structlog.testing.capture_logs() as logs, pytest.raises(RuntimeError, match="web console"):
        await OrcaConnector(api_token="t").fetch_alerts()
    assert any(e.get("reason") == "html_response" and e.get("status") == 403 for e in logs)
    assert _HTML_PAGE not in str(logs)
