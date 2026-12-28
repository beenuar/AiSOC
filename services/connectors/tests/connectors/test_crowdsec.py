"""CrowdSec Local API connector (#356).

The wire shapes follow LAPI's own swagger (``pkg/models/localapi_swagger.yaml``):
``POST /v1/watchers/login`` returns ``{code, expire, token}``; ``GET /v1/alerts``
returns a JSON array of alerts and takes ``since``/``until`` as Go durations
and ``limit`` as a cap. Network is mocked at the HTTP boundary with respx, so
the connector's own request construction, paging and normalization all run.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import httpx
import pytest
import respx
from app.connectors import CONNECTOR_REGISTRY
from app.connectors.base import Capability
from app.connectors.crowdsec import _PAGE_LIMIT, CrowdSecConnector

_FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "crowdsec" / "sample_event.json"
_LAPI = "http://lapi.test:8080"


@pytest.fixture
def alert() -> dict:
    return json.loads(_FIXTURE.read_text())


def _connector() -> CrowdSecConnector:
    return CrowdSecConnector(machine_id="aisoc", machine_password="pw", lapi_url=_LAPI)


def _login(router: respx.Router) -> respx.Route:
    return router.post(f"{_LAPI}/v1/watchers/login").mock(
        return_value=httpx.Response(200, json={"code": 200, "expire": "2026-12-27T12:00:00Z", "token": "jwt-1"})
    )


def test_schema_registry_and_capabilities() -> None:
    schema = CrowdSecConnector.schema()
    assert schema.connector_id == "crowdsec"
    fields = {f.name: f for f in schema.fields}
    assert {"lapi_url", "machine_id", "machine_password"} <= set(fields)
    assert fields["machine_password"].type == "secret"
    assert CONNECTOR_REGISTRY["crowdsec"] is CrowdSecConnector
    assert Capability.PULL_ALERTS in CrowdSecConnector.capabilities()


def test_normalize_keeps_the_envelope_and_lifts_the_fields_rules_need(alert: dict) -> None:
    event = _connector().normalize(alert)
    assert event["raw_event"] is alert
    assert event["external_id"] == alert["uuid"]
    assert (event["src_ip"], event["src_country"], event["src_asn"]) == ("203.0.113.9", "NL", "64500")
    assert (event["rule_name"], event["action"], event["event_type"]) == ("crowdsecurity/ssh-bf", "ban", "crowdsec.alert")


@pytest.mark.parametrize(
    ("decisions", "simulated", "severity"),
    [
        ([{"origin": "crowdsec", "type": "ban"}], False, "high"),
        ([{"origin": "crowdsec", "type": "captcha"}], False, "medium"),
        ([], False, "low"),
        ([{"origin": "crowdsec", "type": "ban"}], True, "info"),
    ],
)
def test_the_remediation_taken_decides_severity(alert: dict, decisions: list, simulated: bool, severity: str) -> None:
    alert["decisions"], alert["simulated"] = decisions, simulated
    assert _connector().normalize(alert)["severity"] == severity


@pytest.mark.asyncio
async def test_fetch_logs_in_then_reads_alerts_for_the_window_and_drops_community_pulls(alert: dict) -> None:
    community = copy.deepcopy(alert)
    community.update(id=1, uuid="capi-1", scenario="update : +15000/-0 IPs")
    community["decisions"] = [{"origin": "CAPI", "type": "ban", "scope": "Ip", "value": "198.51.100.1"}]
    with respx.mock(assert_all_called=True) as router:
        login = _login(router)
        alerts = router.get(f"{_LAPI}/v1/alerts").mock(return_value=httpx.Response(200, json=[alert, community]))
        events = await _connector().fetch_alerts(since_seconds=600)

    assert json.loads(login.calls[0].request.content) == {"machine_id": "aisoc", "password": "pw", "scenarios": []}
    sent = alerts.calls[0].request
    assert sent.headers["Authorization"] == "Bearer jwt-1"
    assert (sent.url.params["since"], sent.url.params["until"], sent.url.params["limit"]) == ("600s", "0s", str(_PAGE_LIMIT))
    assert [e["external_id"] for e in events] == [alert["uuid"]], "a community blocklist pull was ingested as a detection"


@pytest.mark.asyncio
async def test_a_full_page_narrows_the_window_and_reads_to_the_end(alert: dict) -> None:
    def make(i: int, ts: str) -> dict:
        a = copy.deepcopy(alert)
        a.update(id=i, uuid=f"u-{i}", created_at=ts)
        return a

    # Relative to now: the connector stops narrowing once the oldest alert
    # is at/before the window floor (now - since_seconds), so hard-coded
    # timestamps expire 24h after they are written.
    import datetime as dt

    now = dt.datetime.now(dt.UTC)

    def ts(minutes_ago: int) -> str:
        return (now - dt.timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")

    first = [make(i, ts(55)) for i in range(_PAGE_LIMIT - 1)] + [make(9999, ts(60))]
    second = [make(9999, ts(60)), make(10000, ts(65))]
    with respx.mock(assert_all_called=True) as router:
        _login(router)
        alerts = router.get(f"{_LAPI}/v1/alerts").mock(side_effect=[httpx.Response(200, json=first), httpx.Response(200, json=second)])
        events = await _connector().fetch_alerts(since_seconds=24 * 3600)

    assert len(alerts.calls) == 2, "a full page was treated as the whole window"
    first_until = int(alerts.calls[0].request.url.params["until"].rstrip("s"))
    second_until = int(alerts.calls[1].request.url.params["until"].rstrip("s"))
    assert second_until > first_until, "the second read did not end before the first page's oldest alert"
    ids = [e["external_id"] for e in events]
    assert len(ids) == len(set(ids)) == _PAGE_LIMIT + 1, "the overlap was not de-duplicated, or an alert was lost"


@pytest.mark.asyncio
async def test_a_window_that_cannot_narrow_stops_instead_of_spinning(alert: dict) -> None:
    import datetime as dt

    now = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    same_second = []
    for i in range(_PAGE_LIMIT):
        a = copy.deepcopy(alert)
        a.update(id=i, uuid=f"s-{i}", created_at=now)
        same_second.append(a)
    with respx.mock() as router:
        _login(router)
        alerts = router.get(f"{_LAPI}/v1/alerts").mock(return_value=httpx.Response(200, json=same_second))
        events = await _connector().fetch_alerts(since_seconds=3600)
    assert len(alerts.calls) == 1
    assert len(events) == _PAGE_LIMIT


@pytest.mark.asyncio
async def test_connection_reports_a_refused_login() -> None:
    with respx.mock() as router:
        router.post(f"{_LAPI}/v1/watchers/login").mock(return_value=httpx.Response(403, json={"message": "invalid credentials"}))
        result = await _connector().test_connection()
    assert result["success"] is False and "403" in result["error"]


@pytest.mark.asyncio
async def test_connection_succeeds_on_login_and_an_alert_read(alert: dict) -> None:
    with respx.mock() as router:
        _login(router)
        router.get(f"{_LAPI}/v1/alerts").mock(return_value=httpx.Response(200, json=[alert]))
        result = await _connector().test_connection()
    assert result == {"success": True, "connector": "crowdsec"}
