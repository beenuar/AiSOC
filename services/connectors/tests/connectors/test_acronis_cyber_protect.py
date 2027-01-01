"""Acronis Cyber Protect Cloud, through httpx's real client against a scripted API.

The API answers as Acronis documents it: a token from /api/2/idp/token for
HTTP Basic client credentials, the client's tenant from /api/2/clients, child
tenants from /api/2/tenants/{id}/children, and alerts from the Alert Manager
filtered by tenant and nanosecond updated_at, with ``skip`` naming alert IDs to
leave out and no page cursor.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs

import httpx
import pytest
from app.connectors import acronis_cyber_protect
from app.connectors.acronis_cyber_protect import AcronisCyberProtectConnector, _nanoseconds

DC = "https://eu8-cloud.acronis.com"
PARTNER = "11111111-1111-1111-1111-111111111111"
FOLDER = "22222222-2222-2222-2222-222222222222"
ACME = "33333333-3333-3333-3333-333333333333"
ACME_UNIT = "44444444-4444-4444-4444-444444444444"
GLOBEX = "55555555-5555-5555-5555-555555555555"
TENANTS = {
    PARTNER: {"id": PARTNER, "name": "MSP", "kind": "partner"},
    FOLDER: {"id": FOLDER, "name": "Region North", "kind": "folder", "parent_id": PARTNER},
    ACME: {"id": ACME, "name": "Acme", "kind": "customer", "parent_id": FOLDER},
    ACME_UNIT: {"id": ACME_UNIT, "name": "Acme Paris", "kind": "unit", "parent_id": ACME},
    GLOBEX: {"id": GLOBEX, "name": "Globex", "kind": "customer", "parent_id": PARTNER},
}
CHILDREN = {PARTNER: [FOLDER, GLOBEX], FOLDER: [ACME], ACME: [ACME_UNIT], ACME_UNIT: [], GLOBEX: []}


def _iso(minutes_ago: float, nanos: int = 0) -> str:
    t = datetime.now(UTC) - timedelta(minutes=minutes_ago)
    return t.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}Z"


def _ns(stamp: str) -> int:
    value = _nanoseconds(stamp)
    assert value is not None
    return value


def alert(aid: str, tenant: str, updated: str, *, severity: str = "critical") -> dict:
    return {
        "id": aid,
        "type": "EdrIncident",
        "severity": severity,
        "category": "EDR",
        "createdAt": updated,
        "updatedAt": updated,
        "tenant": {"id": tenant, "locator": "/x/"},
        "details": {"resourceName": "DESKTOP-VBTMUIG", "resourceId": "res-1", "verdict": "Malicious threat", "incidentId": "inc-1"},
    }


class Acronis:
    """A scripted Acronis data centre; `alerts` is the whole store, filtered like the API."""

    def __init__(self, client_tenant: str = PARTNER, alerts: list[dict] | None = None, page: int = 500) -> None:
        self.client_tenant = client_tenant
        self.alerts = alerts or []
        self.page = page
        self.alert_requests: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/2/idp/token":
            assert request.headers["authorization"] == "Basic " + base64.b64encode(b"cid:secret").decode()
            assert parse_qs(request.content.decode()) == {"grant_type": ["client_credentials"]}
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        assert request.headers.get("authorization") == "Bearer tok"
        if path == "/api/2/clients/cid":
            return httpx.Response(200, json={"tenant_id": self.client_tenant})
        if path.startswith("/api/2/tenants/") and path.endswith("/children"):
            tid = path.split("/")[4]
            return httpx.Response(200, json={"items": [TENANTS[c] for c in CHILDREN[tid]]})
        if path.startswith("/api/2/tenants/"):
            return httpx.Response(200, json=TENANTS[path.split("/")[4]])
        if path == "/api/alert_manager/v1/alerts":
            q = dict(request.url.params)
            self.alert_requests.append(q)
            wanted = set(q["tenant"].split(","))
            skip = set(q.get("skip", "").split(",")) - {""}
            op, value = q.get("updated_at", "gt(0)").rstrip(")").split("(")
            bound = int(value)
            # Deliberately ignores the tenant filter for one tenant, the way a
            # widened API filter would: the connector must still drop it.
            rows = [
                a
                for a in sorted(self.alerts, key=lambda a: (a["updatedAt"], a["id"]))
                if (a["tenant"]["id"] in wanted or a["tenant"]["id"] == GLOBEX)
                and a["id"] not in skip
                and (_ns(a["updatedAt"]) > bound if op == "gt" else _ns(a["updatedAt"]) >= bound)
            ]
            return httpx.Response(200, json={"items": rows[: int(q["limit"])], "paging": {"cursors": {}}})
        return httpx.Response(404)


def connector(api: Acronis, customers: str = "") -> AcronisCyberProtectConnector:
    return AcronisCyberProtectConnector(DC, "cid", "secret", customers, transport=httpx.MockTransport(api))


@pytest.mark.asyncio
async def test_a_partner_client_with_no_customer_named_is_refused_and_shown_its_customers() -> None:
    result = await connector(Acronis()).test_connection()
    assert result["success"] is False
    assert "can see 3 customer" in result["error"]
    for name, tid in (("Acme", ACME), ("Acme Paris", ACME_UNIT), ("Globex", GLOBEX)):
        assert f"{name} {tid}" in result["error"]
    assert "Region North" not in result["error"], "a folder is not a customer"


@pytest.mark.asyncio
async def test_customers_lists_every_customer_and_unit_below_the_partner() -> None:
    found = await connector(Acronis()).customers()
    assert [(c["name"], c["kind"]) for c in found] == [("Acme", "customer"), ("Acme Paris", "unit"), ("Globex", "customer")]


@pytest.mark.asyncio
async def test_only_mapped_customers_alerts_are_delivered() -> None:
    api = Acronis(alerts=[alert("a1", ACME, _iso(2)), alert("g1", GLOBEX, _iso(2)), alert("u1", ACME_UNIT, _iso(1))])
    c = connector(api, f"{ACME}, {ACME_UNIT}")
    out = await c.fetch_alerts(600)
    assert {e["external_id"] for e in out} == {"a1", "u1"}
    assert c.dropped_unmapped == 1, "the alert of a customer not mapped here is dropped and counted"
    assert api.alert_requests[0]["tenant"] == ",".join(sorted([ACME, ACME_UNIT]))


@pytest.mark.asyncio
async def test_a_page_boundary_inside_one_instant_loses_and_repeats_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    same = _iso(3, 123456789)
    rows = (
        [alert(f"a{i}", ACME, _iso(5, i)) for i in range(3)] + [alert(f"s{i}", ACME, same) for i in range(4)] + [alert("z", ACME, _iso(1))]
    )
    api = Acronis(alerts=rows)
    c = connector(api, ACME)
    # Pages of 4: the first ends inside the instant shared by s0..s3.
    monkeypatch.setattr(acronis_cyber_protect, "_PAGE_SIZE", 4)
    out = await c.fetch_alerts(600)
    ids = [e["external_id"] for e in out]
    assert sorted(ids) == sorted(r["id"] for r in rows)
    assert len(ids) == len(set(ids))
    assert api.alert_requests[1]["updated_at"].startswith("ge(")
    assert set(api.alert_requests[1]["skip"].split(",")) == {"s0"}


@pytest.mark.asyncio
async def test_the_envelope_keeps_device_severity_and_ids() -> None:
    api = Acronis(alerts=[alert("a1", ACME, _iso(1), severity="error"), alert("a2", ACME, _iso(1), severity="warning")])
    out = {e["external_id"]: e for e in await connector(api, ACME).fetch_alerts(600)}
    a1 = out["a1"]
    assert a1["severity"] == "high" and out["a2"]["severity"] == "medium"
    assert a1["hostname"] == "DESKTOP-VBTMUIG" and a1["device_id"] == "res-1"
    assert a1["vendor_tenant_id"] == ACME and a1["incident_id"] == "inc-1"
    assert a1["raw_event"]["id"] == "a1"


@pytest.mark.asyncio
async def test_a_client_inside_one_customer_needs_no_mapping() -> None:
    api = Acronis(client_tenant=ACME, alerts=[alert("a1", ACME, _iso(1))])
    result = await connector(api).test_connection()
    assert result == {"success": True, "connector": "acronis_cyber_protect", "customer_tenants": [ACME]}


def test_the_secret_goes_only_to_an_acronis_data_centre() -> None:
    for bad in ("http://eu8-cloud.acronis.com", "https://acronis.com.evil.test", "https://eu8-cloud.acronis.com/x?y", "https://evil.test"):
        with pytest.raises(ValueError):
            AcronisCyberProtectConnector(bad, "cid", "secret")
    with pytest.raises(ValueError):
        AcronisCyberProtectConnector(DC, "cid", "secret", "not-a-uuid")


def test_nanoseconds_keep_the_fraction() -> None:
    assert _ns("2026-12-28T10:00:00.000000001Z") == _ns("2026-12-28T10:00:00Z") + 1
    assert _nanoseconds("garbage") is None


@pytest.mark.asyncio
async def test_resume_preserves_submicrosecond_updates() -> None:
    # The API pages by nanosecond. The durable cursor must use the same order
    # even when the next update has the same ID or sorts before the old ID.
    earlier = _iso(3, 123456700)
    later = earlier.replace(".123456700", ".123456701")
    api = Acronis(alerts=[alert("z", ACME, earlier)])
    first = connector(api, ACME)
    await first.fetch_alerts(600)
    api.alerts = [alert("z", ACME, later), alert("a", ACME, later)]
    resumed = connector(api, ACME)
    resumed.set_checkpoint(first.get_checkpoint())
    assert [e["external_id"] for e in await resumed.fetch_alerts(600)] == ["a", "z"]
    assert resumed.get_checkpoint() == {"time": later, "id": "z"}


@pytest.mark.asyncio
async def test_staged_cursor_uses_the_latest_nanosecond_before_the_id() -> None:
    earlier = _iso(3, 123456700)
    later = earlier.replace(".123456700", ".123456701")
    api = Acronis(alerts=[alert("z", ACME, earlier), alert("a", ACME, later)])
    c = connector(api, ACME)
    await c.fetch_alerts(600)
    assert c.get_checkpoint() == {"time": later, "id": "a"}
    resumed = connector(api, ACME)
    resumed.set_checkpoint(c.get_checkpoint())
    assert await resumed.fetch_alerts(600) == []
