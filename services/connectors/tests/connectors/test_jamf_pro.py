"""Jamf Pro device context (#356).

Wire shapes follow the Jamf Pro API schema for
``GET /api/v4/computers-inventory`` (``{"totalCount", "results"}`` with
``general``, ``userAndLocation``, ``operatingSystem``, ``hardware`` and
``diskEncryption`` sections) and its OAuth client-credentials token URL
``/api/v1/oauth/token``. The connector runs over ``httpx.MockTransport``, so its
own requests, paging and mapping all execute.
"""

from __future__ import annotations

import httpx
import pytest
from app.connectors.jamf_pro import _PAGE_SIZE, JamfProConnector

_BASE = "https://acme.jamfcloud.com"


def _computer(i: int, state: str = "ENCRYPTED") -> dict:
    return {
        "id": str(i),
        "udid": f"0000-{i:04d}",
        "general": {"name": f"mac-{i:04d}", "lastContact": "2026-12-27T09:00:00.000Z"},
        "userAndLocation": {"username": f"user{i}", "realname": f"User {i}", "email": f"user{i}@example.com"},
        "operatingSystem": {"name": "macOS", "version": "15.2", "build": "24C101"},
        "hardware": {"serialNumber": f"C02X{i:06d}"},
        "diskEncryption": {"bootPartitionEncryptionDetails": {"partitionName": "Macintosh HD", "partitionFileVault2State": state}},
    }


class Vendor:
    def __init__(self, computers: list[dict]) -> None:
        self.computers = computers
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/api/v1/oauth/token":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 1200, "token_type": "Bearer"})
        if request.url.path == "/api/v4/computers-inventory":
            page = int(request.url.params["page"])
            size = int(request.url.params["page-size"])
            chunk = self.computers[page * size : (page + 1) * size]
            return httpx.Response(200, json={"totalCount": len(self.computers), "results": chunk})
        return httpx.Response(404)


def _connector(vendor: Vendor) -> JamfProConnector:
    return JamfProConnector(instance_url=_BASE + "/", client_id="cid", client_secret="sec", transport=httpx.MockTransport(vendor))


@pytest.mark.asyncio
async def test_the_token_is_a_client_credentials_grant_at_the_documented_url() -> None:
    vendor = Vendor([_computer(1)])
    await _connector(vendor).fetch_devices()
    token = vendor.requests[0]
    assert (token.method, token.url.path) == ("POST", "/api/v1/oauth/token")
    form = dict(httpx.QueryParams(token.content.decode()))
    assert form == {"grant_type": "client_credentials", "client_id": "cid", "client_secret": "sec"}
    inventory = vendor.requests[1]
    assert inventory.headers["Authorization"] == "Bearer tok"
    sections = set(inventory.url.params.get_list("section"))
    assert sections == {"GENERAL", "HARDWARE", "USER_AND_LOCATION", "OPERATING_SYSTEM", "DISK_ENCRYPTION"}


@pytest.mark.asyncio
async def test_every_page_of_the_fleet_is_read() -> None:
    vendor = Vendor([_computer(i) for i in range(_PAGE_SIZE * 2 + 7)])
    records = await _connector(vendor).fetch_devices()
    assert len(records) == _PAGE_SIZE * 2 + 7, "a fleet past one page was cut off"
    pages = [int(r.url.params["page"]) for r in vendor.requests if r.url.path.endswith("computers-inventory")]
    assert pages == [0, 1, 2]


@pytest.mark.asyncio
async def test_the_record_carries_the_documented_fields() -> None:
    (record,) = await _connector(Vendor([_computer(7)])).fetch_devices()
    assert record.external_id == "7"
    assert (record.hostname, record.owner_email, record.owner_external_id) == ("mac-0007", "user7@example.com", "user7")
    assert (record.os_name, record.os_version, record.serial_number) == ("macOS", "15.2", "C02X000007")
    assert record.last_seen == "2026-12-27T09:00:00.000Z"
    assert record.compliance_state == "unknown", "Jamf Pro publishes no compliance verdict; none is invented"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("state", "encrypted"),
    [("ENCRYPTED", True), ("UNENCRYPTED", False), ("DECRYPTED", False), ("ENCRYPTING", None), ("RESTART_NEEDED", None), ("UNKNOWN", None)],
)
async def test_filevault_keeps_the_tri_state(state: str, encrypted: bool | None) -> None:
    (record,) = await _connector(Vendor([_computer(1, state)])).fetch_devices()
    assert record.encrypted is encrypted


@pytest.mark.asyncio
async def test_no_alerts_are_claimed() -> None:
    assert await _connector(Vendor([])).fetch_alerts() == []


@pytest.mark.asyncio
async def test_connection_reads_one_computer() -> None:
    vendor = Vendor([_computer(1)])
    assert await _connector(vendor).test_connection() == {"success": True, "connector": "jamf_pro"}
    assert vendor.requests[-1].url.params["page-size"] == "1"
