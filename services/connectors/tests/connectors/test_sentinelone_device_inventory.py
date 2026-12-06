"""SentinelOne surfaces its managed agents as device inventory.

The ``/web/api/v2.1/agents`` endpoint is one row per endpoint. It is pulled
**per site** — the token spans every site/customer, so an account-wide read
would mix tenants. Each agent maps to a :class:`app.workforce.DeviceRecord`,
which the scheduler materialises into ``workforce_devices`` (owner, OS,
encryption and EDR agent health). SentinelOne is an EDR, not an MDM, so it
reports no policy-compliance state; ``compliance_state`` stays ``unknown``
rather than being fabricated from agent health.
"""

from __future__ import annotations

import httpx
import pytest
from app.connectors import sentinelone
from app.connectors.base import Capability
from app.connectors.sentinelone import SentinelOneConnector
from app.workforce import COMPLIANCE_STATES, DeviceRecord

_SITE = "site-7"


def _agent(i: int, **overrides) -> dict:
    agent = {
        "id": f"agent-{i}",
        "uuid": f"uuid-{i}",
        "computerName": f"WKSTN-{i:02d}",
        "osName": "Windows 10 Pro",
        "osRevision": "10.0.19045",
        "osType": "windows",
        "machineType": "laptop",
        "encryptedApplications": True,
        "serialNumber": f"SER{i:04d}",
        "lastActiveDate": "2026-12-05T20:34:08.303888Z",
        "isActive": True,
        "isUpToDate": True,
        "infected": False,
        "isDecommissioned": False,
        "isUninstalled": False,
        "lastLoggedInUserName": "CORP\\jdoe",
        "siteId": _SITE,
    }
    agent.update(overrides)
    return agent


def _patch_client(monkeypatch: pytest.MonkeyPatch, handler) -> None:  # noqa: ANN001
    real_client = httpx.AsyncClient

    def factory(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(sentinelone.httpx, "AsyncClient", factory)


def _connector(**kw) -> SentinelOneConnector:
    kw.setdefault("api_token", "t")  # noqa: S106 — test token
    kw.setdefault("base_url", "https://s1.example")
    kw.setdefault("site_id", _SITE)
    return SentinelOneConnector(**kw)


def test_declares_pull_device_inventory() -> None:
    assert Capability.PULL_DEVICE_INVENTORY in SentinelOneConnector.capabilities()


class TestNormalizeDevice:
    def test_maps_an_agent_to_a_device_record(self) -> None:
        record = _connector().normalize_device(_agent(1))
        assert record == DeviceRecord(
            external_id="agent-1",
            hostname="WKSTN-01",
            owner_email=None,
            owner_external_id=None,
            compliance_state="unknown",
            os_name="Windows 10 Pro",
            os_version="10.0.19045",
            encrypted=True,
            edr_agent_health="healthy",
            serial_number="SER0001",
            last_seen="2026-12-05T20:34:08.303888Z",
        )

    def test_compliance_state_is_unknown_and_in_the_closed_set(self) -> None:
        # S1 is an EDR, not an MDM: it reports no policy compliance. "unknown"
        # is honest; deriving compliance from agent health would overload it.
        record = _connector().normalize_device(_agent(1))
        assert record is not None
        assert record.compliance_state == "unknown"
        assert record.compliance_state in COMPLIANCE_STATES

    def test_owner_email_is_not_fabricated_from_the_login_name(self) -> None:
        # lastLoggedInUserName is "DOMAIN\\user", not an email and not ownership.
        record = _connector().normalize_device(_agent(1, lastLoggedInUserName="CORP\\alice"))
        assert record is not None
        assert record.owner_email is None
        assert record.owner_external_id is None

    def test_encryption_is_tri_state(self) -> None:
        on = _connector().normalize_device(_agent(1, encryptedApplications=True))
        off = _connector().normalize_device(_agent(1, encryptedApplications=False))
        missing_row = _agent(1)
        missing_row.pop("encryptedApplications")
        missing = _connector().normalize_device(missing_row)
        assert on is not None and on.encrypted is True
        assert off is not None and off.encrypted is False
        # Not reported must be None, never a fabricated False (which would read
        # as a real "unencrypted" finding on every un-evaluated device).
        assert missing is not None and missing.encrypted is None

    @pytest.mark.parametrize(
        ("overrides", "expected"),
        [
            ({}, "healthy"),
            ({"infected": True}, "infected"),
            ({"isDecommissioned": True}, "decommissioned"),
            ({"isUninstalled": True}, "decommissioned"),
            ({"isActive": False}, "inactive"),
            ({"isUpToDate": False}, "outdated"),
            # infected outranks every other signal.
            ({"infected": True, "isActive": False, "isUpToDate": False}, "infected"),
        ],
    )
    def test_edr_agent_health_is_derived_by_precedence(self, overrides, expected) -> None:  # noqa: ANN001
        record = _connector().normalize_device(_agent(1, **overrides))
        assert record is not None
        assert record.edr_agent_health == expected

    def test_agent_health_is_none_when_no_signal_is_reported(self) -> None:
        row = _agent(1)
        for k in ("isActive", "isUpToDate", "infected", "isDecommissioned", "isUninstalled"):
            row.pop(k, None)
        record = _connector().normalize_device(row)
        assert record is not None
        assert record.edr_agent_health is None

    def test_row_without_an_id_is_skipped(self) -> None:
        assert _connector().normalize_device(_agent(1, id="")) is None

    def test_missing_optional_strings_become_none_not_empty(self) -> None:
        record = _connector().normalize_device(_agent(1, serialNumber=None, osRevision=""))
        assert record is not None
        assert record.serial_number is None
        assert record.os_version is None


@pytest.mark.asyncio
async def test_fetch_devices_scopes_to_site_and_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every request carries the site, never an account-wide scope, and the
    cursor walks all pages."""
    seen: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/web/api/v2.1/agents")
        p = dict(request.url.params)
        seen.append(p)
        if p.get("cursor") is None:
            return httpx.Response(200, json={"data": [_agent(i) for i in range(2)], "pagination": {"nextCursor": "cur-2"}})
        return httpx.Response(200, json={"data": [_agent(2)], "pagination": {"nextCursor": None}})

    _patch_client(monkeypatch, handler)
    devices = await _connector().fetch_devices()

    assert [d.external_id for d in devices] == ["agent-0", "agent-1", "agent-2"]
    assert all(p["siteIds"] == _SITE for p in seen)
    assert all("accountIds" not in p for p in seen), "account-wide read would mix tenants"
    assert "cursor" not in seen[0] and seen[1]["cursor"] == "cur-2"


@pytest.mark.asyncio
async def test_fetch_devices_refuses_without_a_site(monkeypatch: pytest.MonkeyPatch) -> None:
    """No site = cross-tenant read. Refuse without issuing any request."""
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"data": [], "pagination": {"nextCursor": None}})

    _patch_client(monkeypatch, handler)
    out = await _connector(site_id=None).fetch_devices()

    assert out == []
    assert calls == 0, "a site-less pull must not hit the account-wide endpoint at all"


@pytest.mark.asyncio
async def test_fetch_devices_bounds_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    """A cursor that never ends must not loop forever."""
    monkeypatch.setattr(sentinelone, "_MAX_DEVICE_PAGES", 3)
    pages = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal pages
        pages += 1
        return httpx.Response(200, json={"data": [_agent(pages)], "pagination": {"nextCursor": "always"}})

    _patch_client(monkeypatch, handler)
    devices = await _connector().fetch_devices()

    assert pages == 3, "stopped at the page cap"
    assert len(devices) == 3


@pytest.mark.asyncio
async def test_fetch_devices_raises_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 4xx/5xx is a real problem (bad scope / auth), not swallowed as empty."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"errors": [{"detail": "unauthorized"}]})

    _patch_client(monkeypatch, handler)
    with pytest.raises(httpx.HTTPStatusError):
        await _connector().fetch_devices()
