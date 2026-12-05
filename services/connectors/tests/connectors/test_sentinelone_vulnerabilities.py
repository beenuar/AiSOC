"""SentinelOne surfaces per-endpoint CVE findings as vulnerability inventory.

The Application Risk ``risks`` endpoint is one row per (endpoint, CVE). It is
pulled **per site** — the token spans every site/customer, so an account-wide
read both 500s at scale and would mix tenants. No delta window and no sort: the
sweep filters to the high-value subset (``severities=CRITICAL`` then ``HIGH``,
cursor-paged) and a per-poll cap keeps CRITICAL first; transient 500s (the
endpoint is flaky) retry. Each row maps to the ``sync_findings`` shape →
``assets`` + ``asset_vulnerabilities``.
"""

from __future__ import annotations

import httpx
import pytest
from app.connectors import sentinelone
from app.connectors.base import Capability
from app.connectors.sentinelone import SentinelOneConnector

_SITE = "site-7"


def _risk_row(i: int, **overrides) -> dict:
    row = {
        "id": f"risk-{i}",
        "cveId": f"CVE-2024-{1000 + i}",
        "severity": "High",
        "baseScore": "8.8",
        "cvssVersion": "3.1",
        "endpointId": f"ep-{i}",
        "endpointName": f"WKSTN-{i:02d}",
        "endpointType": "workstation",
        "osType": "windows",
        "applicationName": "Acme Reader",
        "applicationVendor": "Acme",
        "applicationVersion": "1.2.3",
        "detectionDate": "2026-12-01T00:00:00Z",
        "status": "active",
    }
    row.update(overrides)
    return row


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


def test_declares_pull_vulnerabilities() -> None:
    assert Capability.PULL_VULNERABILITIES in SentinelOneConnector.capabilities()


class TestNormalizeVulnerability:
    def test_maps_a_risk_row_to_the_sync_findings_shape(self) -> None:
        finding = _connector().normalize_vulnerability(_risk_row(1))
        assert finding == {
            "cve_id": "CVE-2024-1001",
            "hostname": "WKSTN-01",
            "ip_address": None,
            "severity": "high",
            "cvss_score": 8.8,
            "title": "Acme Reader 1.2.3: CVE-2024-1001",
            "source": "sentinelone",
            "external_id": "risk-1",
        }

    def test_critical_severity_is_preserved(self) -> None:
        finding = _connector().normalize_vulnerability(_risk_row(1, severity="Critical"))
        assert finding is not None
        assert finding["severity"] == "critical"

    def test_uppercase_severity_is_mapped_not_defaulted(self) -> None:
        # The live API ships severity UPPER-CASED ("LOW"/"HIGH"/"CRITICAL"). A
        # title-case-only map silently defaulted every one to "medium" — the
        # exact mislabel this guards against.
        conn = _connector()
        for raw, expected in [("LOW", "low"), ("HIGH", "high"), ("CRITICAL", "critical")]:
            finding = conn.normalize_vulnerability(_risk_row(1, severity=raw))
            assert finding is not None
            assert finding["severity"] == expected

    def test_unknown_severity_is_info_not_a_fabricated_medium(self) -> None:
        finding = _connector().normalize_vulnerability(_risk_row(1, severity="wat"))
        assert finding is not None
        assert finding["severity"] == "info"

    def test_cve_id_is_upper_cased(self) -> None:
        finding = _connector().normalize_vulnerability(_risk_row(1, cveId="cve-2024-1001"))
        assert finding is not None
        assert finding["cve_id"] == "CVE-2024-1001"

    def test_unparseable_base_score_is_none_not_a_crash(self) -> None:
        finding = _connector().normalize_vulnerability(_risk_row(1, baseScore="N/A"))
        assert finding is not None
        assert finding["cvss_score"] is None

    def test_row_without_cve_is_skipped(self) -> None:
        assert _connector().normalize_vulnerability(_risk_row(1, cveId="")) is None

    def test_row_without_endpoint_is_skipped(self) -> None:
        assert _connector().normalize_vulnerability(_risk_row(1, endpointName="")) is None


@pytest.mark.asyncio
async def test_fetch_filters_critical_then_high_and_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    """No usable sort exists, so the sweep filters to the high-value subset:
    ``severities=CRITICAL`` (cursor-paged) then ``HIGH``. Scope survives every
    page, nothing is account-scoped, and CRITICAL is swept before HIGH."""
    seen: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/application-management/risks")
        p = dict(request.url.params)
        seen.append(p)
        sev, cur = p.get("severities"), p.get("cursor")
        if sev == "CRITICAL" and cur is None:
            return httpx.Response(200, json={"data": [_risk_row(i) for i in range(3)], "pagination": {"nextCursor": "cur-2"}})
        if sev == "CRITICAL" and cur == "cur-2":
            return httpx.Response(200, json={"data": [_risk_row(i) for i in range(3, 5)], "pagination": {"nextCursor": None}})
        if sev == "HIGH":
            return httpx.Response(200, json={"data": [_risk_row(i) for i in range(5, 7)], "pagination": {"nextCursor": None}})
        return httpx.Response(404, json={"errors": [{"detail": p}]})

    _patch_client(monkeypatch, handler)
    findings = await _connector().fetch_vulnerability_findings()

    assert len(findings) == 7  # 3 + 2 critical, then 2 high
    assert [p.get("severities") for p in seen] == ["CRITICAL", "CRITICAL", "HIGH"]
    assert all(p["siteIds"] == _SITE for p in seen)
    assert all("accountIds" not in p for p in seen), "account-wide read would mix tenants"
    assert all("sortBy" not in p for p in seen), "the baseScore sort surfaced NULLs first; severity filter replaces it"
    assert "cursor" not in seen[0] and seen[1]["cursor"] == "cur-2"


@pytest.mark.asyncio
async def test_fetch_caps_and_keeps_criticals_first(monkeypatch: pytest.MonkeyPatch) -> None:
    """When a site holds more high-value findings than one poll should write, the
    cap keeps CRITICAL and never reaches HIGH."""
    monkeypatch.setattr(sentinelone, "_VULN_FETCH_CAP", 2)
    seen_sev: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sev = request.url.params.get("severities")
        seen_sev.append(sev)
        return httpx.Response(200, json={"data": [_risk_row(i) for i in range(5)], "pagination": {"nextCursor": None}})

    _patch_client(monkeypatch, handler)
    findings = await _connector().fetch_vulnerability_findings()

    assert len(findings) == 2, "capped"
    assert set(seen_sev) == {"CRITICAL"}, "cap reached on CRITICAL — HIGH must not be swept"


@pytest.mark.asyncio
async def test_fetch_refuses_without_a_site(monkeypatch: pytest.MonkeyPatch) -> None:
    """No site = cross-tenant read. Refuse without issuing any request."""
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"data": [], "pagination": {"nextCursor": None}})

    _patch_client(monkeypatch, handler)
    out = await _connector(site_id=None).fetch_vulnerability_findings()

    assert out == []
    assert calls == 0, "a site-less pull must not hit the account-wide endpoint at all"


@pytest.mark.asyncio
async def test_fetch_retries_a_transient_500_then_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    """The endpoint 500s ~half the time and succeeds on retry — one 500 must not
    cost the page."""
    monkeypatch.setattr(sentinelone, "_VULN_RETRY_BACKOFF_S", 0.0)
    crit_attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal crit_attempts
        if request.url.params.get("severities") == "CRITICAL":
            crit_attempts += 1
            if crit_attempts == 1:
                return httpx.Response(500, json={"errors": [{"code": 5000010}]})
            return httpx.Response(200, json={"data": [_risk_row(1)], "pagination": {"nextCursor": None}})
        return httpx.Response(200, json={"data": [], "pagination": {"nextCursor": None}})  # HIGH empty

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_vulnerability_findings()

    assert crit_attempts == 2, "the first 500 should have been retried"
    assert [f["cve_id"] for f in out] == ["CVE-2024-1001"]


@pytest.mark.asyncio
async def test_fetch_gives_up_after_persistent_500s(monkeypatch: pytest.MonkeyPatch) -> None:
    """If a page keeps 500ing through its retries, the sweep returns what it has
    (here nothing) rather than raising and failing the connector tick."""
    monkeypatch.setattr(sentinelone, "_VULN_RETRY_BACKOFF_S", 0.0)
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(500, json={"errors": [{"code": 5000010}]})

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_vulnerability_findings()

    assert out == []
    # Each of the two severities exhausts its retries, then the sweep stops.
    assert attempts == 2 * sentinelone._VULN_PAGE_RETRIES


@pytest.mark.asyncio
async def test_fetch_raises_on_a_non_500_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 4xx is a real problem (bad scope / auth), not the known flakiness, so it
    must not be swallowed as 'no findings'."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"errors": [{"detail": "unauthorized"}]})

    _patch_client(monkeypatch, handler)
    with pytest.raises(httpx.HTTPStatusError):
        await _connector().fetch_vulnerability_findings()
