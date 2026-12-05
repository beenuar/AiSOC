"""Wave 1 — fuse-time enrichment maps enrichment-service results into the
schema the confidence scorer + vuln boost read, and stays honest (no TI without
a real match) and fail-soft."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest
from app.models.alert import RawAlert
from app.services.alert_enricher import AlertEnricher
from app.services.confidence import _ti_contribution


class _FakeResp:
    def __init__(self, status: int, payload: dict[str, Any]) -> None:
        self.status_code = status
        self._payload = payload

    def json(self) -> dict[str, Any]:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def _fake_client_factory(resp=None, *, error: Exception | None = None):
    class _FakeClient:
        def __init__(self, *a, **k) -> None:
            self.captured: dict[str, Any] = {}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, json=None, headers=None):
            if error is not None:
                raise error
            _fake_client_factory.last = {"url": url, "json": json, "headers": headers or {}}
            return resp

    return _FakeClient


def _alert(**kw) -> RawAlert:
    base = {"tenant_id": uuid4(), "source": "detection", "title": "t"}
    base.update(kw)
    return RawAlert(**base)


def _enricher() -> AlertEnricher:
    return AlertEnricher(base_url="http://enrich.test:8082", timeout_seconds=1.0, malicious_risk_floor=50.0)


def test_extract_iocs_deduplicates_and_types():
    alert = _alert(src_ip="1.2.3.4", dst_ip="1.2.3.4", domain="evil.test", file_hash="abcd")
    items = AlertEnricher.extract_iocs(alert)
    # src_ip and dst_ip are the same value -> one ip entry.
    assert {"ioc_type": "ip", "value": "1.2.3.4"} in items
    assert {"ioc_type": "domain", "value": "evil.test"} in items
    assert {"ioc_type": "hash", "value": "abcd"} in items
    assert sum(1 for i in items if i["value"] == "1.2.3.4") == 1


_SHA256 = "a" * 64
_SHA1 = "b" * 40
_MD5 = "c" * 32


def _edr_alert(**kw) -> RawAlert:
    """An EDR alert whose OCSF event carries the file's full fingerprint set.

    This mirrors what the ingest normalizer projects into ``file.fingerprints``
    and what the promoter stores verbatim as ``raw_event`` — strongest hash
    first, so ``fingerprints[0].value`` is the ``file_hash`` the promoter lifts.
    """
    fps = [
        {"algorithm_id": 3, "algorithm": "SHA-256", "value": _SHA256},
        {"algorithm_id": 2, "algorithm": "SHA-1", "value": _SHA1},
        {"algorithm_id": 1, "algorithm": "MD5", "value": _MD5},
    ]
    return _alert(file_hash=_SHA256, raw_event={"file": {"fingerprints": fps}}, **kw)


def test_extract_iocs_emits_every_fingerprint_hash():
    # A feed or the tenant's own store may carry the file by any algorithm, so
    # every fingerprint — not only the primary file_hash — becomes a hash IOC.
    items = AlertEnricher.extract_iocs(_edr_alert())
    hashes = {i["value"] for i in items if i["ioc_type"] == "hash"}
    assert hashes == {_SHA256, _SHA1, _MD5}


def test_extract_iocs_does_not_duplicate_primary_fingerprint():
    # file_hash == fingerprints[0].value — it must appear exactly once, and the
    # three distinct fingerprints produce three hash IOCs, no dupes.
    items = AlertEnricher.extract_iocs(_edr_alert())
    assert sum(1 for i in items if i["value"] == _SHA256) == 1
    assert sum(1 for i in items if i["ioc_type"] == "hash") == 3


def test_extract_iocs_skips_malformed_fingerprints_keeps_valid_siblings():
    alert = _alert(
        file_hash=_SHA256,
        raw_event={
            "file": {
                "fingerprints": [
                    {"algorithm": "SHA-256", "value": _SHA256},  # valid primary
                    {"algorithm": "SHA-1", "value": _SHA1},  # valid sibling
                    {"algorithm": "MD5", "value": ""},  # empty -> skip
                    {"algorithm": "MD5"},  # no value -> skip
                    "not-a-dict",  # junk -> skip
                    {"value": 12345},  # non-str -> skip
                ]
            }
        },
    )
    hashes = {i["value"] for i in AlertEnricher.extract_iocs(alert) if i["ioc_type"] == "hash"}
    assert hashes == {_SHA256, _SHA1}


def test_extract_iocs_no_fingerprints_keeps_scalar_hash():
    # Vendor-asserted / non-EDR alert: no raw_event fingerprints, scalar only.
    items = AlertEnricher.extract_iocs(_alert(file_hash="abcd"))
    assert [i for i in items if i["ioc_type"] == "hash"] == [{"ioc_type": "hash", "value": "abcd"}]


def test_to_enrichments_malicious_result_produces_ti_hit_and_fires_scorer():
    results = [
        {
            "value": "45.9.148.99",
            "risk_score": 88.0,
            "malicious_votes": 7,
            "sources": [{"name": "VirusTotal"}, {"name": "OTX"}],
            "classification": {"threat_actors": ["FIN7"]},
            "vulnerabilities": [{"cve": "CVE-2024-1234", "kev": True, "cvss": 9.8, "exploited": True}],
        }
    ]
    enr = _enricher().to_enrichments(results)
    # Source-keyed hits the confidence scorer reads.
    assert enr["virustotal"]["hit"] is True
    assert "45.9.148.99" in enr["virustotal"]["matches"]
    assert enr["otx"]["hit"] is True
    assert enr["kev"]["matches"] == ["CVE-2024-1234"]
    # vuln_boost schema.
    assert enr["vulnerabilities"][0]["cve_id"] == "CVE-2024-1234"
    assert enr["vulnerabilities"][0]["is_exploited"] is True
    # threat_intel summary for the rail.
    assert enr["threat_intel"]["threat_actors"] == ["FIN7"]
    # The confidence TI factor now fires positive (was -0.3 "no TI match").
    contrib, _ = _ti_contribution(enr)
    assert contrib > 0


def test_to_enrichments_benign_result_is_empty_no_fake_ti():
    results = [{"value": "10.0.0.1", "risk_score": 2.0, "malicious_votes": 0, "sources": [{"name": "GreyNoise"}]}]
    enr = _enricher().to_enrichments(results)
    # No malicious signal -> no source-hit keys -> scorer keeps its honest prior.
    assert "virustotal" not in enr
    assert _ti_contribution(enr)[0] < 0


@pytest.mark.asyncio
async def test_enrich_calls_bulk_endpoint(monkeypatch):
    resp = _FakeResp(
        200,
        {"results": [{"value": "1.2.3.4", "risk_score": 90, "malicious_votes": 3, "sources": [{"name": "VirusTotal"}]}]},
    )
    monkeypatch.setattr("app.services.alert_enricher.httpx.AsyncClient", _fake_client_factory(resp))
    enr = await _enricher().enrich(_alert(src_ip="1.2.3.4"))
    assert _fake_client_factory.last["url"].endswith("/enrich/bulk")
    assert enr["virustotal"]["hit"] is True


@pytest.mark.asyncio
async def test_enrich_carries_tenant_on_each_bulk_item(monkeypatch):
    # The enrichment service's threatintel feed-lookup provider authenticates
    # its service call with the tenant (and the enrichment cache is
    # tenant-scoped), so every bulk item must declare the alert's tenant.
    resp = _FakeResp(200, {"results": []})
    monkeypatch.setattr("app.services.alert_enricher.httpx.AsyncClient", _fake_client_factory(resp))
    alert = _alert(src_ip="1.2.3.4", domain="evil.test")
    await _enricher().enrich(alert)
    items = _fake_client_factory.last["json"]["items"]
    assert items, "expected bulk items to be posted"
    assert all(i.get("tenant_id") == str(alert.tenant_id) for i in items)


@pytest.mark.asyncio
async def test_enrich_authenticates_its_service_call(monkeypatch):
    # The enrichment service authenticates callers (GHSA-qf6m-hgwv-65f9):
    # the bulk call presents the service token and declares the alert's
    # tenant on the platform header.
    monkeypatch.setenv("AISOC_SERVICE_TOKEN", "svc-token-under-test")
    resp = _FakeResp(200, {"results": []})
    monkeypatch.setattr("app.services.alert_enricher.httpx.AsyncClient", _fake_client_factory(resp))
    alert = _alert(src_ip="1.2.3.4")
    await _enricher().enrich(alert)
    headers = _fake_client_factory.last["headers"]
    assert headers.get("Authorization") == "Bearer svc-token-under-test"
    assert headers.get("X-AiSOC-Tenant-ID") == str(alert.tenant_id)


@pytest.mark.asyncio
async def test_enrich_is_fail_soft_on_error(monkeypatch):
    monkeypatch.setattr("app.services.alert_enricher.httpx.AsyncClient", _fake_client_factory(error=RuntimeError("boom")))
    assert await _enricher().enrich(_alert(src_ip="1.2.3.4")) == {}


@pytest.mark.asyncio
async def test_enrich_no_iocs_short_circuits():
    assert await _enricher().enrich(_alert()) == {}
