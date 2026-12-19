"""The SLO alerts for the agents service read request metrics it now emits.

`slo.rules.yml` selects `aisoc_http_requests_total{job="aisoc-threatintel"}` and
the matching latency histogram. Until this, only `services/api` declared
those series, so the threatintel error-budget and latency alerts evaluated an
empty vector and could never fire. This drives the real app and parses its
real `/metrics` with Prometheus's own text parser.
"""

from __future__ import annotations

import pytest
from app.main import app
from fastapi.testclient import TestClient
from prometheus_client.parser import text_string_to_metric_families


def test_requests_are_counted_by_route_template_and_scraped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISOC_ENV", "development")
    monkeypatch.delenv("METRICS_TOKEN", raising=False)
    client = TestClient(app)  # no `with`: the lifespan connects to the stores

    client.get("/health")
    client.get("/no/such/route/4f1c")
    scrape = client.get("/metrics/")

    assert scrape.status_code == 200
    samples = [s for f in text_string_to_metric_families(scrape.text) for s in f.samples]
    counts = {(s.labels["endpoint"], s.labels["status"]): s.value for s in samples if s.name == "aisoc_http_requests_total"}
    assert counts.get(("/health", "200"), 0) >= 1
    assert counts.get(("__unmatched__", "404"), 0) >= 1
    assert not any("4f1c" in endpoint for endpoint, _ in counts)
    assert any(s.name == "aisoc_http_request_duration_seconds_bucket" and s.labels["endpoint"] == "/health" for s in samples)
