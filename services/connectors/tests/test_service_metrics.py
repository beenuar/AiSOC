"""The connectors service answers a Prometheus scrape with the request metrics the alerts read.

It had no `/metrics` route, so the bundled Prometheus could not scrape it
and none of the HTTP latency or error-rate rules covered it. This drives the
real app and parses `/metrics` with Prometheus's own text parser.
"""

from __future__ import annotations

import pytest
from app.main import app
from fastapi.testclient import TestClient
from prometheus_client.parser import text_string_to_metric_families


def test_requests_are_counted_by_route_template_and_scraped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISOC_ENV", "development")
    monkeypatch.delenv("METRICS_TOKEN", raising=False)
    client = TestClient(app)  # no `with`: the lifespan reaches for its stores

    client.get("/livez")
    client.get("/no/such/route/4f1c")
    scrape = client.get("/metrics")

    assert scrape.status_code == 200
    samples = [s for f in text_string_to_metric_families(scrape.text) for s in f.samples]
    counts = {(s.labels["endpoint"], s.labels["status"]): s.value for s in samples if s.name == "aisoc_http_requests_total"}
    assert counts.get(("/livez", "200"), 0) >= 1
    assert counts.get(("__unmatched__", "404"), 0) >= 1
    assert not any("4f1c" in endpoint for endpoint, _ in counts)


def test_scrape_refused_outside_development_without_a_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISOC_ENV", "production")
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("METRICS_TOKEN", raising=False)
    assert TestClient(app).get("/metrics").status_code == 401
