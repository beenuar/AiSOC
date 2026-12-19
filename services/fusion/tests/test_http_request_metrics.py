"""The SLO alerts for fusion read request metrics fusion now emits.

`slo.rules.yml` selects `aisoc_http_requests_total{job="aisoc-fusion"}` and
the matching latency histogram. Until this, only `services/api` declared
those series, so fusion's error-budget and latency alerts evaluated an empty
vector and could never fire. These drive the real app over ASGI and parse
its real scrape endpoint with Prometheus's own text parser.
"""

from __future__ import annotations

import pytest
from app.main import app
from httpx import ASGITransport, AsyncClient
from prometheus_client.parser import text_string_to_metric_families


def _samples(text: str, name: str) -> list:
    return [s for family in text_string_to_metric_families(text) for s in family.samples if s.name == name]


@pytest.mark.asyncio
async def test_requests_are_counted_by_route_template_and_scraped() -> None:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://fusion") as client:
        await client.get("/health")
        await client.get("/no/such/route/4f1c")
        scrape = await client.get("/metrics/prometheus")

    assert scrape.status_code == 200
    counts = _samples(scrape.text, "aisoc_http_requests_total")
    by_labels = {(s.labels["endpoint"], s.labels["status"]): s.value for s in counts}
    assert by_labels.get(("/health", "200"), 0) >= 1
    # An unknown path shares one series instead of minting its own.
    assert by_labels.get(("__unmatched__", "404"), 0) >= 1
    assert not any("4f1c" in endpoint for endpoint, _ in by_labels)

    buckets = _samples(scrape.text, "aisoc_http_request_duration_seconds_bucket")
    assert any(s.labels["endpoint"] == "/health" for s in buckets)
