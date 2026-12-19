"""HTTP request metrics, under the names the alert rules and SLOs query.

`infra/docker/alerts/slo.rules.yml` holds an error-budget and a latency alert
for every scraped service, written against `aisoc_http_requests_total` and
`aisoc_http_request_duration_seconds`. Only the API declared those, so the
alerts for every other service evaluated an empty vector and could never
fire. This module gives a FastAPI service the same two series with the same
labels as `services/api`.

`endpoint` is the matched route template, never the raw path, so an attacker
requesting random URLs cannot mint a time series per request; anything that
matched no route shares one `__unmatched__` series.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from prometheus_client import REGISTRY, CollectorRegistry, Counter, Histogram

UNMATCHED = "__unmatched__"


def endpoint_label(request: Request) -> str:
    route = request.scope.get("route")
    template = getattr(route, "path", None)
    return template if isinstance(template, str) and template else UNMATCHED


def instrument(app: FastAPI, registry: CollectorRegistry = REGISTRY) -> tuple[Counter, Histogram]:
    """Record every request `app` serves into `registry`."""
    requests_total = Counter(
        "aisoc_http_requests_total",
        "Total HTTP requests",
        ["method", "endpoint", "status"],
        registry=registry,
    )
    latency = Histogram(
        "aisoc_http_request_duration_seconds",
        "HTTP request latency",
        ["method", "endpoint"],
        registry=registry,
    )

    @app.middleware("http")
    async def _http_metrics(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        started = time.perf_counter()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:
            # In `finally` so a handler that raises is still counted, as the
            # 500 the client receives, rather than vanishing from the error
            # budget it is exactly the kind of request that should spend.
            endpoint = endpoint_label(request)
            requests_total.labels(request.method, endpoint, str(status)).inc()
            latency.labels(request.method, endpoint).observe(time.perf_counter() - started)

    return requests_total, latency
