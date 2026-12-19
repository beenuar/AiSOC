"""Prometheus `/metrics` for this service, with the request metrics the SLOs read.

The bundled Prometheus could not scrape this service at all: it had no
`/metrics` route, so nothing it did was visible to an alert, and an outage
here read on every dashboard as a quiet service. This gives it the two
request series `services/api` already publishes, with the same labels, so
the HTTP latency and error-rate rules cover it.

`endpoint` is the matched route template, never the raw path, so requests
for random URLs cannot mint a time series each; anything that matched no
route shares one `__unmatched__` series.

The scrape is authorised the way `services/api` and `services/agents` do it:
a bearer token when `METRICS_TOKEN` is set, and a refusal outside a
development environment when it is not. An operator should not have to
learn two rules for the same surface.
"""

from __future__ import annotations

import hmac
import os
import time
from collections.abc import Awaitable, Callable

from fastapi import APIRouter, FastAPI, HTTPException, Request, Response, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Histogram, generate_latest

#: A registry of this module's own rather than the process-wide default, so
#: the scrape carries exactly what this service declares.
REGISTRY = CollectorRegistry()

UNMATCHED = "__unmatched__"

_REQUESTS = Counter(
    "aisoc_http_requests_total",
    "Total HTTP requests",
    ["method", "endpoint", "status"],
    registry=REGISTRY,
)
_LATENCY = Histogram(
    "aisoc_http_request_duration_seconds",
    "HTTP request latency",
    ["method", "endpoint"],
    registry=REGISTRY,
)

_DEV_ENVIRONMENTS = frozenset({"dev", "development", "local", "test", "testing"})

router = APIRouter(tags=["system"])
_bearer = HTTPBearer(auto_error=False)


def endpoint_label(request: Request) -> str:
    route = request.scope.get("route")
    template = getattr(route, "path", None)
    return template if isinstance(template, str) and template else UNMATCHED


def instrument(app: FastAPI) -> None:
    """Count and time every request `app` serves, and serve `/metrics`."""

    @app.middleware("http")
    async def _http_metrics(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        started = time.perf_counter()
        code = 500
        try:
            response = await call_next(request)
            code = response.status_code
            return response
        finally:
            # In `finally` so a handler that raises is counted as the 500 the
            # client receives, rather than vanishing from the error budget it
            # is exactly the kind of request that should spend.
            endpoint = endpoint_label(request)
            _REQUESTS.labels(request.method, endpoint, str(code)).inc()
            _LATENCY.labels(request.method, endpoint).observe(time.perf_counter() - started)

    app.include_router(router)


def _environment_is_dev() -> bool:
    env = (os.getenv("AISOC_ENV") or os.getenv("ENVIRONMENT") or "").strip().lower()
    return env in _DEV_ENVIRONMENTS


def _authorise(creds: HTTPAuthorizationCredentials | None) -> None:
    token = (os.getenv("METRICS_TOKEN") or "").strip()
    if token:
        presented = (creds.credentials if creds else "") or ""
        # compare_digest so a wrong token does not leak its correct prefix
        # through response timing.
        if not hmac.compare_digest(presented, token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="invalid metrics token",
                headers={"WWW-Authenticate": 'Bearer realm="metrics"'},
            )
        return
    if not _environment_is_dev():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="metrics endpoint requires METRICS_TOKEN outside development",
            headers={"WWW-Authenticate": 'Bearer realm="metrics"'},
        )


@router.get("/metrics", include_in_schema=False)
async def metrics(creds: HTTPAuthorizationCredentials | None = Security(_bearer)) -> Response:
    _authorise(creds)
    return Response(generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)
