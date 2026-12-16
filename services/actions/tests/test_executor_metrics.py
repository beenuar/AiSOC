"""`AisocActionExecutorFailureRateHigh` reads series the actions service emits.

The alert divides `aisoc_action_executor_failures_total` by
`aisoc_action_executor_attempts_total`, and until now neither existed and
the service had no `/metrics` route for Prometheus to scrape. These dispatch
through the real live-action dispatcher with stub executors, then read the
real app's `/metrics` with Prometheus's own text parser.
"""

from __future__ import annotations

import asyncio
from uuid import UUID

import pytest
from app.live_actions import (
    LiveActionExecutor,
    LiveActionRequest,
    LiveActionResult,
    LiveActionStatus,
    dispatch,
    register_executor,
    reset_for_tests,
)
from app.main import app
from fastapi.testclient import TestClient
from prometheus_client.parser import text_string_to_metric_families

TENANT = UUID("11111111-1111-1111-1111-111111111111")


class _MetricsOkExecutor(LiveActionExecutor):
    vendor_id = "metricsok"
    capability = "block_ip"
    description = "simulates"
    requires_credentials = True

    async def execute(self, request: LiveActionRequest) -> LiveActionResult:
        return LiveActionResult(
            request_id=request.request_id,
            status=LiveActionStatus.SIMULATED,
            capability=request.capability,
            vendor_id=request.vendor_id,
            summary="simulated",
        )


class _MetricsCrashExecutor(LiveActionExecutor):
    vendor_id = "metricscrash"
    capability = "block_ip"
    description = "raises"
    requires_credentials = True

    async def execute(self, request: LiveActionRequest) -> LiveActionResult:
        raise RuntimeError("vendor down")


@pytest.fixture(autouse=True)
def _registry():
    reset_for_tests()
    yield
    reset_for_tests()


def _scrape(monkeypatch: pytest.MonkeyPatch) -> dict[tuple[str, str], float]:
    monkeypatch.setenv("AISOC_ENV", "development")
    monkeypatch.delenv("METRICS_TOKEN", raising=False)
    response = TestClient(app).get("/metrics")
    assert response.status_code == 200
    return {
        (sample.name, sample.labels.get("executor", "")): sample.value
        for family in text_string_to_metric_families(response.text)
        for sample in family.samples
    }


def _request(vendor: str) -> LiveActionRequest:
    return LiveActionRequest(tenant_id=TENANT, capability="block_ip", vendor_id=vendor, target="1.2.3.4", dry_run=True)


def test_attempts_and_failures_are_counted_per_executor(monkeypatch: pytest.MonkeyPatch) -> None:
    before = _scrape(monkeypatch)
    register_executor(_MetricsOkExecutor())
    register_executor(_MetricsCrashExecutor())

    asyncio.run(dispatch(_request("metricsok")))
    asyncio.run(dispatch(_request("metricscrash")))
    after = _scrape(monkeypatch)

    def delta(name: str, executor: str) -> float:
        return after.get((name, executor), 0.0) - before.get((name, executor), 0.0)

    assert delta("aisoc_action_executor_attempts_total", "_MetricsOkExecutor") == 1
    # A simulated run is not a failure, and the series exists at zero so the
    # alert's ratio is computable rather than absent.
    assert ("aisoc_action_executor_failures_total", "_MetricsOkExecutor") in after
    assert delta("aisoc_action_executor_failures_total", "_MetricsOkExecutor") == 0
    assert delta("aisoc_action_executor_attempts_total", "_MetricsCrashExecutor") == 1
    assert delta("aisoc_action_executor_failures_total", "_MetricsCrashExecutor") == 1


def test_unknown_executor_is_not_an_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    before = _scrape(monkeypatch)
    asyncio.run(dispatch(_request("nobody")))
    after = _scrape(monkeypatch)
    attempts = {k: v for k, v in after.items() if k[0] == "aisoc_action_executor_attempts_total"}
    assert attempts == {k: v for k, v in before.items() if k[0] == "aisoc_action_executor_attempts_total"}


def test_requests_are_counted_for_the_slo_alerts(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(app)
    client.get("/health")
    samples = _scrape(monkeypatch)
    assert any(name == "aisoc_http_requests_total" for name, _ in samples)


def test_metrics_refused_outside_development_without_a_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISOC_ENV", "production")
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("METRICS_TOKEN", raising=False)
    assert TestClient(app).get("/metrics").status_code == 401
    monkeypatch.setenv("METRICS_TOKEN", "scrape-secret")
    client = TestClient(app)
    assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer scrape-secret"}).status_code == 200


def test_the_gated_actions_path_counts_too(monkeypatch: pytest.MonkeyPatch) -> None:
    """`POST /actions` runs executors through `_dispatch_claimed`, not the dispatcher."""
    from uuid import uuid4

    from app.api import router as router_mod
    from app.models.action import ActionRequest, ActionResult, ActionStatus, ActionType, BlastRadius

    class _ReportsFailure:
        async def execute(self, request: ActionRequest) -> ActionResult:
            return ActionResult(action_id=request.id, status=ActionStatus.FAILED, blast_radius=BlastRadius.MINIMAL, error="nope")

    async def _save(record: dict) -> None:
        return None

    monkeypatch.setitem(router_mod.EXECUTOR_REGISTRY, ActionType.NOTIFY_SLACK, _ReportsFailure())
    monkeypatch.setattr(router_mod.action_store, "save", _save)
    before = _scrape(monkeypatch)
    request = ActionRequest(incident_id=uuid4(), tenant_id=TENANT, action_type=ActionType.NOTIFY_SLACK, target="#soc")
    record = asyncio.run(router_mod._dispatch_claimed({"id": str(request.id)}, request))  # noqa: SLF001
    after = _scrape(monkeypatch)

    assert record["status"] == ActionStatus.FAILED
    key = ("aisoc_action_executor_failures_total", "_ReportsFailure")
    assert after[key] - before.get(key, 0.0) == 1
