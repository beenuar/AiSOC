"""An analyst override reaches fusion's priority ranker.

Fusion's ranker learns from ``POST /ml/feedback`` and nothing called it. The
contract tested here is the wire body fusion's ``AnalystFeedback`` model
accepts (alert_id, tenant_id, analyst_id, is_true_positive, assigned_priority
1..5) and the service-auth headers fusion's tenant scope reads.
"""

from __future__ import annotations

import json
import uuid

import httpx
import pytest
from app.services import fusion_ranker_feedback as frf

pytestmark = pytest.mark.asyncio

TENANT = uuid.UUID("11111111-1111-1111-1111-111111111111")
ALERT = uuid.UUID("22222222-2222-2222-2222-222222222222")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FUSION_SERVICE_URL", "http://fusion:8003")
    monkeypatch.setenv("AISOC_FUSION_SERVICE_TOKEN", "svc-token")


async def test_the_label_carries_fusions_contract() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"status": "accepted", "paired": True})

    out = await frf.send_label(
        tenant_id=TENANT,
        alert_id=ALERT,
        analyst_id="analyst-1",
        corrected_verdict="true_positive",
        priority=90,
        transport=httpx.MockTransport(handler),
    )
    assert out == {"sent": True, "paired": True, "detail": "label delivered"}
    [req] = seen
    assert str(req.url) == "http://fusion:8003/ml/feedback"
    assert req.headers["X-AiSOC-Tenant-ID"] == str(TENANT)
    assert req.headers["Authorization"] == "Bearer svc-token"
    body = json.loads(req.content)
    assert body == {
        "alert_id": str(ALERT),
        "tenant_id": str(TENANT),
        "analyst_id": "analyst-1",
        "is_true_positive": True,
        "assigned_priority": 1,
    }


@pytest.mark.parametrize(("priority", "expected"), [(100, 1), (90, 1), (50, 3), (0, 5), (None, 3), ("x", 3), (250, 1)])
def test_priority_maps_onto_the_rankers_scale(priority: object, expected: int) -> None:
    assert frf.ranker_priority(priority) == expected


@pytest.mark.parametrize("verdict", ["false_positive", "benign", "benign_true_positive"])
async def test_non_true_positive_verdicts_label_negative(verdict: str) -> None:
    bodies: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"paired": False})

    await frf.send_label(
        tenant_id=TENANT, alert_id=ALERT, analyst_id="a", corrected_verdict=verdict, priority=50, transport=httpx.MockTransport(handler)
    )
    assert bodies[0]["is_true_positive"] is False


async def test_unreachable_fusion_never_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    out = await frf.send_label(
        tenant_id=TENANT,
        alert_id=ALERT,
        analyst_id="a",
        corrected_verdict="true_positive",
        priority=50,
        transport=httpx.MockTransport(handler),
    )
    assert out["sent"] is False and "unreachable" in out["detail"]


async def test_a_refusal_is_reported() -> None:
    out = await frf.send_label(
        tenant_id=TENANT,
        alert_id=ALERT,
        analyst_id="a",
        corrected_verdict="true_positive",
        priority=50,
        transport=httpx.MockTransport(lambda r: httpx.Response(403, json={"detail": "no"})),
    )
    assert out == {"sent": False, "detail": "fusion answered 403"}


async def test_no_fusion_url_is_stated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FUSION_SERVICE_URL")
    monkeypatch.delenv("FUSION_URL", raising=False)
    out = await frf.send_label(tenant_id=TENANT, alert_id=ALERT, analyst_id="a", corrected_verdict="benign", priority=50)
    assert out["sent"] is False and "FUSION_SERVICE_URL" in out["detail"]


def test_the_override_route_calls_it() -> None:
    # The forwarder is reachable from the route an analyst uses, not only
    # from this test (the reachability gate checks importers; this checks
    # the call is in the handler that records the override).
    import inspect

    from app.api.v1.endpoints import feedback

    source = inspect.getsource(feedback.submit_alert_override)
    assert "fusion_ranker_feedback.send_label(" in source
