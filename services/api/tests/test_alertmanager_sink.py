"""The Alertmanager receivers in the bundled stack deliver to a route that exists.

`infra/docker/alertmanager.yml` posts every receiver to
`http://api:8000/internal/alerts/sink`, and the API had no such route: each
notification the monitoring profile produced was a 404 in Alertmanager's own
log, so nothing in the platform ever saw a firing alert. These drive the
real application (no lifespan, which only connects stores) and read the
config file the stack mounts, so the receiver URLs and the route cannot
drift apart again.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

import pytest
import yaml
from app.main import app
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

ALERTMANAGER_CONFIG = Path(__file__).resolve().parents[3] / "infra" / "docker" / "alertmanager.yml"

PAYLOAD = {
    "version": "4",
    "status": "firing",
    "receiver": "critical-page",
    "alerts": [
        {
            "status": "firing",
            "labels": {"alertname": "AisocServiceDown", "severity": "critical", "job": "aisoc-fusion", "instance": "fusion:8003"},
            "startsAt": "2026-12-16T09:00:00Z",
        }
    ],
}


@pytest.fixture
def dev(monkeypatch: pytest.MonkeyPatch):
    import app.main as main_module

    monkeypatch.setattr(main_module.settings, "METRICS_TOKEN", "")
    monkeypatch.setattr(main_module.settings, "ENVIRONMENT", "development")


def _received(severity: str, receiver: str) -> float:
    value = REGISTRY.get_sample_value(
        "aisoc_alertmanager_notifications_received_total",
        {"status": "firing", "severity": severity, "receiver": receiver},
    )
    return value or 0.0


def test_every_configured_receiver_reaches_a_real_route(dev) -> None:
    config = yaml.safe_load(ALERTMANAGER_CONFIG.read_text(encoding="utf-8"))
    urls = [hook["url"] for receiver in config["receivers"] for hook in receiver.get("webhook_configs", [])]
    assert urls, "the bundled Alertmanager config has no webhook receivers to check"
    client = TestClient(app)
    for url in urls:
        parts = urlsplit(url)
        assert parts.netloc == "api:8000", url
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        response = client.post(target, json=PAYLOAD)
        assert response.status_code == 200, f"{url} answered {response.status_code}"
        assert response.json() == {"received": 1}


def test_a_notification_is_counted_by_receiver_tier(dev) -> None:
    before = _received("critical", "critical")
    TestClient(app).post("/internal/alerts/sink?severity=critical", json=PAYLOAD)
    assert _received("critical", "critical") == before + 1


def test_a_body_that_is_not_an_alertmanager_payload_is_refused(dev) -> None:
    client = TestClient(app)
    assert client.post("/internal/alerts/sink", content=b"not json", headers={"Content-Type": "application/json"}).status_code == 400
    assert client.post("/internal/alerts/sink", json={"alerts": "nope"}).status_code == 400


def test_the_sink_takes_the_metrics_token(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.main as main_module

    monkeypatch.setattr(main_module.settings, "METRICS_TOKEN", "s3cret")
    monkeypatch.setattr(main_module.settings, "ENVIRONMENT", "production")
    client = TestClient(app)
    assert client.post("/internal/alerts/sink", json=PAYLOAD).status_code == 401
    assert client.post("/internal/alerts/sink", json=PAYLOAD, headers={"Authorization": "Bearer wrong"}).status_code == 401
    ok = client.post("/internal/alerts/sink", json=PAYLOAD, headers={"Authorization": "Bearer s3cret"})
    assert ok.status_code == 200


def test_unconfigured_production_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.main as main_module

    monkeypatch.setattr(main_module.settings, "METRICS_TOKEN", "")
    monkeypatch.setattr(main_module.settings, "ENVIRONMENT", "production")
    assert TestClient(app).post("/internal/alerts/sink", json=PAYLOAD).status_code == 401
