"""Keep space for the gateway to serve inference requests after initialization."""

from pathlib import Path

import yaml


def test_gateway_memory_headroom() -> None:
    chart = Path(__file__).resolve().parents[1] / "infra" / "helm" / "aisoc"
    resources = yaml.safe_load((chart / "values.yaml").read_text(encoding="utf-8"))["llmGateway"]["resources"]
    assert resources["limits"]["memory"] == "1Gi"
    assert resources["requests"]["memory"] == "256Mi"
