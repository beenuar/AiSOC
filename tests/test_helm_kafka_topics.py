"""The chart pre-creates every Kafka topic a service publishes to by default.

`kafka-topics-job.yaml` exists because auto-creation loses the publish that
triggers it: the first produce to a missing topic fails with "Unknown Topic
Or Partition" and only a retry succeeds. The job created four topics; the
services publish to more. Graph updates, threat-intel records, vulnerability
matches and both dead-letter topics were left to auto-creation, so the first
record on each of them was lost on every fresh install.

This reads each topic default out of the code that publishes it and checks
the chart's `createTopics.names`.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
VALUES = REPO / "infra" / "helm" / "aisoc" / "values.yaml"

#: (file, pattern whose first group is a default topic name). Each pattern
#: must still match, so a renamed setting fails here instead of passing by
#: matching nothing.
SOURCES: list[tuple[str, str]] = [
    ("services/ingest/internal/config/config.go", r'getEnv\("KAFKA_TOPIC", "([^"]+)"\)'),
    ("services/ingest/internal/config/config.go", r'getEnv\("VULN_KAFKA_TOPIC", "([^"]+)"\)'),
    ("services/ingest/internal/config/config.go", r'getEnv\("AISOC_GRAPH_UPDATES_TOPIC", "([^"]+)"\)'),
    ("services/fusion/app/core/config.py", r'kafka_topic_alerts_raw: str = Field\(default="([^"]+)"'),
    ("services/fusion/app/core/config.py", r'kafka_topic_alerts_fused: str = Field\(default="([^"]+)"'),
    ("services/fusion/app/core/config.py", r'kafka_topic_raw_events: str = Field\(default="([^"]+)"'),
    ("services/fusion/app/services/dlq.py", r'def __init__\(self, producer: Any, topic: str = "([^"]+)"\)'),
    ("services/ueba/app/core/config.py", r'kafka_output_topic: str = Field\(\s*default="([^"]+)"'),
    ("services/threatintel/app/config.py", r'KAFKA_TOPIC_THREAT_INTEL: str = "([^"]+)"'),
]


def _created() -> set[str]:
    values = yaml.safe_load(VALUES.read_text(encoding="utf-8"))
    return set(values["kafka"]["deploy"]["createTopics"]["names"])


def test_every_default_publish_topic_is_pre_created() -> None:
    created = _created()
    expected: set[str] = set()
    for relative, pattern in SOURCES:
        text = (REPO / relative).read_text(encoding="utf-8")
        match = re.search(pattern, text, re.S)
        assert match, f"{relative} no longer matches {pattern!r}; update this test to the new spelling"
        expected.add(match.group(1))
    # The agents worker dead-letters to `<fused topic>.dlq`.
    agents = (REPO / "services/agents/app/workers/fused_alert_consumer.py").read_text(encoding="utf-8")
    assert 'f"{topic}.dlq"' in agents
    expected.add("aisoc.alerts.fused.dlq")

    missing = sorted(expected - created)
    assert not missing, f"published to by default and left to auto-creation, losing the first record: {missing}"
