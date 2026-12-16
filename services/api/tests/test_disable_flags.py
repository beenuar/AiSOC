"""The documented subsystem switches switch something off.

`AISOC_DISABLE_KAFKA` and `AISOC_DISABLE_NEO4J` were declared, documented in
the environment reference ("skip the corresponding subsystem at boot"), set
by the hosted demo configs, and read by nothing. The API still dialled Neo4j
through its full retry budget, and the retro-hunt consumer still tried to
join a broker that was never deployed.
"""

from __future__ import annotations

import asyncio

import pytest
from app.core.config import settings
from app.db import neo4j as neo4j_module
from app.workers import retro_hunt_consumer


def test_neo4j_is_never_dialled_when_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    dialled: list[str] = []

    class _Refuse:
        @staticmethod
        def driver(uri: str, **_: object) -> None:
            dialled.append(uri)
            raise AssertionError("init_neo4j dialled a graph the deployment disabled")

    monkeypatch.setattr(settings, "AISOC_DISABLE_NEO4J", True)
    monkeypatch.setattr(neo4j_module, "AsyncGraphDatabase", _Refuse)
    monkeypatch.setattr(neo4j_module, "_driver", None)

    asyncio.run(neo4j_module.init_neo4j())

    assert dialled == []
    with pytest.raises(RuntimeError, match="not initialized"):
        neo4j_module.get_driver()


def test_the_retro_hunt_consumer_refuses_to_start_without_kafka(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "AISOC_DISABLE_KAFKA", True)
    monkeypatch.setattr(settings, "KAFKA_BOOTSTRAP_SERVERS", "kafka:9092")

    with pytest.raises(retro_hunt_consumer.PermanentConsumerFault, match="AISOC_DISABLE_KAFKA"):
        asyncio.run(retro_hunt_consumer._build_consumer())  # noqa: SLF001
