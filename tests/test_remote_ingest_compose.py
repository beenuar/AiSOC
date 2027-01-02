"""Remote ingest without publishing the datastores.

A reviewer forwarding a Windows client's events had to edit docker-compose.yml
to publish the ingest port. The one supported setting, ``AISOC_BIND_ADDR``,
moves every binding at once, including Postgres, Redis and Kafka with their
shipped development passwords. Two supported paths now exist:

* ``AISOC_INGEST_BIND_ADDR`` publishes the ingest API alone, falling back to
  ``AISOC_BIND_ADDR`` so an existing install changes nothing;
* the console proxies ``/v1/ingest`` and ``/v1/inbox`` to ingest, so a forwarder
  can use the console's origin or the HTTPS front door.

These render the real Compose file through ``docker compose config``, which is
what the operator's ``make up`` does, rather than reading the YAML by eye.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(shutil.which("docker") is None, reason="docker compose is needed to render the file")


def _render(**env: str) -> dict[str, Any]:
    clean = {k: v for k, v in os.environ.items() if not k.startswith("AISOC_")}
    clean.update(env)
    out = subprocess.run(
        ["docker", "compose", "-f", str(REPO / "docker-compose.yml"), "config", "--format", "json"],
        cwd=REPO,
        env=clean,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return json.loads(out.stdout)["services"]


def _binding(services: dict[str, Any], service: str, target: int) -> str:
    for port in services[service].get("ports", []):
        if int(port["target"]) == target:
            return port.get("host_ip", "")
    raise AssertionError(f"{service} does not publish container port {target}")


def test_ingest_alone_can_be_published() -> None:
    services = _render(AISOC_INGEST_BIND_ADDR="0.0.0.0")

    assert _binding(services, "ingest-worker", 8080) == "0.0.0.0"
    # Everything else stays where it was: the metrics port and the datastores.
    assert _binding(services, "ingest-worker", 9090) == "127.0.0.1"
    for service, port in (("postgres", 5432), ("redis", 6379), ("kafka", 9092)):
        assert _binding(services, service, port) == "127.0.0.1", f"{service} moved off loopback"


def test_an_existing_install_keeps_its_ingest_binding() -> None:
    assert _binding(_render(), "ingest-worker", 8080) == "127.0.0.1"
    # AISOC_BIND_ADDR still moves ingest, as it always did.
    assert _binding(_render(AISOC_BIND_ADDR="10.0.0.5"), "ingest-worker", 8080) == "10.0.0.5"


def test_the_console_knows_where_ingest_is() -> None:
    services = _render()
    ingest_url = services["web"]["environment"]["INGEST_URL"]
    assert ingest_url == "http://ingest-worker:8080"
    assert any(int(p["target"]) == 8080 for p in services["ingest-worker"]["ports"])
