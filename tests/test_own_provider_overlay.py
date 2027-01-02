"""`make up-own-provider` starts no bundled model.

A reviewer ran AiSOC on 4 vCPUs and 16 GB with every tenant pointed at his
own model endpoint, and the bundled Ollama was still started: a 6.9 GB image
holding about 3 GB of memory once it serves, for a model nothing asked for.
Helm already has ``ollama.enabled: false``; Compose had no equivalent short
of editing the file.

These render the real files through ``docker compose config`` because the
question is what Compose will start, and profiles are resolved there.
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
OVERLAY = REPO / "infra" / "compose" / "docker-compose.own-provider.yml"

pytestmark = pytest.mark.skipif(shutil.which("docker") is None, reason="docker compose is needed to render the file")


def _render(*files: Path) -> dict[str, Any]:
    clean = {k: v for k, v in os.environ.items() if not k.startswith("AISOC_")}
    args = ["docker", "compose"]
    for f in files:
        args += ["-f", str(f)]
    out = subprocess.run(
        [*args, "config", "--format", "json"],
        cwd=REPO,
        env=clean,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return json.loads(out.stdout)["services"]


def test_base_file_starts_the_bundled_model() -> None:
    """Negative control: without the overlay both services are started."""
    services = _render(REPO / "docker-compose.yml")
    assert "ollama" in services
    assert "ollama-pull" in services


def test_overlay_starts_no_bundled_model() -> None:
    services = _render(REPO / "docker-compose.yml", OVERLAY)
    assert "ollama" not in services
    assert "ollama-pull" not in services


def test_overlay_keeps_every_other_service() -> None:
    base = set(_render(REPO / "docker-compose.yml"))
    with_overlay = set(_render(REPO / "docker-compose.yml", OVERLAY))
    assert base - with_overlay == {"ollama", "ollama-pull"}


def test_nothing_left_running_waits_for_the_bundled_model() -> None:
    services = _render(REPO / "docker-compose.yml", OVERLAY)
    for name, svc in services.items():
        deps = set(svc.get("depends_on") or {})
        assert not deps & {"ollama", "ollama-pull"}, f"{name} would wait for a service that never starts"


def test_make_target_uses_the_overlay() -> None:
    text = (REPO / "Makefile").read_text(encoding="utf-8")
    target = text.split("\nup-own-provider:", 1)
    assert len(target) == 2, "no up-own-provider target"
    body = target[1].split("\n\n", 1)[0]
    assert "infra/compose/docker-compose.own-provider.yml" in body
