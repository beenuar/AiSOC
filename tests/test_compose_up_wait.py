"""`scripts/compose_up_wait.py` waits on every long-running service and no one-shot.

The weekly chaos workflow brought the stack up with `docker compose up -d
--wait`. That flag fails on any container that exits, and `ollama-pull` is a
one-shot that exits 0 by design. Every scheduled run from 2026-11-23 on failed
at "the stack did not come up" with `container aisoc-ollama-pull exited (0)`,
so no store outage was graded for five weeks.

These tests read the real `docker-compose.yml`, so a new one-shot, or a
long-running service that loses its restart policy, changes what they see.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import subprocess
import sys
from typing import Any

import pytest
import yaml

REPO = pathlib.Path(__file__).resolve().parents[1]

_spec = importlib.util.spec_from_file_location("compose_up_wait", REPO / "scripts" / "compose_up_wait.py")
assert _spec and _spec.loader
compose_up_wait = importlib.util.module_from_spec(_spec)
sys.modules["compose_up_wait"] = compose_up_wait
_spec.loader.exec_module(compose_up_wait)


def _compose() -> dict[str, Any]:
    return yaml.safe_load((REPO / "docker-compose.yml").read_text())


def test_ollama_pull_is_the_one_shot_and_is_not_waited_on() -> None:
    long_running, one_shot = compose_up_wait.split_services(_compose())
    assert "ollama-pull" in one_shot
    assert "ollama-pull" not in long_running


def test_every_core_service_is_still_waited_on() -> None:
    long_running, _ = compose_up_wait.split_services(_compose())
    for name in ("api", "web", "fusion", "ingest-worker", "agents", "connectors", "postgres", "kafka", "litellm"):
        assert name in long_running, f"{name} must be waited on, or a crash there would pass the step"


def test_a_service_that_exits_on_purpose_must_say_restart_no() -> None:
    """The split keys off `restart: "no"`. Anything else is waited on."""
    long_running, one_shot = compose_up_wait.split_services(
        {"services": {"a": {"restart": "no"}, "b": {"restart": "unless-stopped"}, "c": {}}}
    )
    assert one_shot == ["a"]
    assert long_running == ["b", "c"]


def test_main_starts_one_shots_without_wait_then_waits_on_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    config = {"services": {"api": {"restart": "unless-stopped"}, "ollama-pull": {"restart": "no"}}}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        out = json.dumps(config) if "config" in cmd else ""
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    monkeypatch.setattr(compose_up_wait.subprocess, "run", fake_run)
    assert compose_up_wait.main(["--profile", "full", "--timeout", "42"]) == 0

    assert calls[0] == ["docker", "compose", "--profile", "full", "config", "--format", "json"]
    assert calls[1] == ["docker", "compose", "--profile", "full", "up", "-d", "ollama-pull"]
    assert calls[2] == ["docker", "compose", "--profile", "full", "up", "-d", "--wait", "--wait-timeout", "42", "api"]


def test_main_returns_the_wait_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    config = {"services": {"api": {"restart": "unless-stopped"}}}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "config" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(config), stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    monkeypatch.setattr(compose_up_wait.subprocess, "run", fake_run)
    assert compose_up_wait.main([]) == 1


def test_chaos_workflow_uses_the_helper_not_bare_wait() -> None:
    text = (REPO / ".github" / "workflows" / "chaos.yml").read_text()
    assert "scripts/compose_up_wait.py" in text
    for line in text.splitlines():
        if line.strip().startswith("#"):
            continue
        assert not ("docker compose" in line and "--wait" in line and "up" in line), line
