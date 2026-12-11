"""The CORE stack that ``make up`` starts must come back after a host reboot.

Found on an EC2 instance that was stopped and started: Docker restarted the
twenty services that declare ``restart: unless-stopped``, and not the stores
they all depend on. Postgres, Redis, ZooKeeper, Kafka and Qdrant stayed down,
so the API, fusion, the agents and the actions service came back into a
crash loop against brokers that were never started, and the console showed a
running product that could not ingest anything.

The production overlay already declares a policy on every service
(``tests/test_production_compose_gate.py``). This is the same property for the
file a first-time operator actually runs.
"""

from __future__ import annotations

import pathlib

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]

#: One-shot jobs that run to completion and must not be restarted on boot.
ONE_SHOT = {"ollama-pull"}


def _core_services() -> dict[str, dict]:
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]
    return {name: (svc or {}) for name, svc in services.items() if not (svc or {}).get("profiles")}


def test_every_long_running_core_service_restarts_after_a_reboot() -> None:
    missing = sorted(name for name, svc in _core_services().items() if name not in ONE_SHOT and svc.get("restart") in (None, "no"))
    assert not missing, f"CORE services with no restart policy stay down after a host reboot: {missing}"


def test_nothing_that_restarts_depends_on_something_that_does_not() -> None:
    core = _core_services()
    broken = []
    for name, svc in core.items():
        if svc.get("restart") in (None, "no"):
            continue
        for dep in svc.get("depends_on") or {}:
            if dep in core and dep not in ONE_SHOT and core[dep].get("restart") in (None, "no"):
                broken.append(f"{name} -> {dep}")
    assert not broken, f"these restart on boot into a dependency that does not: {sorted(broken)}"


def test_one_shot_jobs_are_still_not_restarted() -> None:
    core = _core_services()
    for name in ONE_SHOT & core.keys():
        assert core[name].get("restart") in (None, "no"), f"{name} runs once; restarting it on boot repeats a completed job"
