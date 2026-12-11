"""`make env` produces a `.env` the documented production command accepts.

The production section of apps/docs/docs/deployment/docker.md is two commands:
`make env`, then `docker compose -f docker-compose.yml -f
docker-compose.prod.yml up -d`. The overlay declares every secret as
`${VAR:?...}`, and Compose interpolates the whole file before it applies
profiles, so CORE-only hosts need the `full` and `monitoring` passwords too.
`make env` never generated `NEO4J_PASSWORD` or `GRAFANA_ADMIN_PASSWORD`, so on
a fresh clone the second command stopped at "required variable NEO4J_PASSWORD
is missing a value".

Both stores take their password only when their volume is first created, so
the fix generates them for a fresh `.env` only. An existing install keeps
running on whatever its volumes were initialised with.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
ENV_EXAMPLE = REPO / ".env.example"
PROD_OVERLAY = REPO / "docker-compose.prod.yml"

sys.path.insert(0, str(SCRIPTS))


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ensure_env = _load("ensure_env")
check_env_placeholders = _load("check_env_placeholders")


def _required_by_overlay() -> set[str]:
    # Comment lines explain the `${VAR:?...}` syntax itself; only the YAML counts.
    lines = (line.split("#", 1)[0] for line in PROD_OVERLAY.read_text(encoding="utf-8").splitlines())
    return {name for line in lines for name in re.findall(r"\$\{([A-Z][A-Z0-9_]*):\?", line)}


def _values(env: Path) -> dict[str, str]:
    return {name: value.strip() for _lineno, name, value in check_env_placeholders.parse_env(env.read_text(encoding="utf-8"))}


def test_a_fresh_env_has_every_secret_the_production_overlay_requires(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    assert ensure_env.main(["--env", str(env), "--example", str(ENV_EXAMPLE)]) == 0

    required = _required_by_overlay()
    assert {"NEO4J_PASSWORD", "GRAFANA_ADMIN_PASSWORD"} <= required, "the overlay's required set changed; re-read this test"
    values = _values(env)
    missing = sorted(key for key in required if not values.get(key))
    assert not missing, f"`make env` on a fresh clone leaves {missing} empty, and docker-compose.prod.yml refuses to start without them"


def test_an_existing_env_is_not_given_passwords_its_volumes_never_saw(tmp_path: Path) -> None:
    """An install whose `.env` predates these has Neo4j and Grafana volumes
    initialised with the base file's defaults. A generated value here would be
    sent by every service and refused by the store."""
    env = tmp_path / ".env"
    env.write_text(ENV_EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")

    assert ensure_env.main(["--env", str(env), "--example", str(ENV_EXAMPLE)]) == 0

    values = _values(env)
    for key in ensure_env.FIRST_INSTALL:
        assert not values.get(key), f"ensure_env minted {key} for an existing .env"


def test_the_documented_production_command_renders(tmp_path: Path) -> None:
    """The overlay itself, through Compose, against a freshly generated `.env`."""
    # `or ""` rather than a None check: narrowing through pytest.skip depends
    # on pytest's stubs, which the type-check baseline runs without.
    docker = shutil.which("docker") or ""
    if not docker:
        pytest.skip("docker is not installed here; the test above checks the same contract without it")
    env = tmp_path / ".env"
    assert ensure_env.main(["--env", str(env), "--example", str(ENV_EXAMPLE)]) == 0

    result = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [
            docker,
            "compose",
            "--project-directory",
            str(REPO),
            "--env-file",
            str(env),
            "-f",
            str(REPO / "docker-compose.yml"),
            "-f",
            str(PROD_OVERLAY),
            "config",
            "--quiet",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
