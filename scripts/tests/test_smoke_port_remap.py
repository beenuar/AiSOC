"""Run the smoke recipe with stand-ins for Compose, curl and the golden runner."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

MAKEFILE = Path(__file__).resolve().parents[2] / "Makefile"
pytestmark = pytest.mark.skipif(shutil.which("make") is None, reason="make is not installed")


def _smoke(tmp_path: Path, **env: str) -> subprocess.CompletedProcess[str]:
    shutil.copy(MAKEFILE, tmp_path)
    if env.get("OVERLAY"):
        (tmp_path / "docker-compose.ports.yml").touch()
    (tmp_path / ".env").write_text("AISOC_CONSOLE_URL=http://localhost:33000\n")
    commands = {
        "docker": """
            if [ -n "$OVERLAY" ]; then
                [ "$2 $3 $4 $5" = '-f docker-compose.yml -f docker-compose.ports.yml' ] || exit 1
                shift 4
            fi
            case "$2 $3 $4" in
                'port api 8000') echo "$API_BIND" ;;
                'port ingest-worker 8080') echo "$INGEST_BIND" ;;
                'run --rm -T') echo fixture ;;
                *) exit 1 ;;
            esac
        """,
        "curl": """
            for arg do
                case "$arg" in http*) echo "$arg" >> probes ;; esac
            done
            echo 401
        """,
        "runner": """
            [ "$1" = tests/e2e/golden_pipeline/run_golden_pipeline.py ] || exit 1
            echo "${AISOC_API_URL-http://localhost:8000} ${AISOC_INGEST_URL-http://localhost:8081}" > golden
        """,
    }
    for name, body in commands.items():
        program = tmp_path / name
        program.write_text("#!/bin/sh\n" + body)
        program.chmod(0o755)
    return subprocess.run(  # noqa: S603
        [shutil.which("make") or "make", "-s", "smoke", "PYTHON=runner"],
        cwd=tmp_path,
        env={"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", **env},
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_smoke_uses_the_published_ports(tmp_path: Path) -> None:
    result = _smoke(tmp_path, OVERLAY="1", API_BIND="127.0.0.1:38000", INGEST_BIND="[::]:38081")
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "probes").read_text().splitlines() == [
        "http://localhost:38000/api/v1/cases",
        "http://localhost:33000/api/v1/cases",
    ]
    assert (tmp_path / "golden").read_text().split() == ["http://localhost:38000", "http://localhost:38081"]


def test_smoke_preserves_the_default_ports(tmp_path: Path) -> None:
    result = _smoke(tmp_path, API_BIND="127.0.0.1:8000", INGEST_BIND="127.0.0.1:8081")
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "golden").read_text().split() == ["http://localhost:8000", "http://localhost:8081"]


def test_explicit_origins_apply_only_to_the_golden_runner(tmp_path: Path) -> None:
    api, ingest = "http://localhost:18000", "http://localhost:18081"
    result = _smoke(tmp_path, API_BIND="0.0.0.0:38000", AISOC_API_URL=api, AISOC_INGEST_URL=ingest)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "probes").read_text().splitlines()[0] == "http://localhost:38000/api/v1/cases"
    assert (tmp_path / "golden").read_text().split() == [api, ingest]


@pytest.mark.parametrize("binding", ["", "missing", "localhost:0"])
def test_unresolved_api_port_never_falls_back_to_another_service(tmp_path: Path, binding: str) -> None:
    result = _smoke(tmp_path, API_BIND=binding, INGEST_BIND="127.0.0.1:38081")
    assert result.returncode != 0
    assert not (tmp_path / "golden").exists()
    assert (tmp_path / "probes").read_text().splitlines() == ["http://localhost:33000/api/v1/cases"]


def test_remapped_ingest_with_default_api(tmp_path: Path) -> None:
    result = _smoke(tmp_path, API_BIND="127.0.0.1:8000", INGEST_BIND="127.0.0.1:18081")
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "golden").read_text().split() == ["http://localhost:8000", "http://localhost:18081"]


def test_missing_ingest_does_not_use_the_default_port(tmp_path: Path) -> None:
    result = _smoke(tmp_path, API_BIND="127.0.0.1:8000")
    assert result.returncode != 0
    assert not (tmp_path / "golden").exists()
