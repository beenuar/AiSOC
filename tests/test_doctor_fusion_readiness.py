"""Exercise the shipped doctor over HTTP while the Fusion process stays alive."""

from __future__ import annotations

import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

DOCTOR = Path(__file__).resolve().parents[1] / "scripts" / "doctor.sh"

# Publish all services on the fixture's ephemeral port. Keep the broker and
# stores green so only Fusion can account for a failing doctor exit code.
DOCKER = """#!/bin/sh
case "$*" in
  "info --format {{.MemTotal}}") echo 17179869184 ;;
  "$EXPECTED_COMPOSE port "*) echo "127.0.0.1:$PORT" ;;
  "$EXPECTED_COMPOSE ps -q"*) echo running ;;
  "$EXPECTED_COMPOSE exec -T postgres psql "*) echo 1 ;;
  "$EXPECTED_COMPOSE exec -T redis redis-cli ping") echo PONG ;;
  "$EXPECTED_COMPOSE exec -T kafka kafka-topics "*) echo aisoc.raw_events ;;
esac
"""


@pytest.mark.parametrize("overlay", [False, True], ids=["default", "remapped"])
@pytest.mark.parametrize(
    ("ready_status", "exit_code", "message"),
    [(503, 1, "fusion is alive but NOT ready"), (200, 0, "fusion ready"), (404, 0, "fusion has no /readyz")],
)
def test_doctor_checks_fusion_readiness(tmp_path: Path, ready_status: int, exit_code: int, message: str, overlay: bool) -> None:
    requests: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            requests.append(self.path)
            self.send_response(ready_status if self.path == "/fusion/readyz" else 200)
            self.end_headers()
            self.wfile.write(b'{"models":["test-model"]}')

    # The doctor discovers the generated port overlay relative to its own path.
    doctor = tmp_path / "scripts" / DOCTOR.name
    doctor.parent.mkdir()
    doctor.write_bytes(DOCTOR.read_bytes())
    compose = "compose"
    if overlay:
        (tmp_path / "docker-compose.ports.yml").write_text("services: {}\n")
        compose += " -f docker-compose.yml -f docker-compose.ports.yml"

    docker = tmp_path / "docker"
    docker.write_text(DOCKER)
    docker.chmod(0o755)
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            result = subprocess.run(
                ["bash", str(doctor)],
                cwd=tmp_path,
                env={
                    "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
                    "EXPECTED_COMPOSE": compose,
                    "PORT": str(server.server_port),
                    "AISOC_FUSION_URL": f"http://127.0.0.1:{server.server_port}/fusion",
                    "AISOC_LLM_LOCAL_MODEL": "test-model",
                },
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        finally:
            server.shutdown()
            thread.join()

    assert result.returncode == exit_code, result.stdout + result.stderr
    assert "/fusion/health" in requests
    assert "/fusion/readyz" in requests
    assert message in result.stdout
    if ready_status == 503:
        assert "fusion healthy" not in result.stdout
        assert "/fusion/readyz" in result.stdout
