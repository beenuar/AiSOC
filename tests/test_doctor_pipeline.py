"""Run the doctor with a reachable Postgres and a partially migrated schema."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

DOCTOR = Path(__file__).resolve().parents[1] / "scripts" / "doctor.sh"

# The schema probe counts all public tables. It can succeed even when alerts
# is missing. Keep the rest of the stack healthy to exercise the final verdict.
DOCKER = """#!/bin/sh
case "$*" in
  "info --format {{.MemTotal}}") echo 17179869184 ;;
  "compose port "*) echo "127.0.0.1:$4" ;;
  "compose ps -q"*) echo running ;;
  "compose exec -T postgres psql "*"from information_schema.tables"*) echo 4 ;;
  "compose exec -T postgres psql "*"from alerts")
    echo "$ALERT_COUNT"
    exit "$QUERY_STATUS" ;;
  "compose exec -T redis redis-cli ping") echo PONG ;;
  "compose exec -T kafka kafka-topics "*) echo aisoc.raw_events ;;
esac
"""


@pytest.mark.parametrize(
    ("query_status", "alert_count", "exit_code", "message"),
    [
        (1, "", 1, "could not count alerts"),
        (1, "12", 1, "could not count alerts"),
        (0, "", 1, "could not count alerts"),
        (0, "unknown", 1, "could not count alerts"),
        (0, "0", 0, "no alerts yet"),
        (0, "12", 0, "alerts table has 12 row(s)"),
    ],
)
def test_doctor_pipeline(tmp_path: Path, query_status: int, alert_count: str, exit_code: int, message: str) -> None:
    # Isolate the deployment from the developer's .env and generated port overlay.
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    doctor = shutil.copy(DOCTOR, scripts)
    for name, script in (("docker", DOCKER), ("curl", "#!/bin/sh\necho 200\n"), ("nvidia-smi", "#!/bin/sh\nexit 1\n")):
        stub = tmp_path / name
        stub.write_text(script)
        stub.chmod(0o755)
    result = subprocess.run(
        ["bash", str(doctor)],
        cwd=tmp_path,
        env={"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "ALERT_COUNT": alert_count, "QUERY_STATUS": str(query_status)},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert "postgres schema present (4 tables)" in result.stdout
    assert result.returncode == exit_code, result.stdout + result.stderr
    assert message in result.stdout
    if exit_code:
        assert "no alerts yet" not in result.stdout
        assert "no failures" not in result.stdout
