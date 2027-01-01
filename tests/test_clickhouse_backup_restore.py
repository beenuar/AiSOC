"""Exercise the real curl client on both sides of a ClickHouse backup."""

from __future__ import annotations

import base64
import json
import os
import secrets
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[1]

AWS = """#!/bin/sh
case "$2" in
    list-objects-v2) echo '{}' ;;
    cp) case "$3" in
        s3://*) cp "$PWD/bucket/${3#s3://test/}" "$4" ;;
        *) cp "$3" "$PWD/bucket/${4#s3://test/}" ;;
    esac ;;
    ls) case "$3" in
        s3://test/p/clickhouse/) echo 'PRE events/' ;;
        *) test -f "$PWD/bucket/${3#s3://test/}" ;;
    esac ;;
    *) exit 1 ;;
esac
"""


@pytest.mark.parametrize("password", ["", "test pass:word"])
def test_clickhouse_round_trip(tmp_path: Path, password: str) -> None:
    for directory in ("clickhouse/events", "manifests"):
        (tmp_path / "bucket/p" / directory).mkdir(parents=True)
    # The two PostgreSQL clients are checked at startup but must never run.
    for command in ("aws", "pg_dump", "psql"):
        stub = tmp_path / command
        stub.write_text(AWS if command == "aws" else "#!/bin/sh\nexit 1\n")
        stub.chmod(0o755)

    rows = b"id\n17\n"
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            query = parse_qs(urlsplit(self.path).query)["query"][0]
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            requests.append((self.headers.get("Authorization"), query, body))
            self.send_response(200)
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(b"events\n" if query.startswith("SHOW") else rows)

        do_POST = do_GET

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        env = {
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "CLICKHOUSE_HOST": "127.0.0.1",
            "CLICKHOUSE_PORT": str(server.server_port),
            "CLICKHOUSE_USER": "aisoc",
            "CLICKHOUSE_PASSWORD": password,
            "BACKUP_S3_BUCKET": "s3://test",
            "BACKUP_S3_PREFIX": "p",
            "BACKUP_ENCRYPTION_KEY": secrets.token_hex(32),
        }

        def run(script: str, *args: str) -> None:
            result = subprocess.run(
                ["bash", str(ROOT / "scripts" / script), "--component", "clickhouse", *args],
                cwd=tmp_path,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=90,
            )
            assert result.returncode == 0, result.stdout + result.stderr

        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            run("backup.sh")
            manifest = next((tmp_path / "bucket/p/manifests").glob("*.json"))
            run("restore.sh", "--timestamp", json.loads(manifest.read_text())["timestamp"])
        finally:
            server.shutdown()
            worker.join()

    auth = "Basic " + base64.b64encode(f"aisoc:{password}".encode()).decode()
    assert requests == [
        (auth, "SHOW TABLES FROM aisoc FORMAT TabSeparated", b""),
        (auth, "SELECT * FROM aisoc.events FORMAT TabSeparatedWithNames", b""),
        (auth, "INSERT INTO aisoc.events FORMAT TabSeparatedWithNames", rows),
    ]
