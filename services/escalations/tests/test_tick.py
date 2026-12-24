import os
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from app import bridge
from psycopg.rows import dict_row


class _Cursor:
    def __init__(self, rows):
        self.rows = rows
        self.result = []

    def execute(self, _sql, params):
        severity = params[0]
        limit = params[2] if len(params) > 2 else 50  # the old query hardcoded 50
        matches = [r for r in self.rows if r["severity"] == severity]
        self.result = [dict(row, total=len(matches)) for row in matches[:limit]]
        return self

    def fetchall(self):
        return self.result


class _Connection:
    def __init__(self, rows):
        self.rows = rows

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return None

    def cursor(self):
        return _Cursor(self.rows)


def _row(number: int, hours_old: int) -> dict:
    return {
        "id": f"id-{number}",
        "case_number": f"C-{number}",
        "title": "t",
        "severity": "critical",
        "opened_at": datetime.now(UTC) - timedelta(hours=hours_old),
    }


@pytest.fixture
def run_tick(monkeypatch):
    def run(rows, escalations):
        sent = []
        monkeypatch.setattr(bridge.psycopg, "connect", lambda *_a, **_k: _Connection(rows))
        monkeypatch.setattr(bridge, "post", lambda _url, payload: sent.append(payload["case_id"]) or 200)
        monkeypatch.setattr(bridge, "save_state", lambda _state: None)
        bridge.tick({"escalations": escalations, "digest_last": datetime.now(UTC).strftime("%Y-%m-%d")})
        return sent

    return run


def test_restart_after_a_failed_webhook_retries_only_the_unsent_case(monkeypatch, tmp_path):
    import json
    import threading
    import urllib.error
    from http.server import BaseHTTPRequestHandler, HTTPServer

    rows = [_row(1, 3), _row(2, 2)]
    monkeypatch.setattr(bridge.psycopg, "connect", lambda *_a, **_k: _Connection(rows))
    monkeypatch.setattr(bridge, "STATE_FILE", str(tmp_path / "state.json"))
    attempts = []

    class Webhook(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            attempts.append(json.loads(body)["case_id"])
            self.send_response(503 if len(attempts) == 2 else 200)
            self.end_headers()

    with HTTPServer(("127.0.0.1", 0), Webhook) as server:
        monkeypatch.setattr(bridge, "TEAMS_URL", f"http://127.0.0.1:{server.server_port}/")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with pytest.raises(urllib.error.HTTPError) as error:
                bridge.tick(bridge.load_state())
            assert error.value.code == 503
            # Discard the in-memory state just as a restart would.
            bridge.tick(bridge.load_state())
        finally:
            server.shutdown()
            thread.join()

    assert attempts == ["C-1", "C-2", "C-2"]
    saved = bridge.load_state()["escalations"]
    assert {key: nag["count"] for key, nag in saved.items()} == {"id-1": 1, "id-2": 1}


def test_exhausted_cases_do_not_hide_a_new_critical_case(run_tick):
    old = [_row(i, 100) for i in range(50)]
    last = (datetime.now(UTC) - timedelta(hours=50)).isoformat()
    exhausted = {r["id"]: {"count": bridge.CRIT_MAX_NAGS, "last": last} for r in old}

    assert run_tick([*old, _row(99, 1)], exhausted) == ["C-99"]


@pytest.mark.parametrize("count", [0, 8, 9, 50, 73])
def test_daily_digest_counts_every_high_case_and_lists_only_eight(monkeypatch, tmp_path, count):
    rows = [dict(_row(i, 100 - i), severity="high") for i in range(count)]
    sent = []
    monkeypatch.setattr(bridge.psycopg, "connect", lambda *_a, **_k: _Connection(rows))
    monkeypatch.setattr(bridge, "post", lambda _url, payload: sent.append(payload) or 200)
    monkeypatch.setattr(bridge, "pipeline_health", lambda _cur: "ok")
    monkeypatch.setattr(bridge, "DIGEST_HOUR_UTC", 0)
    monkeypatch.setattr(bridge, "STATE_FILE", str(tmp_path / "state.json"))

    bridge.tick(bridge.load_state())
    bridge.tick(bridge.load_state())

    if not count:
        assert sent == []
        return
    (digest,) = sent
    assert digest["title"] == f"AiSOC daily digest — {count} HIGH unacked"
    assert digest["case_id"] == f"{count} HIGH open"
    lines = [f"- C-{i}: t" for i in range(min(count, 8))]
    if count > 8:
        lines.append(f"…and {count - 8} more")
    assert digest["summary"].split("\n\n")[0].splitlines() == lines


def test_sends_per_tick_are_capped(run_tick):
    rows = [_row(i, 2) for i in range(bridge.CRIT_MAX_SENDS_PER_TICK + 5)]

    assert len(run_tick(rows, {})) == bridge.CRIT_MAX_SENDS_PER_TICK


def test_digest_counts_only_recent_dead_letters():
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("requires a migrated test Postgres database")

    with psycopg.connect(dsn, row_factory=dict_row) as conn, conn.transaction(force_rollback=True):
        cur = conn.cursor()
        before = cur.execute("SELECT count(*) AS n FROM aisoc_dead_letters WHERE occurred_at > now() - interval '24 hours'").fetchone()
        cur.execute(
            "INSERT INTO aisoc_dead_letters (topic, reason, occurred_at) VALUES "
            "('test', 'recent', now() - interval '1 hour'), ('test', 'old', now() - interval '25 hours')"
        )
        assert bridge.pipeline_health(cur).endswith(f"dead-letters 24h: {before['n'] + 1}")


def test_a_shared_asyncpg_dsn_is_usable_here() -> None:
    """The Helm release Secret hands every service the same DATABASE_URL."""
    assert bridge.libpq_dsn("postgresql+asyncpg://u:p@db:5432/aisoc") == "postgresql://u:p@db:5432/aisoc"
    assert bridge.libpq_dsn("postgresql://u:p@db:5432/aisoc") == "postgresql://u:p@db:5432/aisoc"
    assert bridge.libpq_dsn(" postgres+psycopg://u@db/aisoc ") == "postgresql://u@db/aisoc"
