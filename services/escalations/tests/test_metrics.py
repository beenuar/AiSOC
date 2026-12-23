"""The bridge's failure modes are scrapeable, not only logged.

A rotated webhook or an unreachable database used to produce one log line
per tick and nothing else, so a pager that had stopped paging looked like a
quiet estate. These drive the real tick with the database and webhook
stubbed at their boundaries, then read the real `/metrics` server over HTTP.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta

import pytest
from app import bridge
from app.metrics import BridgeMetrics, refuse_scrape, serve


class _Cursor:
    def __init__(self, rows):
        self.rows = rows
        self.result = []

    def execute(self, _sql, params):
        matches = [r for r in self.rows if r["severity"] == params[0]]
        self.result = [dict(row, total=len(matches)) for row in matches[: params[2]]]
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


def _critical(number: int) -> dict:
    return {
        "id": f"id-{number}",
        "case_number": f"C-{number}",
        "title": "t",
        "severity": "critical",
        "opened_at": datetime.now(UTC) - timedelta(hours=2),
    }


def test_sends_and_a_failed_webhook_are_counted_and_scraped(monkeypatch: pytest.MonkeyPatch) -> None:
    metrics = BridgeMetrics()
    monkeypatch.setattr(bridge, "METRICS", metrics)
    monkeypatch.setattr(bridge, "save_state", lambda _state: None)
    monkeypatch.setattr(bridge.psycopg, "connect", lambda *_a, **_k: _Connection([_critical(1)]))
    today = datetime.now(UTC).strftime("%Y-%m-%d")

    monkeypatch.setattr(bridge, "post", lambda _url, _payload: 200)
    bridge.tick({"escalations": {}, "digest_last": today})

    def rotated(_url, _payload):
        raise urllib.error.HTTPError("https://example.invalid", 403, "Forbidden", None, None)  # type: ignore[arg-type]

    monkeypatch.setattr(bridge, "post", rotated)
    monkeypatch.setattr(bridge.psycopg, "connect", lambda *_a, **_k: _Connection([_critical(2)]))
    with pytest.raises(urllib.error.HTTPError):
        bridge.tick({"escalations": {}, "digest_last": today})
    metrics.tick(ok=True, at=1700000000.0)

    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.delenv("METRICS_TOKEN", raising=False)
    server = serve(0, metrics, host="127.0.0.1")
    try:
        port = server.server_address[1]
        body = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5).read().decode()  # noqa: S310 - loopback
    finally:
        server.shutdown()

    assert 'aisoc_escalations_sent_total{kind="critical",result="ok"} 1' in body
    assert 'aisoc_escalations_sent_total{kind="critical",result="error"} 1' in body
    assert "aisoc_escalations_last_success_timestamp_seconds 1700000000.0" in body


def test_no_success_means_no_timestamp_rather_than_zero() -> None:
    assert "last_success" not in BridgeMetrics().render()


def test_an_anonymous_scrape_is_refused_outside_development() -> None:
    assert refuse_scrape(None, {"ENVIRONMENT": "development"}) is None
    assert refuse_scrape(None, {"ENVIRONMENT": "production"}) is not None
    assert refuse_scrape("Bearer wrong", {"METRICS_TOKEN": "right"}) is not None
    assert refuse_scrape("Bearer right", {"METRICS_TOKEN": "right"}) is None
