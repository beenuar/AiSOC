"""Prometheus `/metrics` for the escalation bridge.

The bridge's only failure signal was a log line: a tick that could not reach
Postgres, or a Teams webhook answering 4xx because someone rotated it, said
`ERROR tick` once every fifteen minutes and nothing watched for it. A pager
that silently stops paging is the worst state this service can be in, and
it looked identical to "no unacknowledged critical cases".

So the bridge now counts its ticks and its sends, records when a tick last
succeeded, and serves them on `ESC_METRICS_PORT` (default 9102) for the
bundled Prometheus. The standard library is enough: the service keeps its
single dependency, and four series in the text format need no client.

The scrape is authorised the way the other services do it: a bearer token
when `METRICS_TOKEN` is set, and a refusal outside a development environment
when it is not.
"""

from __future__ import annotations

import hmac
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TICKS = "aisoc_escalations_ticks_total"
SENT = "aisoc_escalations_sent_total"
LAST_SUCCESS = "aisoc_escalations_last_success_timestamp_seconds"

_DEV_ENVIRONMENTS = frozenset({"dev", "development", "local", "test", "testing", "demo"})


class BridgeMetrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ticks: dict[str, int] = {"ok": 0, "error": 0}
        self._sends: dict[tuple[str, str], int] = {}
        self._last_success: float | None = None

    def tick(self, *, ok: bool, at: float) -> None:
        with self._lock:
            self._ticks["ok" if ok else "error"] += 1
            if ok:
                self._last_success = at

    def send(self, kind: str, status: int) -> None:
        result = "ok" if 200 <= status < 300 else "error"
        with self._lock:
            self._sends[(kind, result)] = self._sends.get((kind, result), 0) + 1

    def render(self) -> str:
        with self._lock:
            lines = [
                f"# HELP {TICKS} Bridge ticks, by result.",
                f"# TYPE {TICKS} counter",
                *(f'{TICKS}{{result="{r}"}} {n}' for r, n in sorted(self._ticks.items())),
                f"# HELP {SENT} Webhook posts, by kind and result (2xx is ok).",
                f"# TYPE {SENT} counter",
                *(f'{SENT}{{kind="{k}",result="{r}"}} {n}' for (k, r), n in sorted(self._sends.items())),
            ]
            # Absent until a tick succeeds: a timestamp of zero would read as
            # "last succeeded in 1970", which is a claim, not an absence.
            if self._last_success is not None:
                lines += [
                    f"# HELP {LAST_SUCCESS} When a tick last completed.",
                    f"# TYPE {LAST_SUCCESS} gauge",
                    f"{LAST_SUCCESS} {self._last_success}",
                ]
        return "\n".join(lines) + "\n"


METRICS = BridgeMetrics()


def refuse_scrape(authorization: str | None, env: dict[str, str] | None = None) -> str | None:
    """None when the scrape may proceed, else the reason to refuse it."""
    env = dict(os.environ) if env is None else env
    token = (env.get("METRICS_TOKEN") or "").strip()
    if token:
        presented = (authorization or "").removeprefix("Bearer ").strip()
        return None if hmac.compare_digest(presented, token) else "invalid metrics token"
    mode = (env.get("AISOC_ENV") or env.get("ENVIRONMENT") or env.get("ENV") or "").strip().lower()
    return None if mode in _DEV_ENVIRONMENTS else "metrics endpoint requires METRICS_TOKEN outside development"


class _Handler(BaseHTTPRequestHandler):
    metrics: BridgeMetrics = METRICS

    def do_GET(self) -> None:  # noqa: N802 - the stdlib's name
        if self.path.split("?", 1)[0] != "/metrics":
            self.send_error(404)
            return
        refusal = refuse_scrape(self.headers.get("Authorization"))
        if refusal:
            body = refusal.encode()
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Bearer realm="metrics"')
        else:
            body = self.metrics.render().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - the stdlib's signature
        return  # a scrape every 15s is not worth a log line


def serve(port: int, metrics: BridgeMetrics = METRICS, host: str = "0.0.0.0") -> ThreadingHTTPServer:  # noqa: S104 - scraped over the compose network
    """Serve `/metrics` on a daemon thread and return the server."""
    handler = type("_BoundHandler", (_Handler,), {"metrics": metrics})
    server = ThreadingHTTPServer((host, port), handler)
    threading.Thread(target=server.serve_forever, name="metrics", daemon=True).start()
    return server
