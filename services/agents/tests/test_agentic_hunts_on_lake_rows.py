"""The agentic hunts fire on events shaped the way the lake returns them.

The synthetic scenarios in ``eval_data/synthetic_hunt_telemetry.jsonl`` are
written by hand, so a scenario can name a field no real event carries and
still grade green. These tests build rows exactly as ClickHouse hands them to
``lake_source`` (the twelve columns of its query, the vendor document as a
JSON string), flatten them with the module the scheduled hunts use, and run
the packaged corpus over the result.

``process_name`` is the lake's column, and the name the API's lake compiler
resolves; the flattened event once carried it only as ``process``, so a hunt
that compiled against the lake matched nothing on the scheduled path.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from app.hunt.engine import HuntEngine
from app.hunt.lake_source import _flatten
from app.hunt.loader import HuntCorpus

WHEN = datetime(2026, 12, 28, 9, 0, tzinfo=UTC)


def _row(*, process: str = "", file_path: str = "", dst: str = "", payload: dict | None = None) -> tuple:
    # The order of `_QUERY`'s SELECT list.
    return (
        WHEN,
        1001,
        "informational",
        "web-01",
        dst,
        "",
        process,
        file_path,
        "10.0.4.20",
        "::",
        "windows_event",
        json.dumps(payload or {}),
    )


def _fires(hunt_id: str, row: tuple) -> bool:
    hunt = HuntCorpus.default().get(hunt_id)
    assert hunt is not None, f"{hunt_id} is not in the packaged corpus"
    events = _flatten([row], tenant_ref="t", hours=24)
    return bool(HuntEngine().run(hunt, events).findings)


@pytest.mark.parametrize(
    ("hunt_id", "positive", "negative"),
    [
        (
            "hunt-agentic-web-server-writes-script",
            _row(process="C:\\Windows\\System32\\inetsrv\\w3wp.exe", file_path="C:\\inetpub\\wwwroot\\up\\cache.aspx"),
            _row(process="C:\\Windows\\System32\\inetsrv\\w3wp.exe", file_path="C:\\inetpub\\logs\\u_ex261228.log"),
        ),
        (
            "hunt-agentic-oast-callback",
            _row(dst="c9x2k1p0q7.oast.fun"),
            _row(dst="hooks.slack.com"),
        ),
        (
            "hunt-agentic-model-api-from-script",
            _row(process="/usr/bin/python3.12", dst="api.deepseek.com"),
            _row(process="C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", dst="api.deepseek.com"),
        ),
    ],
)
def test_each_agentic_hunt_fires_on_a_lake_row_and_not_on_its_negative(hunt_id: str, positive: tuple, negative: tuple) -> None:
    assert _fires(hunt_id, positive)
    assert not _fires(hunt_id, negative)


def test_a_vendor_field_cannot_shadow_the_lake_column() -> None:
    row = _row(process="/usr/sbin/nginx", file_path="/var/www/html/x.php", payload={"process_name": "benign"})
    assert _flatten([row], tenant_ref="t", hours=24)[0]["process_name"] == "/usr/sbin/nginx"
