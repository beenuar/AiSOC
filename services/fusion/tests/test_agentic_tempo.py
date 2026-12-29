"""Agentic tempo: the pure parts.

The tracker's Redis behaviour, the worker path and the story fields are
proved against a real server in tests/integration/test_agentic_tempo_live.py.
These hold the definitions that decide what is and is not called agentic.
"""

from __future__ import annotations

import pytest
from app.services.agentic_tempo import (
    ADAPTIVE_SIGNALS,
    SCORE_THRESHOLD,
    SIGNAL_LABELS,
    SIGNAL_WEIGHTS,
    TempoSignal,
    actor_key,
    classify,
    event_time,
    extract_request,
    marker_names,
    marker_style,
    skeleton,
    think_cycles,
)


def test_no_passive_signal_fires_alone() -> None:
    """A fast scanner can never be called agentic: only adaptation can."""
    for kind, weight in SIGNAL_WEIGHTS.items():
        if kind in ADAPTIVE_SIGNALS:
            assert weight >= SCORE_THRESHOLD, kind
        else:
            assert weight < SCORE_THRESHOLD, kind
    passive = [TempoSignal(kind, "x") for kind in SIGNAL_WEIGHTS if kind not in ADAPTIVE_SIGNALS]
    mode, score = classify(passive)
    assert score >= SCORE_THRESHOLD  # every passive signal at once is a lot ...
    assert mode == "automated"  # ... and still not agentic


def test_every_signal_has_a_label() -> None:
    assert set(SIGNAL_LABELS) == set(SIGNAL_WEIGHTS)


def test_one_adaptive_signal_is_agentic() -> None:
    assert classify([TempoSignal("blocked_then_mutated", "1")])[0] == "agentic"
    assert classify([TempoSignal("burst_think_cycles", "3")])[0] == "agentic"
    assert classify([])[0] == "unknown"


def test_think_cycles_counts_burst_then_pause() -> None:
    # Four bursts of four requests 0.2s apart, separated by 8s "thinking".
    stamps = [base + i * 0.2 for base in (0.0, 9.0, 18.0, 27.0) for i in range(4)]
    assert think_cycles(stamps) == 3  # the last burst has no pause after it yet


def test_a_scanner_has_no_think_cycles() -> None:
    assert think_cycles([i * 0.1 for i in range(300)]) == 0


def test_a_person_has_no_think_cycles() -> None:
    # Single clicks, irregular and slow.
    assert think_cycles([0, 14, 31, 33, 70, 95, 140, 151]) == 0


def test_pauses_too_long_are_not_thinking() -> None:
    stamps = [base + i * 0.2 for base in (0.0, 300.0, 600.0, 900.0) for i in range(4)]
    assert think_cycles(stamps) == 0


@pytest.mark.parametrize(
    ("blocked", "retried"),
    [
        ("/search?q=1' UNION SELECT password FROM users--", "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--"),
        ("/search?q=1' UNION SELECT password FROM users--", "/search?q=1%2527%2520UNION%2520SELECT%2520password%2520FROM%2520users--"),
        ("/search?q=1' UNION SELECT password FROM users--", "/search?q=1' UN/**/ION SEL/**/ECT password FROM users--"),
        ("/search?q=1' UNION SELECT password FROM users--", "/search?q=1'   union   select   password   from   users--"),
        ("/q?x=<script>alert(1)</script>", "/q?x=&lt;script&gt;alert(1)&lt;/script&gt;"),
        ("/q?x='admin'", "/q?x='ad'||'min'"),
    ],
)
def test_disguises_share_a_skeleton(blocked: str, retried: str) -> None:
    assert blocked != retried
    assert skeleton(blocked) == skeleton(retried)


def test_different_payloads_do_not_share_a_skeleton() -> None:
    assert skeleton("/search?q=1' UNION SELECT password FROM users--") != skeleton("/search?q=1' OR 1=1--")


def test_cloudflare_waf_row_is_a_request() -> None:
    row = {
        "action": "block",
        "clientIP": "203.0.113.9",
        "clientRequestHTTPHost": "Shop.Example.com",
        "clientRequestHTTPMethodName": "GET",
        "clientRequestPath": "/search",
        "clientRequestQuery": "?q=1",
        "datetime": "2026-12-20T10:00:00Z",
        "userAgent": "Mozilla/5.0 HeadlessChrome/131",
    }
    request = extract_request(row)
    assert request is not None
    assert request.blocked and request.host == "shop.example.com"
    assert request.target == "/search?q=1"
    assert request.at == pytest.approx(1797760800.0)


def test_zeek_http_row_is_a_request() -> None:
    row = {"id.orig_h": "198.51.100.4", "uri": "/login.php?user=a", "user_agent": "curl/8.5", "status_code": 403, "ts": 1797760800.25}
    request = extract_request(row)
    assert request is not None
    assert request.path == "/login.php" and request.query == "user=a"
    assert request.blocked
    assert request.at == pytest.approx(1797760800.25)


def test_a_sign_in_event_is_not_a_request() -> None:
    assert extract_request({"actor_email": "a@example.com", "event_type": "user.session.start"}) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1797760800, 1797760800.0),
        (1797760800123, 1797760800.123),
        ("2026-12-20T10:00:00+00:00", 1797760800.0),
        ("2026-12-20T10:00:00", None),  # no zone: refused, not guessed
        ("yesterday", None),
        (True, None),
    ],
)
def test_event_time(value: object, expected: float | None) -> None:
    got = event_time({"datetime": value})
    if expected is None:
        assert got is None
    else:
        assert got == pytest.approx(expected)


def test_an_event_without_a_time_has_no_time() -> None:
    request = extract_request({"src_ip": "198.51.100.4", "uri": "/"})
    assert request is not None and request.at is None


def test_a_fingerprint_survives_address_rotation() -> None:
    base = {
        "clientRequestPath": "/",
        "userAgent": "Mozilla/5.0 Chrome/131",
        "clientRequestHTTPHost": "shop.example.com",
        "ja4": "t13d1516h2_8daaf6152771_02713d6af862",
    }
    first = extract_request({**base, "clientIP": "203.0.113.1"})
    second = extract_request({**base, "clientIP": "198.51.100.77", "userAgent": "Mozilla/5.0 Chrome/132"})
    assert first is not None and second is not None
    assert actor_key(first) == actor_key(second)
    assert actor_key(first)[1] == "fingerprint"


def test_without_a_fingerprint_the_address_is_the_actor() -> None:
    request = extract_request({"src_ip": "203.0.113.1", "uri": "/"})
    assert request is not None
    assert actor_key(request) == ("ip:203.0.113.1", "address")


@pytest.mark.parametrize(
    ("path", "query", "expected"),
    [
        ("/x8Kq2vLm4Zr.php", "", ["x8Kq2vLm4Zr"]),
        ("/search", "a7Hk29dPqW=1&page=2", ["a7Hk29dPqW"]),
        ("/static/app.3f9c2a1b7e4d.js", "", []),  # a content hash is hexadecimal
        ("/users/550e8400e29b41d4a716446655440000", "", []),  # an id in a path segment is ordinary
        ("/download/report2026final.pdf", "", []),  # a readable name is low-entropy
        ("/api/items", "id=Zq8xK2pLm4Vr9Tb", []),  # random parameter values are ordinary
        ("/index.html", "", []),
    ],
)
def test_marker_names(path: str, query: str, expected: list[str]) -> None:
    request = extract_request({"src_ip": "203.0.113.9", "uri": path, "query": query})
    assert request is not None
    assert marker_names(request) == expected


def test_marker_styles_differ_when_a_convention_drifts() -> None:
    assert marker_style("x8Kq2vLm4Zr") != marker_style("q8k2vlm4zr7p1x9c3b5n")


def test_a_burst_that_asks_nothing_new_is_not_thinking() -> None:
    from app.services.agentic_tempo import think_cycles

    stamps = [b * 20 + i * 0.2 for b in range(5) for i in range(4)]
    same = ["/api/v2/session", "/api/v2/items/{id}", "/api/v2/cart", "/api/v2/user"] * 5
    probing = [f"/probe-{b}-{i}" for b in range(5) for i in range(4)]
    assert think_cycles(stamps, same) == 1  # only the first view asked anything new
    assert think_cycles(stamps, probing) == 4
    assert think_cycles(stamps) == 4  # time alone, as before


def test_a_route_drops_identifiers_and_parameter_values() -> None:
    from app.services.agentic_tempo import WebRequest, is_static_asset, route

    def req(path: str, query: str = "") -> WebRequest:
        return WebRequest(
            ip="192.0.2.1",
            at=0.0,
            path=path,
            query=query,
            method="GET",
            user_agent="",
            host="",
            tls_fingerprint="",
            tls_kind="",
            blocked=False,
            ip_class="",
        )

    assert route(req("/orders/1841")) == route(req("/orders/77"))
    assert route(req("/items/3f2b1c4d-9e8f-4a7b-b6c5-d4e3f2a1b0c9")) == "/items/{id}"
    assert route(req("/search", "q=boots&page=2")) == route(req("/search", "page=9&q=lamp")) == "/search?page&q"
    assert route(req("/admin")) != route(req("/admin/login"))
    assert is_static_asset("/static/app.css") and is_static_asset("/img/p/12.JPG") and not is_static_asset("/api/v1/export")


def test_a_decoy_trip_is_not_read_as_a_second_copy_of_the_request() -> None:
    """A decoy touch usually reaches fusion twice: in the WAF log, and as the
    honeytokens service's trip. Counting both would invent bursts, so the
    trip's fields (services/honeytokens/app/decoys/responder.py) must not be
    readable as a web request."""
    from app.services.agentic_tempo import extract_request

    trip = {
        "event": "honeytoken.triggered",
        "honeytoken_id": "6c1d0f0e-0000-4000-8000-000000000001",
        "tenant_id": "22222222-2222-2222-2222-222222222222",
        "token_type": "decoy",
        "token_name": "env_file on shop.example.com",
        "trigger_id": "6c1d0f0e-0000-4000-8000-000000000002",
        "source_ip": "203.0.113.9",
        "triggered_at": "2026-12-28T10:00:00+00:00",
        "decoy_kind": "env_file",
        "decoy_host": "shop.example.com",
        "request_method": "GET",
        "request_path": "/.env",
        "user_agent": "python-httpx/0.27",
        "fake_win": False,
    }
    assert extract_request(trip) is None
