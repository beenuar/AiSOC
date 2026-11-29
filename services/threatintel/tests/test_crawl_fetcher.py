"""The crawler fetches hosts nobody approved, so its refusals are the product.

This suite is weighted towards what the fetcher must *not* do. The feature is
deliberately open to the whole public internet — there is no source list — and
that decision is only defensible because the perimeter controls hold. Each one
below is paired with a positive control, because a guard that refuses
everything passes a refusal test and ships a crawler that fetches nothing.

Every address is an IP literal and every name ends in RFC 2606 `.invalid`,
so nothing here touches the network: the guard classifies a literal without
resolving it, and the transport is a mock. The public literals are real public
addresses rather than RFC 5737 documentation ranges, because Python's
`ipaddress` classifies TEST-NET as private and the guard would refuse them --
which would make every positive control pass for the wrong reason.
"""

from __future__ import annotations

import asyncio
import time

import httpx
import pytest
from app.crawl.fetcher import (
    MAX_REDIRECTS,
    FetchStatus,
    IntelFetcher,
    _normalise,
)


def _transport(handler) -> httpx.MockTransport:  # noqa: ANN001
    return httpx.MockTransport(handler)


def _ok(body: str = "hello", *, headers: dict[str, str] | None = None):  # noqa: ANN202
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        return httpx.Response(200, text=body, headers=headers or {"content-type": "text/plain"})

    return handler


# ── the perimeter: what must never be fetched ───────────────────────────────


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://127.0.0.1:8000/api/v1/alerts",
        "http://localhost:5432/",
        "http://10.0.0.5/admin",
        "http://192.168.1.1/",
        "http://172.16.0.1/",
        "http://[::1]:8000/",
        "http://0.0.0.0/",
    ],
)
@pytest.mark.asyncio
async def test_an_address_inside_the_perimeter_is_refused_before_any_socket(url: str) -> None:
    reached = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal reached
        reached = True
        return httpx.Response(200, text="should never be read")

    fetcher = IntelFetcher(transport=_transport(handler), obey_robots=False)
    result = await fetcher.fetch(url)

    assert result.status == FetchStatus.REFUSED_SSRF, result
    assert not reached, "the fetcher opened a connection to an internal address"
    assert result.reason, "a refusal with no reason reads as an empty document"


@pytest.mark.asyncio
async def test_a_public_address_is_fetched_the_positive_control() -> None:
    """Without this, a guard that refuses everything would pass the suite."""
    fetcher = IntelFetcher(transport=_transport(_ok("advisory text")), obey_robots=False)
    result = await fetcher.fetch("https://93.184.216.34/advisory")

    assert result.status == FetchStatus.FETCHED
    assert result.text == "advisory text"
    assert result.ok


@pytest.mark.parametrize(
    "scheme_url",
    [
        "mailto:security@example.invalid",
        "ftp://93.184.216.34/pub",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "",
        "   ",
    ],
)
@pytest.mark.asyncio
async def test_a_non_http_link_is_refused(scheme_url: str) -> None:
    """A crawler following links off a page finds all of these."""
    fetcher = IntelFetcher(transport=_transport(_ok()), obey_robots=False)
    result = await fetcher.fetch(scheme_url)
    assert result.status == FetchStatus.REFUSED_SCHEME


# ── redirects: the hop nobody validated ─────────────────────────────────────


@pytest.mark.asyncio
async def test_a_redirect_into_the_perimeter_is_refused_and_never_followed() -> None:
    """The reason redirects are walked here instead of inside httpx.

    A public page answering 302 to the metadata address is the standard way
    past a guard that only ever saw the first URL.
    """
    hops: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hops.append(str(request.url))
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        if request.url.host == "93.184.216.34":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(200, text="METADATA")

    fetcher = IntelFetcher(transport=_transport(handler), obey_robots=False)
    result = await fetcher.fetch("https://93.184.216.34/advisory")

    assert result.status == FetchStatus.REFUSED_SSRF
    assert "redirect refused" in result.reason
    assert not any("169.254.169.254" in h for h in hops), f"followed into the perimeter: {hops}"


@pytest.mark.asyncio
async def test_a_redirect_to_another_public_host_is_followed() -> None:
    """Canonical-URL and http-to-https redirects are ordinary on the open web.

    Refusing them outright, the way the single-URL report fetcher does, would
    silently lose a large share of advisories.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        if request.url.host == "93.184.216.34":
            return httpx.Response(301, headers={"location": "https://23.215.0.136/canonical"})
        return httpx.Response(200, text="the real advisory")

    fetcher = IntelFetcher(transport=_transport(handler), obey_robots=False)
    result = await fetcher.fetch("https://93.184.216.34/advisory")

    assert result.status == FetchStatus.FETCHED
    assert result.text == "the real advisory"
    assert result.final_url == "https://23.215.0.136/canonical", (
        "final_url must be the URL that answered, or relative links resolve against the wrong base"
    )


@pytest.mark.asyncio
async def test_a_redirect_loop_ends(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        return httpx.Response(302, headers={"location": "https://93.184.216.34/again"})

    fetcher = IntelFetcher(transport=_transport(handler), obey_robots=False)
    result = await fetcher.fetch("https://93.184.216.34/start")

    assert result.status == FetchStatus.TOO_MANY_REDIRECTS
    assert str(MAX_REDIRECTS) in result.reason


@pytest.mark.asyncio
async def test_a_redirect_to_a_non_http_scheme_is_refused() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        return httpx.Response(302, headers={"location": "file:///etc/passwd"})

    fetcher = IntelFetcher(transport=_transport(handler), obey_robots=False)
    result = await fetcher.fetch("https://93.184.216.34/advisory")
    assert result.status == FetchStatus.REFUSED_SCHEME


# ── size, because Content-Length is the server's claim ──────────────────────


@pytest.mark.asyncio
async def test_an_oversized_body_is_truncated_not_swallowed() -> None:
    big = "A" * 10_000

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        # A deliberately false Content-Length: the cap must come from bytes
        # actually read, not from what the server says it will send.
        return httpx.Response(200, text=big, headers={"content-length": "5"})

    fetcher = IntelFetcher(transport=_transport(handler), obey_robots=False, max_bytes=1000)
    result = await fetcher.fetch("https://93.184.216.34/huge")

    assert result.status == FetchStatus.TRUNCATED
    assert result.bytes_read == 1000
    assert len(result.text) == 1000
    assert result.reason, "a truncation with no reason is indistinguishable from a short page"


@pytest.mark.asyncio
async def test_a_truncated_read_does_not_store_its_validators() -> None:
    """Otherwise the next poll answers 304 and pins the partial document."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        return httpx.Response(200, text="B" * 5000, headers={"etag": '"v1"'})

    fetcher = IntelFetcher(transport=_transport(handler), obey_robots=False, max_bytes=100)
    await fetcher.fetch("https://93.184.216.34/huge")

    assert fetcher.validators_for("https://93.184.216.34/huge") == (None, None)


# ── conditional requests ────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_the_second_poll_sends_both_validators_and_a_304_is_its_own_state() -> None:
    seen: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        seen.append(dict(request.headers))
        if "if-none-match" in request.headers:
            return httpx.Response(304)
        return httpx.Response(
            200,
            text="advisory",
            headers={"etag": '"abc"', "last-modified": "Wed, 01 Jan 2025 00:00:00 GMT"},
        )

    fetcher = IntelFetcher(transport=_transport(handler), obey_robots=False, min_host_interval=0.0)
    first = await fetcher.fetch("https://93.184.216.34/a")
    second = await fetcher.fetch("https://93.184.216.34/a")

    assert first.status == FetchStatus.FETCHED
    assert "if-none-match" not in seen[0], "nothing to be conditional about on a first read"
    assert seen[1]["if-none-match"] == '"abc"'
    assert seen[1]["if-modified-since"] == "Wed, 01 Jan 2025 00:00:00 GMT", "both validators are sent: a publisher may serve only one"
    assert second.status == FetchStatus.NOT_MODIFIED
    assert second.text == "", "a 304 carries no body and must not look like an empty page"


# ── robots.txt ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_disallowed_path_is_not_fetched() -> None:
    fetched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /private/\n")
        fetched.append(str(request.url))
        return httpx.Response(200, text="secret")

    fetcher = IntelFetcher(transport=_transport(handler), min_host_interval=0.0)
    result = await fetcher.fetch("https://93.184.216.34/private/report")

    assert result.status == FetchStatus.REFUSED_ROBOTS
    assert fetched == []


@pytest.mark.asyncio
async def test_an_allowed_path_on_the_same_host_is_fetched() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /private/\n")
        return httpx.Response(200, text="public advisory")

    fetcher = IntelFetcher(transport=_transport(handler), min_host_interval=0.0)
    result = await fetcher.fetch("https://93.184.216.34/public/report")

    assert result.status == FetchStatus.FETCHED
    assert result.text == "public advisory"


@pytest.mark.asyncio
async def test_an_unreachable_robots_file_is_not_a_disallow() -> None:
    """A 500 on robots.txt must not hide a vendor's whole advisory archive."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(500)
        return httpx.Response(200, text="advisory")

    fetcher = IntelFetcher(transport=_transport(handler), min_host_interval=0.0)
    result = await fetcher.fetch("https://93.184.216.34/a")
    assert result.status == FetchStatus.FETCHED


@pytest.mark.asyncio
async def test_robots_is_fetched_once_per_host() -> None:
    robots_hits = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal robots_hits
        if request.url.path == "/robots.txt":
            robots_hits += 1
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(200, text="ok")

    fetcher = IntelFetcher(transport=_transport(handler), min_host_interval=0.0)
    for path in ("/a", "/b", "/c"):
        await fetcher.fetch(f"https://93.184.216.34{path}")

    assert robots_hits == 1, "robots.txt re-fetched per request would triple the load we are limiting"


# ── politeness ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_two_reads_of_one_host_are_spaced_apart() -> None:
    fetcher = IntelFetcher(transport=_transport(_ok()), obey_robots=False, min_host_interval=0.25)
    started = time.monotonic()
    await fetcher.fetch("https://93.184.216.34/a")
    await fetcher.fetch("https://93.184.216.34/b")
    elapsed = time.monotonic() - started

    assert elapsed >= 0.25, f"the second read of one host came {elapsed:.3f}s after the first"


@pytest.mark.asyncio
async def test_different_hosts_do_not_wait_for_each_other() -> None:
    """Politeness is per host; a crawl across many hosts must stay parallel."""
    fetcher = IntelFetcher(transport=_transport(_ok()), obey_robots=False, min_host_interval=0.25)
    started = time.monotonic()
    await asyncio.gather(
        fetcher.fetch("https://93.184.216.34/a"),
        fetcher.fetch("https://23.215.0.136/a"),
        fetcher.fetch("https://104.18.32.7/a"),
    )
    elapsed = time.monotonic() - started

    assert elapsed < 0.25, f"hosts serialised against each other ({elapsed:.3f}s)"


@pytest.mark.asyncio
async def test_the_user_agent_identifies_the_crawler_and_says_where_to_complain() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("user-agent", ""))
        return httpx.Response(200, text="ok")

    fetcher = IntelFetcher(transport=_transport(handler), obey_robots=False)
    await fetcher.fetch("https://93.184.216.34/a")

    assert "AiSOC" in seen[0]
    assert "github.com/beenuar/AiSOC" in seen[0], "a site owner must be able to find out what this traffic is"


# ── failure shapes ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_an_http_error_is_its_own_state_not_an_empty_document() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        return httpx.Response(503, text="")

    fetcher = IntelFetcher(transport=_transport(handler), obey_robots=False)
    result = await fetcher.fetch("https://93.184.216.34/a")

    assert result.status == FetchStatus.HTTP_ERROR
    assert result.http_status == 503
    assert not result.ok


@pytest.mark.asyncio
async def test_a_transport_failure_is_reported_not_raised() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host")

    fetcher = IntelFetcher(transport=_transport(handler), obey_robots=False)
    result = await fetcher.fetch("https://93.184.216.34/a")

    assert result.status == FetchStatus.TRANSPORT_ERROR
    assert not result.ok
    assert result.reason


# ── url normalisation ───────────────────────────────────────────────────────


def test_the_fragment_is_dropped_because_it_never_reaches_the_server() -> None:
    assert _normalise("https://h.invalid/a#section") == "https://h.invalid/a"


def test_the_scheme_is_lowercased_but_the_path_is_not() -> None:
    assert _normalise("HTTPS://h.invalid/CaseSensitive") == "https://h.invalid/CaseSensitive"
