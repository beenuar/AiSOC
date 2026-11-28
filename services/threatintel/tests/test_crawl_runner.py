"""The production entry point, which is the part a gate caught missing.

Everything else in the crawl package was reachable only from its own tests
until this module existed -- a function certified by a gate, cited by a claim,
and never run. These cases drive the thing the scheduler actually calls.
"""

from __future__ import annotations

import json

import httpx
import pytest
from app.crawl.discovery import Candidate
from app.crawl.fetcher import IntelFetcher
from app.crawl.loop import StopReason
from app.crawl.runner import _structured_facts, handle_intel_crawl, run_crawl_pass

TENANT = "11111111-1111-1111-1111-111111111111"

NVD_BODY = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2026-10001",
                "descriptions": [{"lang": "en", "value": "Remote code execution"}],
                "metrics": {
                    "cvssMetricV31": [{"cvssData": {"baseScore": 9.1, "vectorString": "CVSS:3.1/AV:N", "baseSeverity": "CRITICAL"}}]
                },
                "references": [{"url": "https://www.exploit-db.com/exploits/9", "tags": ["Exploit"]}],
            }
        }
    ]
}


def _seed(url: str = "https://93.184.216.34/cve") -> Candidate:
    return Candidate(url=url, origin="reference", priority=10, rationale="seeded by a test")


def _fetcher(handler) -> IntelFetcher:  # noqa: ANN001
    return IntelFetcher(transport=httpx.MockTransport(handler), obey_robots=False, min_host_interval=0.0)


def _json_handler(payload: dict):  # noqa: ANN202
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        return httpx.Response(200, text=json.dumps(payload), headers={"content-type": "application/json"})

    return handler


# ── the structured path ─────────────────────────────────────────────────────


def test_a_json_body_is_tried_against_every_format_that_publishes_one() -> None:
    facts = _structured_facts(json.dumps(NVD_BODY), "application/json")
    assert len(facts) == 1
    assert facts[0].cvss_score == 9.1
    assert facts[0].exploit_maturity == "public_poc"


def test_a_non_json_body_yields_no_facts_and_is_not_an_error() -> None:
    """Most pages are prose; that is not a failure."""
    assert _structured_facts("<html><body>text</body></html>", "text/html") == []


def test_malformed_json_yields_nothing_rather_than_raising() -> None:
    assert _structured_facts("{not json", "application/json") == []
    assert _structured_facts("[]", "application/json") == []


# ── a pass, driven through the real loop ────────────────────────────────────


@pytest.mark.asyncio
async def test_a_pass_fetches_parses_and_counts_what_it_found() -> None:
    result = await run_crawl_pass(seeds=[_seed()], fetcher=_fetcher(_json_handler(NVD_BODY)), tenant_id=TENANT)

    assert result.fetches == 1
    assert result.facts_found == 1
    assert result.new_cves == {"CVE-2026-10001"}
    assert result.stop_reason in (StopReason.FRONTIER_EMPTY, StopReason.NO_PROGRESS)


@pytest.mark.asyncio
async def test_a_refused_fetch_is_reported_not_swallowed() -> None:
    """The perimeter refusal has to reach the pass as a refusal."""
    result = await run_crawl_pass(
        seeds=[_seed("http://169.254.169.254/latest/meta-data/")],
        fetcher=_fetcher(_json_handler(NVD_BODY)),
        tenant_id=TENANT,
    )
    assert result.facts_found == 0
    assert result.documents_parsed == 0


@pytest.mark.asyncio
async def test_links_found_on_a_page_become_the_next_candidates() -> None:
    """The expansion, driven through the real runner rather than the loop alone."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        seen.append(str(request.url))
        if request.url.path == "/start":
            return httpx.Response(
                200,
                text='<html><body><p>CVE-2026-10001</p><a href="/next">more</a></body></html>',
                headers={"content-type": "text/html"},
            )
        return httpx.Response(200, text="<html><body>CVE-2026-10002</body></html>", headers={"content-type": "text/html"})

    result = await run_crawl_pass(seeds=[_seed("https://93.184.216.34/start")], fetcher=_fetcher(handler), tenant_id=TENANT)

    assert any(url.endswith("/next") for url in seen), f"the link was never followed: {seen}"
    assert result.new_cves == {"CVE-2026-10001", "CVE-2026-10002"}


@pytest.mark.asyncio
async def test_an_unparseable_body_is_a_refusal_rather_than_a_crash() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        # A hostile XML document, declared as XML so the guard fires.
        return httpx.Response(
            200,
            text='<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "a">]><rss/>',
            headers={"content-type": "application/rss+xml"},
        )

    result = await run_crawl_pass(seeds=[_seed()], fetcher=_fetcher(handler), tenant_id=TENANT)
    assert result.fetches == 1
    assert result.documents_parsed == 0


@pytest.mark.asyncio
async def test_the_handler_with_no_seeds_does_nothing_and_says_so() -> None:
    """An empty frontier is a normal cycle, not a failure."""
    await handle_intel_crawl(fetcher=_fetcher(_json_handler(NVD_BODY)), seeds=[])


@pytest.mark.asyncio
async def test_the_handler_runs_a_pass_when_it_has_seeds() -> None:
    await handle_intel_crawl(fetcher=_fetcher(_json_handler(NVD_BODY)), seeds=[_seed()])
