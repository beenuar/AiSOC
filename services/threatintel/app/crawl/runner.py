"""The production entry point: one scheduled pass of the crawl.

Everything else in this package is a pure piece -- a fetcher, parsers, a
frontier policy, a bounded loop. This is the part the service actually
starts, and it exists because a capability with no caller is the defect this
project keeps finding: a gate certifies a function, a claim row cites it, and
the code never runs.

What a pass does
----------------
It takes the vulnerability records the platform already holds, reads their
reference lists, and walks outward. There is no configured source anywhere in
that sentence, which is the point.

Why it is off by default
------------------------
Outbound traffic from a security platform to hosts nobody approved is a
decision an operator should make deliberately, not inherit from an upgrade.
The same reasoning the NetAPI feed and the report fetcher are off by default,
and for a stronger reason here: those reach one publisher each, and this
reaches whatever the references name.
"""

from __future__ import annotations

import json

import structlog

from app.crawl.correlate import correlate
from app.crawl.discovery import Candidate, SourceStats, candidates_from_feeds, candidates_from_links
from app.crawl.extract import extract_cves, extract_indicators, to_text
from app.crawl.extract.vulns import (
    VulnerabilityFact,
    merge_facts,
    parse_csaf,
    parse_github_advisory,
    parse_nvd,
    parse_osv,
)
from app.crawl.fetcher import FetchStatus, IntelFetcher
from app.crawl.loop import Budget, Observation, PassResult, run_pass
from app.crawl.store import PersistResult, fact_params, reference_params, signal_params

logger = structlog.get_logger(__name__)


async def run_crawl_pass(
    *,
    seeds: list[Candidate],
    fetcher: IntelFetcher,
    tenant_id: str = "",
    stats: dict[str, SourceStats] | None = None,
    budget: Budget | None = None,
    already_seen: set[str] | None = None,
) -> PassResult:
    """Fetch, extract and expand, under the loop's budgets.

    The actor passed to :func:`run_pass` is the only place the pieces meet:
    it fetches one candidate, turns the body into text deterministically, and
    reports what came out. The loop decides what to do with that; this
    function never decides what to fetch next, which keeps the control flow
    in one place and out of the reach of anything a page says.
    """

    writes: list[tuple[dict, list[dict], list[dict]]] = []

    async def act(candidate: Candidate) -> Observation:
        facts_before = len(writes)
        result = await fetcher.fetch(candidate.url)

        if not result.ok:
            # A refusal is reported, not swallowed: the pass counts it as a
            # fetch that produced nothing, and the reason reaches the audit
            # trail rather than looking like an empty page.
            return Observation(
                url=candidate.url,
                host=candidate.host,
                fetched=False,
                refusal=result.reason or result.status.value,
            )

        if result.status is FetchStatus.NOT_MODIFIED:
            return Observation(url=candidate.url, host=candidate.host, fetched=True)

        try:
            document = to_text(result.text, result.content_type, base_url=result.final_url)
        except Exception as exc:  # noqa: BLE001 — a hostile or broken document is not a crash
            logger.info("crawl.unparseable", url=candidate.url[:200], error=str(exc)[:200])
            return Observation(url=candidate.url, host=candidate.host, fetched=True, refusal=f"unparseable: {exc}"[:300])

        indicators = extract_indicators(document.text)
        cves = extract_cves(document.text)

        # A structured vulnerability record is worth far more than the prose
        # around it, so JSON bodies are tried against the four formats that
        # publish one. Whichever parses, parses; none of them is assumed.
        facts = _structured_facts(result.text, result.content_type)
        for cve, merged in merge_facts(facts).items():
            view = correlate([merged])
            if view is None:
                continue
            # Bound as parameters, never interpolated: every string here came
            # off a host nobody approved.
            writes.append(
                (
                    fact_params(merged, tenant_id),
                    signal_params(merged, tenant_id),
                    reference_params(merged, tenant_id),
                )
            )
            if cve not in cves:
                cves.append(cve)

        discovered: list[Candidate] = []
        discovered.extend(candidates_from_feeds(document.feed_links, from_url=result.final_url))
        discovered.extend(candidates_from_links(document.links, from_url=result.final_url, stats=stats or {}))

        return Observation(
            url=candidate.url,
            host=candidate.host,
            fetched=True,
            documents_parsed=1 if document.text.strip() else 0,
            facts_found=len(writes) - facts_before,
            indicators_found=len(indicators),
            new_cves=cves,
            discovered=discovered,
        )

    return await run_pass(
        seeds=seeds,
        act=act,
        stats=stats or {},
        budget=budget,
        already_seen=already_seen,
    )


def _structured_facts(body: str, content_type: str) -> list[VulnerabilityFact]:
    """Vulnerability records from a JSON body, or an empty list.

    Four publishers describe the same vulnerability four ways and the union
    beats any one, so each is tried rather than the content type being
    trusted to say which it is. A body that is none of them yields nothing,
    which is not an error -- most pages are prose.
    """
    if "json" not in (content_type or "").lower():
        return []
    try:
        payload = json.loads(body)
    except ValueError:
        return []
    if not isinstance(payload, dict):
        return []

    facts: list[VulnerabilityFact] = []
    if "vulnerabilities" in payload and isinstance(payload.get("vulnerabilities"), list):
        facts.extend(parse_nvd(payload))
        if not facts:
            facts.extend(parse_csaf(payload))
    if payload.get("ghsa_id"):
        advisory = parse_github_advisory(payload)
        if advisory is not None:
            facts.append(advisory)
    if payload.get("id") and ("affected" in payload or "aliases" in payload):
        osv = parse_osv(payload)
        if osv is not None:
            facts.append(osv)
    return facts


async def handle_intel_crawl(*, fetcher: IntelFetcher, seeds: list[Candidate]) -> None:
    """One scheduled pass, shaped like the other feed handlers.

    Takes no pipeline: this pass reads and extracts, and persistence is the
    caller's to arrange once a deployment has somewhere to put it. Said
    plainly rather than left implicit, because a handler that silently
    discards what it found would be the same defect in a new place.
    """
    if not seeds:
        logger.info("crawl.no_seeds", detail="no unread references; nothing to walk this cycle")
        return

    result = await run_crawl_pass(seeds=seeds, fetcher=fetcher)
    logger.info(
        "crawl.pass_complete",
        stop_reason=result.stop_reason.value,
        detail=result.stop_detail,
        fetches=result.fetches,
        documents=result.documents_parsed,
        indicators=result.indicators_found,
        new_cves=len(result.new_cves),
        hosts=len(result.hosts_touched),
    )


__all__ = ["PersistResult", "handle_intel_crawl", "run_crawl_pass"]
