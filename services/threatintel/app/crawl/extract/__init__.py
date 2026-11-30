"""Deterministic extraction from fetched documents.

Nothing in this package calls a model. That is the security boundary the
crawler is built around: pages fetched from hosts nobody approved -- exploit
write-ups and proof-of-concept repositories among them -- are parsed by code,
and only already-structured fields are handed to a model to correlate.
"""

from app.crawl.extract.documents import (
    FeedEntry,
    MalformedDocument,
    ParsedDocument,
    UnsafeDocument,
    guard_xml,
    parse_feed,
    parse_html,
    to_text,
)
from app.crawl.extract.indicators import Indicator, extract_cves, extract_indicators, refang
from app.crawl.extract.vulns import (
    ExploitSignal,
    Reference,
    VulnerabilityFact,
    merge_facts,
    parse_csaf,
    parse_epss,
    parse_github_advisory,
    parse_nvd,
    parse_osv,
)

__all__ = [
    "ExploitSignal",
    "FeedEntry",
    "Indicator",
    "MalformedDocument",
    "ParsedDocument",
    "Reference",
    "UnsafeDocument",
    "VulnerabilityFact",
    "extract_cves",
    "extract_indicators",
    "guard_xml",
    "merge_facts",
    "parse_csaf",
    "parse_epss",
    "parse_feed",
    "parse_github_advisory",
    "parse_html",
    "parse_nvd",
    "parse_osv",
    "refang",
    "to_text",
]
