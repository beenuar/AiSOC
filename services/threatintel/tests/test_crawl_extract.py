"""Extraction is the security boundary, so it is tested like one.

The crawler reads documents from hosts nobody approved. Two things therefore
have to hold, and both are asserted here rather than argued:

* **XML cannot be weaponised.** Real billion-laughs and external-entity
  payloads are fed to the parser and must be refused before parsing starts.
* **Nothing is inferred.** A field a document does not carry stays ``None``.
  An EPSS of 0.0 is a real and common value, so a malformed row must be
  skipped rather than coerced -- otherwise the product publishes a
  measurement nobody made.
"""

from __future__ import annotations

import json

import pytest
from app.crawl.extract import (
    MalformedDocument,
    UnsafeDocument,
    extract_cves,
    extract_indicators,
    guard_xml,
    merge_facts,
    parse_csaf,
    parse_epss,
    parse_feed,
    parse_github_advisory,
    parse_html,
    parse_nvd,
    parse_osv,
    refang,
    to_text,
)

# ── XML hardening: the attack class, refused rather than mitigated ──────────

BILLION_LAUGHS = """<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
]>
<rss><channel><item><title>&lol3;</title></item></channel></rss>"""

XXE_FILE_READ = """<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<rss><channel><item><title>&xxe;</title></item></channel></rss>"""

XXE_EXTERNAL_DTD = """<?xml version="1.0"?>
<!DOCTYPE foo SYSTEM "http://169.254.169.254/evil.dtd">
<rss><channel><item><title>hi</title></item></channel></rss>"""


@pytest.mark.parametrize(
    ("name", "payload"),
    [
        ("billion laughs", BILLION_LAUGHS),
        ("external entity file read", XXE_FILE_READ),
        ("external DTD pointing at cloud metadata", XXE_EXTERNAL_DTD),
    ],
)
def test_a_document_declaring_entities_is_refused_before_parsing(name: str, payload: str) -> None:
    with pytest.raises(UnsafeDocument) as caught:
        parse_feed(payload)
    assert "DOCTYPE" in str(caught.value) or "ENTITY" in str(caught.value), name


def test_the_guard_reads_bytes_and_str_alike() -> None:
    for payload in (BILLION_LAUGHS, BILLION_LAUGHS.encode()):
        with pytest.raises(UnsafeDocument):
            guard_xml(payload)


def test_an_ordinary_feed_is_not_refused_the_positive_control() -> None:
    """Without this, a guard that refuses all XML would pass the three above."""
    entries = parse_feed(
        """<?xml version="1.0"?>
        <rss version="2.0"><channel>
          <item>
            <title>Advisory for CVE-2026-1111</title>
            <link>https://vendor.invalid/advisories/1</link>
            <description>A flaw affecting 198.51.100.7</description>
            <pubDate>Mon, 01 Jun 2026 00:00:00 GMT</pubDate>
          </item>
        </channel></rss>"""
    )
    assert len(entries) == 1
    assert entries[0].title == "Advisory for CVE-2026-1111"
    assert entries[0].link == "https://vendor.invalid/advisories/1"
    assert entries[0].published.startswith("Mon, 01 Jun 2026")


def test_an_atom_feed_reads_its_link_from_the_href() -> None:
    """RSS puts the URL in the element text, Atom in an attribute."""
    entries = parse_feed(
        """<?xml version="1.0"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
            <title>CVE-2026-2222 in ExampleOS</title>
            <link rel="alternate" href="https://vendor.invalid/a/2"/>
            <summary>Remote code execution</summary>
            <updated>2026-06-01T00:00:00Z</updated>
          </entry>
        </feed>"""
    )
    assert entries[0].link == "https://vendor.invalid/a/2"
    assert "CVE-2026-2222" in entries[0].text()


def test_malformed_xml_is_a_parse_error_not_a_refusal() -> None:
    """A broken publisher and a hostile one must be distinguishable."""
    with pytest.raises(MalformedDocument) as caught:
        parse_feed("<rss><channel><item>unclosed")
    assert not isinstance(caught.value, UnsafeDocument)


# ── HTML ────────────────────────────────────────────────────────────────────

HTML_PAGE = """<html><head>
  <title>Security Advisory</title>
  <link rel="alternate" type="application/rss+xml" href="/feed.xml">
  <style>.x { color: #aabbcc; }</style>
  <script>var ioc = "evil.invalid"; var h = "d41d8cd98f00b204e9800998ecf8427e";</script>
</head><body>
  <h1>CVE-2026-3333</h1>
  <p>Contacted 93.184.216.34 and dropped a4b5c6d7e8f901234567890123456789abcdef01234567890abcdef012345678.</p>
  <ul><li>bad-domain.invalid</li><li>other-host.invalid</li></ul>
  <a href="/advisories/related">Related</a>
  <a href="https://nvd.nist.gov/vuln/detail/CVE-2026-3333">NVD</a>
</body></html>"""


def test_script_and_style_content_never_becomes_prose() -> None:
    """Minified JavaScript would otherwise fill the indicator list with noise."""
    parsed = parse_html(HTML_PAGE, base_url="https://vendor.invalid/a/1")
    assert "evil.invalid" not in parsed.text
    assert "d41d8cd98f00b204e9800998ecf8427e" not in parsed.text
    assert "aabbcc" not in parsed.text
    assert "CVE-2026-3333" in parsed.text


def test_links_are_resolved_against_the_page() -> None:
    parsed = parse_html(HTML_PAGE, base_url="https://vendor.invalid/a/1")
    assert "https://vendor.invalid/advisories/related" in parsed.links
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-3333" in parsed.links


def test_an_advertised_feed_is_found_which_is_how_discovery_needs_no_config() -> None:
    parsed = parse_html(HTML_PAGE, base_url="https://vendor.invalid/a/1")
    assert parsed.feed_links == ["https://vendor.invalid/feed.xml"]


def test_block_elements_separate_lines_so_list_items_do_not_merge() -> None:
    parsed = parse_html(HTML_PAGE, base_url="https://vendor.invalid/a/1")
    assert "bad-domain.invalidother-host.invalid" not in parsed.text


def test_to_text_falls_back_to_plain_for_a_mislabelled_body() -> None:
    """A mislabelled advisory should still have its CVEs read."""
    parsed = to_text("see CVE-2026-4444", "application/octet-stream")
    assert extract_cves(parsed.text) == ["CVE-2026-4444"]


# ── indicators ──────────────────────────────────────────────────────────────


def test_defanged_indicators_are_refanged_and_keep_their_literal() -> None:
    text = "Beacon to 93.184.216[.]34 over hxxps://bad-host[.]fixture-c2.net/path"
    found = {i.type: i for i in extract_indicators(text)}

    assert found["ipv4"].value == "93.184.216.34"
    assert found["ipv4"].literal == "93.184.216[.]34", "a reviewer must see what the document said"
    assert found["url"].value.startswith("https://bad-host.fixture-c2.net/")
    # The whole defanged URL, not a window shifted by the refang. Spans are
    # found in the refanged text and refanging changes length, so a literal
    # sliced with a refanged span is truncated at one end and padded at the
    # other -- which is what this caught during development.
    assert found["url"].literal == "hxxps://bad-host[.]fixture-c2.net/path"
    assert all(i.line == 1 for i in found.values())


def test_a_literal_survives_several_defangings_on_one_line() -> None:
    """Each replacement shifts every later span, so the map has to accumulate."""
    text = "hxxp://a[.]b[.]fixture-c2[.]net/x and 93[.]184[.]216[.]34"
    found = {i.type: i for i in extract_indicators(text)}
    assert found["url"].literal == "hxxp://a[.]b[.]fixture-c2[.]net/x"
    assert found["ipv4"].literal == "93[.]184[.]216[.]34"
    assert found["ipv4"].value == "93.184.216.34"


def test_every_indicator_carries_its_line_and_context() -> None:
    text = "intro\n\nThe host bad-host.fixture-c2.net served the payload.\n"
    found = extract_indicators(text)
    assert len(found) == 1
    assert found[0].line == 3
    assert found[0].context == "The host bad-host.fixture-c2.net served the payload."


def test_a_domain_inside_a_url_is_not_reported_twice() -> None:
    found = extract_indicators("https://bad-host.fixture-c2.net/a/b")
    assert [i.type for i in found] == ["url"]


def test_private_and_documentation_addresses_are_not_indicators() -> None:
    """A write-up's own screenshots are full of these.

    The reserved TLDs are excluded for the same reason: a `.invalid` or
    `.test` name can never resolve, so it can never be an indicator. That
    is why the fixtures above use a routable-shaped name instead -- none of
    which is ever resolved, since extraction is pure string work.
    """
    text = "10.0.0.5 192.168.1.1 127.0.0.1 example.com host.invalid x.test report.pdf payload.exe"
    assert extract_indicators(text) == []


def test_names_under_a_documentation_domain_are_not_indicators() -> None:
    text = "www.example.com https://api.example.org/v1 alice@mail.example.net"
    assert extract_indicators(text) == []


def test_a_name_that_only_ends_like_a_documentation_domain_is_an_indicator() -> None:
    found = {i.type: i.value for i in extract_indicators("notexample.com")}
    assert found["domain"] == "notexample.com"


def test_a_public_address_and_a_real_domain_are_indicators_the_control() -> None:
    found = {i.type: i.value for i in extract_indicators("93.184.216.34 and bad-host.fixture-c2.net")}
    assert found["ipv4"] == "93.184.216.34"
    assert found["domain"] == "bad-host.fixture-c2.net"


def test_hash_lengths_do_not_overlap() -> None:
    sha256 = "a" * 64
    found = extract_indicators(f"hash {sha256}")
    assert [i.type for i in found] == ["sha256"]


def test_ghsa_and_attack_ids_are_extracted() -> None:
    found = {i.type: i.value for i in extract_indicators("GHSA-xxxx-yyyy-zzzz uses T1059.001")}
    assert found["attack_technique"] == "T1059.001"


def test_the_output_cap_bounds_the_list_not_the_read() -> None:
    text = "\n".join(f"host-{n}.fixture-c2.net" for n in range(50))
    assert len(extract_indicators(text, max_indicators=10)) == 10


def test_refang_is_case_insensitive_for_the_scheme() -> None:
    assert refang("hXXps://x.invalid") == "https://x.invalid"


# ── structured vulnerability records ────────────────────────────────────────

NVD = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2026-5555",
                "published": "2026-06-01T00:00:00.000",
                "lastModified": "2026-06-02T00:00:00.000",
                "descriptions": [
                    {"lang": "es", "value": "ignorado"},
                    {"lang": "en", "value": "Remote code execution in ExampleOS"},
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "baseScore": 9.8,
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                "baseSeverity": "CRITICAL",
                            }
                        }
                    ]
                },
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
                "references": [
                    {"url": "https://vendor.invalid/advisory", "source": "vendor", "tags": ["Vendor Advisory"]},
                    {"url": "https://www.exploit-db.com/exploits/12345", "source": "ex", "tags": ["Exploit"]},
                ],
                "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:o:example:exampleos:1.0:*:*:*:*:*:*:*"}]}]}],
            }
        }
    ]
}


def test_nvd_yields_score_vector_cwe_references_and_affected() -> None:
    fact = parse_nvd(NVD)[0]
    assert fact.cve == "CVE-2026-5555"
    assert fact.cvss_score == 9.8
    assert fact.severity == "critical"
    assert fact.cwe == ["CWE-78"]
    assert fact.description.startswith("Remote code execution"), "the English description is chosen"
    assert len(fact.references) == 2
    assert fact.affected == ["cpe:2.3:o:example:exampleos:1.0:*:*:*:*:*:*:*"]


def test_an_exploit_tagged_reference_becomes_a_signal_not_a_score() -> None:
    fact = parse_nvd(NVD)[0]
    assert [s.kind for s in fact.exploit_signals] == ["public_poc"]
    assert fact.exploit_signals[0].url.endswith("/12345")
    assert fact.exploit_maturity == "public_poc"


def test_a_vulnerability_with_no_exploit_evidence_reads_not_observed() -> None:
    """Not 'none': this is a statement about our reading, not about the world."""
    payload = json.loads(json.dumps(NVD))
    payload["vulnerabilities"][0]["cve"]["references"] = [
        {"url": "https://vendor.invalid/advisory", "source": "vendor", "tags": ["Vendor Advisory"]}
    ]
    fact = parse_nvd(payload)[0]
    assert fact.exploit_signals == []
    assert fact.exploit_maturity == "not_observed"


def test_osv_takes_its_cve_from_an_alias() -> None:
    fact = parse_osv(
        {
            "id": "GHSA-aaaa-bbbb-cccc",
            "aliases": ["CVE-2026-6666"],
            "summary": "Path traversal",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "examplelib"}}],
            "references": [{"type": "ADVISORY", "url": "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc"}],
        }
    )
    assert fact is not None
    assert fact.cve == "CVE-2026-6666"
    assert fact.affected == ["PyPI/examplelib"]


def test_a_record_with_no_cve_anywhere_is_skipped_not_invented() -> None:
    assert parse_osv({"id": "GHSA-aaaa-bbbb-cccc", "summary": "x"}) is None
    assert parse_github_advisory({"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": None}) is None


def test_github_advisory_carries_score_severity_and_packages() -> None:
    fact = parse_github_advisory(
        {
            "ghsa_id": "GHSA-aaaa-bbbb-cccc",
            "cve_id": "CVE-2026-7777",
            "summary": "Deserialisation flaw",
            "severity": "HIGH",
            "cvss": {"score": 8.1, "vector_string": "CVSS:3.1/AV:N"},
            "cwes": [{"cwe_id": "CWE-502"}],
            "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "examplepkg"}}],
            "references": ["https://vendor.invalid/x"],
        }
    )
    assert fact is not None
    assert fact.cvss_score == 8.1
    assert fact.severity == "high"
    assert fact.affected == ["npm/examplepkg"]
    assert any(r.url.endswith("/advisories/GHSA-aaaa-bbbb-cccc") for r in fact.references)


def test_csaf_can_describe_several_cves_and_reads_exploitation_from_threats() -> None:
    facts = parse_csaf(
        {
            "document": {"publisher": {"name": "ExampleVendor"}, "title": "June bundle"},
            "vulnerabilities": [
                {
                    "cve": "CVE-2026-8888",
                    "title": "Flaw A",
                    "notes": [{"category": "description", "text": "Details of A"}],
                    "scores": [{"cvss_v3": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N", "baseSeverity": "HIGH"}}],
                    "threats": [{"details": "Known exploitation observed", "date": "2026-06-05"}],
                    "product_status": {"known_affected": ["ExampleOS 1.0"]},
                },
                {"cve": "CVE-2026-9999", "notes": [], "scores": []},
            ],
        }
    )
    assert [f.cve for f in facts] == ["CVE-2026-8888", "CVE-2026-9999"]
    assert facts[0].cvss_score == 7.5
    assert facts[0].exploit_maturity == "exploited_in_wild"
    assert facts[0].source == "csaf:ExampleVendor"
    assert facts[1].cvss_score is None, "a field the document omits must stay None"


# ── EPSS ────────────────────────────────────────────────────────────────────


def test_epss_skips_the_comment_line_and_parses_scores() -> None:
    parsed = parse_epss(
        "#model_version:v2026.01.01,score_date:2026-06-01\n"
        "cve,epss,percentile\n"
        "CVE-2026-1111,0.97012,0.99954\n"
        "CVE-2026-2222,0.00042,0.10000\n"
    )
    assert parsed["CVE-2026-1111"] == (0.97012, 0.99954)
    assert parsed["CVE-2026-2222"][0] == 0.00042


def test_a_malformed_epss_row_is_skipped_not_defaulted_to_zero() -> None:
    """0.0 is a real EPSS value, so coercing a bad row invents a measurement."""
    parsed = parse_epss("cve,epss,percentile\nCVE-2026-3333,notanumber,0.5\nCVE-2026-4444,0.5,0.6\n")
    assert "CVE-2026-3333" not in parsed
    assert parsed["CVE-2026-4444"] == (0.5, 0.6)


def test_an_out_of_range_epss_is_refused() -> None:
    assert parse_epss("cve,epss,percentile\nCVE-2026-5555,7.4,0.5\n") == {}


# ── merging, which is the point of reading four formats ─────────────────────


def test_merging_unions_references_and_fills_gaps_without_overwriting() -> None:
    nvd = parse_nvd(NVD)[0]
    github = parse_github_advisory(
        {
            "ghsa_id": "GHSA-dddd-eeee-ffff",
            "cve_id": "CVE-2026-5555",
            "summary": "A title NVD did not carry",
            "severity": "CRITICAL",
            "cvss": {"score": 5.0},
            "references": ["https://github.com/advisories/GHSA-dddd-eeee-ffff"],
        }
    )
    assert github is not None
    merged = merge_facts([nvd, github])["CVE-2026-5555"]

    assert merged.cvss_score == 9.8, "the first, more authoritative score is kept"
    assert merged.title == "A title NVD did not carry", "a gap is filled from the later record"
    urls = {r.url for r in merged.references}
    assert "https://vendor.invalid/advisory" in urls
    assert "https://github.com/advisories/GHSA-dddd-eeee-ffff" in urls
