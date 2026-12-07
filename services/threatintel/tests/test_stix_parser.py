"""A TAXII indicator whose pattern holds more than one comparison inside the
brackets must yield one IOC per comparison, not be dropped whole."""

from __future__ import annotations

from typing import Any

from app.parsers.stix import StixParser


def _iocs(pattern: str) -> list[tuple[str, str]]:
    obj: dict[str, Any] = {"type": "indicator", "id": "indicator--1", "pattern": pattern}
    return [(i["type"], i["value"]) for i in StixParser([obj]).extract_iocs()]


def test_single_comparison() -> None:
    assert _iocs("[ipv4-addr:value = '198.51.100.7']") == [("ipv4-addr", "198.51.100.7")]


def test_or_inside_one_bracket() -> None:
    assert _iocs("[ipv4-addr:value = '198.51.100.7' OR ipv4-addr:value = '203.0.113.9']") == [
        ("ipv4-addr", "198.51.100.7"),
        ("ipv4-addr", "203.0.113.9"),
    ]


def test_and_inside_one_bracket_keeps_the_hash() -> None:
    sha = "a" * 64
    assert ("file-hash:SHA-256", sha) in _iocs(f"[file:hashes.'SHA-256' = '{sha}' AND file:name = 'x.exe']")


def test_separate_brackets() -> None:
    assert _iocs("[domain-name:value = 'bad.test'] OR [url:value = 'http://bad.test/a?b=c']") == [
        ("domain-name", "bad.test"),
        ("url", "http://bad.test/a?b=c"),
    ]


def test_no_spaces_around_equals() -> None:
    assert _iocs("[ipv4-addr:value='198.51.100.7']") == [("ipv4-addr", "198.51.100.7")]


def test_parenthesized_comparisons() -> None:
    pattern = "[(ipv4-addr:value = '192.0.2.1' OR ipv4-addr:value = '198.51.100.7') OR ipv4-addr:value = '203.0.113.9']"
    assert _iocs(pattern) == [
        ("ipv4-addr", "192.0.2.1"),
        ("ipv4-addr", "198.51.100.7"),
        ("ipv4-addr", "203.0.113.9"),
    ]


def test_nested_parentheses() -> None:
    pattern = "[((domain-name:value = 'bad.test' OR url:value = 'http://bad.test/a') AND ipv4-addr:value = '192.0.2.5')]"
    assert _iocs(pattern) == [
        ("domain-name", "bad.test"),
        ("url", "http://bad.test/a"),
        ("ipv4-addr", "192.0.2.5"),
    ]


def test_group_opened_after_and() -> None:
    sha = "b" * 64
    pattern = f"[ipv4-addr:value = '192.0.2.1' AND (domain-name:value = 'bad.test' OR file:hashes.'SHA-256' = '{sha}')]"
    assert _iocs(pattern) == [
        ("ipv4-addr", "192.0.2.1"),
        ("domain-name", "bad.test"),
        ("file-hash:SHA-256", sha),
    ]
