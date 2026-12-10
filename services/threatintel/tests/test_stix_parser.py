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


_TLP_RED = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"


def _tlp(objects: list[dict[str, Any]]) -> list[str]:
    return [i["tlp"] for i in StixParser(objects).extract_iocs()]


def test_tlp_red_spec_marking_id() -> None:
    indicator = {
        "type": "indicator",
        "id": "indicator--1",
        "pattern": "[ipv4-addr:value = '198.51.100.7']",
        "object_marking_refs": [_TLP_RED],
    }
    observable = {"type": "domain-name", "id": "domain-name--1", "value": "bad.test", "object_marking_refs": [_TLP_RED]}
    assert _tlp([indicator, observable]) == ["red", "red"]


def test_tlp_from_marking_definition_in_bundle() -> None:
    marking: dict[str, Any] = {
        "type": "marking-definition",
        "id": "marking-definition--00000000-0000-4000-8000-000000000001",
        "definition_type": "tlp",
        "definition": {"tlp": "amber"},
    }
    indicator = {
        "type": "indicator",
        "id": "indicator--1",
        "pattern": "[ipv4-addr:value = '198.51.100.7']",
        "object_marking_refs": [marking["id"]],
    }
    assert _tlp([marking, indicator]) == ["amber"]


def test_unmarked_object_stays_white() -> None:
    assert _tlp([{"type": "indicator", "id": "indicator--1", "pattern": "[ipv4-addr:value = '198.51.100.7']"}]) == ["white"]
