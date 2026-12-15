"""Negated Sigma filters compile to an exact complement and keep Sigma's reading of absence.

``selection and not filter`` is true in Sigma when the filter's field is
missing: a filter that cannot be evaluated excludes nothing. The matcher's
older negations return False on a missing field, so 496 imported rules with
a negated equality, prefix or suffix filter were refused. These tests drive
the real compiler output through the real matcher.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from app.services.detection_matcher import matches

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))

from sigma_compiler import compile_rule  # noqa: E402

RULE = {
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {
        "selection": {"Image|endswith": "\\rundll32.exe"},
        "filter": {"ParentImage|startswith": "C:\\Windows\\System32\\"},
        "condition": "selection and not filter",
    },
}


@pytest.fixture(scope="module")
def match_when() -> dict:
    return compile_rule(RULE).match_when


def test_the_filter_compiles_to_the_complement_operator(match_when: dict) -> None:
    assert "ParentImage_not_pattern_match_any" in str(match_when)


@pytest.mark.parametrize(
    ("event", "fires"),
    [
        ({"Image": "C:\\Temp\\RUNDLL32.EXE", "ParentImage": "C:\\Users\\a\\evil.exe"}, True),
        # Sigma: a filter on a field the event lacks excludes nothing.
        ({"Image": "C:\\Temp\\rundll32.exe"}, True),
        # The filter applies, case-insensitively, as Sigma compares.
        ({"Image": "C:\\Temp\\rundll32.exe", "ParentImage": "c:\\windows\\system32\\svchost.exe"}, False),
        # The selection still has to hold.
        ({"Image": "C:\\Temp\\notepad.exe", "ParentImage": "C:\\Users\\a\\evil.exe"}, False),
    ],
)
def test_the_compiled_rule_matches_as_sigma_reads_it(match_when: dict, event: dict, fires: bool) -> None:
    assert matches(match_when, event) is fires


@pytest.mark.parametrize(
    ("event", "expected"),
    [
        ({}, True),
        ({"f": None}, True),
        ({"f": "ALPHA"}, False),
        ({"f": "beta"}, True),
    ],
)
def test_the_operator_is_the_exact_complement_of_pattern_match_any(event: dict, expected: bool) -> None:
    assert matches({"f_not_pattern_match_any": ["^alpha$"]}, event) is expected
    assert matches({"f_pattern_match_any": ["^alpha$"]}, event) is (not expected)


def test_a_rule_that_is_only_a_negation_would_fire_on_an_empty_event() -> None:
    """Why the compiler's empty-event proof matters for this operator."""
    only_negation = {"Image_not_pattern_match_any": ["^x$"]}
    assert matches(only_negation, {}) is True
