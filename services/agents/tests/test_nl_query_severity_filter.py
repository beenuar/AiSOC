"""Severity-level words must become a severity filter, as a number.

The translator parsed no severity level at all: "critical events", "high
severity events", "severity critical" each yielded an empty filter, so the
query returned every event in the window rather than only the critical ones.
The one phrasing that did parse — "severity is critical", via the generic
`field is value` path — emitted the *string* "critical" against
`event.severity`, which the lake compiler maps to the numeric `severity_id`
column and rejects with `severity_id needs a number`.

Both are pinned here. `event.severity` is numeric on the OCSF ladder
(info=1, low=2, medium=3, high=4, critical=5; Fatal=6 collapses onto the
critical tier) — see `services/fusion/app/services/promoter.py` — so a
severity filter must carry the id, not the word.
"""

from __future__ import annotations

import pytest
from app.nl_query.translator import NLQuery, parse_intents, translate


def _severity_filters(question: str) -> list[tuple[str, str, str]]:
    return [f for f in parse_intents(NLQuery(question=question)).filters if f[0] == "event.severity"]


@pytest.mark.parametrize(
    "question,expected_id",
    [
        ("Show critical events in the last 24 hours", "5"),
        ("show me critical alerts", "5"),
        ("high severity events", "4"),
        ("medium alerts", "3"),
        ("low severity events", "2"),
        ("informational events", "1"),
        ("info events", "1"),
        # The phrasing that used to emit a crashing string must now be numeric.
        ("severity is critical", "5"),
        ("events with severity critical", "5"),
    ],
)
def test_severity_word_becomes_numeric_filter(question: str, expected_id: str) -> None:
    assert _severity_filters(question) == [("event.severity", "==", expected_id)], question


@pytest.mark.parametrize(
    "question",
    [
        "highest event count by host",  # "highest" is a sort hint, not "high"
        "show 100 events by user",
        "count events by connector",
        # Negated phrasing must not match the level it negates.
        "non-critical events",
        "not critical events",
    ],
)
def test_no_false_positive_severity_filter(question: str) -> None:
    assert _severity_filters(question) == [], question


def test_severity_filter_renders_as_a_number_end_to_end() -> None:
    translated = translate("Show critical events in the last 24 hours")
    assert "event.severity == 5" in translated.esql, translated.esql
    assert 'event.severity == "5"' not in translated.esql, translated.esql
