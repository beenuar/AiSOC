"""Explore's own example questions must translate to the IR they imply.

The Data Explorer ships three example prompts (``EXAMPLE_QUESTIONS`` in
``apps/web/src/components/explore/ExploreView.tsx``). Two of the three produced
the wrong intermediate representation, silently:

* ``Count events by connector type today`` dropped its GROUP BY for two
  independent reasons — ``today`` was not a recognised clause boundary (so the
  field capture dragged it in and failed to resolve), and ``connector type``
  had no field alias at all.
* ``Which users triggered the most alerts this week`` was not parsed as a
  top-N question, so it produced no grouping and no aggregation.

These tests pin the behaviour the UI already promises. They exercise the real
deterministic path (``parse_intents`` / ``translate`` / ``_extract_time_range``),
no mocks.
"""

from __future__ import annotations

import pytest
from app.nl_query.translator import (
    NLQuery,
    _extract_time_range,
    parse_intents,
    translate,
)

# --------------------------------------------------------------------------
# Bug 1 — a trailing relative-time adverb must not drop the GROUP BY
# --------------------------------------------------------------------------


@pytest.mark.parametrize("adverb", ["today", "yesterday", "this week", "this month", "this year"])
def test_relative_time_adverb_preserves_group_by(adverb: str) -> None:
    intents = parse_intents(NLQuery(question=f"count events by user {adverb}"))
    assert intents.group_by == ["user.name"], f"group_by dropped when field is followed by {adverb!r}"


def test_supported_window_still_groups() -> None:
    # Control: the already-supported vocabulary must keep working.
    intents = parse_intents(NLQuery(question="count events by user last 24 hours"))
    assert intents.group_by == ["user.name"]


def test_numeric_aggregation_survives_trailing_adverb() -> None:
    intents = parse_intents(NLQuery(question="average bytes by user today"))
    assert intents.group_by == ["user.name"]
    assert any(agg[0] == "AVG" for agg in intents.aggregations), intents.aggregations


# --------------------------------------------------------------------------
# Bug 1b — relative-time adverbs map to a lookback window
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "phrase,hours",
    [("this week", 168), ("this month", 720), ("this year", 8760), ("today", 24)],
)
def test_relative_time_window(phrase: str, hours: int) -> None:
    assert _extract_time_range(f"count events {phrase}", default_hours=24) == hours


# --------------------------------------------------------------------------
# Bug 2 — "connector type" resolves and groups (UI example #2, end to end)
# --------------------------------------------------------------------------


def test_connector_type_example_groups_and_counts() -> None:
    intents = parse_intents(NLQuery(question="Count events by connector type today"))
    assert intents.group_by == ["event.provider"]
    assert any(agg[0] == "COUNT" for agg in intents.aggregations), intents.aggregations


def test_bare_connector_resolves() -> None:
    intents = parse_intents(NLQuery(question="count events by connector last 24 hours"))
    assert intents.group_by == ["event.provider"]


# --------------------------------------------------------------------------
# Bug 3 — "which X ... the most" is a top-N question (UI example #3)
# --------------------------------------------------------------------------


def test_which_most_is_top_n_by_count() -> None:
    intents = parse_intents(NLQuery(question="Which users triggered the most alerts this week"))
    assert intents.group_by == ["user.name"]
    assert any(agg[0] == "COUNT" for agg in intents.aggregations), intents.aggregations
    assert intents.sort_by == ("event_count", "DESC")
    assert intents.limit == 10


def test_which_most_example_applies_the_window_end_to_end() -> None:
    translated = translate("Which users triggered the most alerts this week")
    assert "168h" in translated.esql, translated.esql
