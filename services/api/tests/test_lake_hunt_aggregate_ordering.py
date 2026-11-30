"""The lake compiler must not order an aggregate projection by a column that is
neither aggregated nor in the GROUP BY.

`_order_clause` already knew that "ordering an aggregate query by `event_time`
is a ClickHouse error" and guarded the *grouped* case (`GROUP BY ... ORDER BY
count()`). But the guard keyed on `group_by` alone, so a **bare aggregate** — an
aggregation with no grouping, e.g. the translator's output for "count events …"
when the group-by field did not resolve — still got the `event_time DESC`
default. ClickHouse then rejected it:

    Code: 215. DB::Exception: Column `event_time` is not under aggregate
    function and not in GROUP BY.

So every bare-aggregate natural-language query against the lake failed. These
pin the rule for the aggregate case the same way the grouped case is pinned.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.services.lake_hunt import compile_hunt

TENANT = "aaaaaaaa-0000-0000-0000-000000000001"


@dataclass
class _Intents:
    """Stands in for the translator's QueryIntents (same shape used elsewhere)."""

    filters: list[tuple[str, str, str]] = field(default_factory=list)
    group_by: list[str] = field(default_factory=list)
    aggregations: list[tuple[str, str | None, str]] = field(default_factory=list)
    sort_by: tuple[str, str] | None = None
    distinct: str | None = None
    limit: int | None = None


def test_a_bare_aggregate_is_not_ordered_by_an_ungrouped_column() -> None:
    compiled = compile_hunt(
        _Intents(aggregations=[("COUNT", None, "event_count")]),
        tenant_id=TENANT,
    )
    assert "count() AS event_count" in compiled.sql
    assert "GROUP BY" not in compiled.sql
    # The bug: `ORDER BY event_time DESC` on a bare aggregate -> ClickHouse 215.
    assert "ORDER BY event_time" not in compiled.sql


def test_a_bare_aggregate_with_a_parsed_time_sort_still_avoids_event_time() -> None:
    # Even when the parsed sort names event_time, an aggregate projection can't
    # order by it; the compiler must fall back to the aggregate.
    compiled = compile_hunt(
        _Intents(
            aggregations=[("COUNT", None, "event_count")],
            sort_by=("event_time", "DESC"),
        ),
        tenant_id=TENANT,
    )
    assert "ORDER BY event_time" not in compiled.sql


def test_a_distinct_projection_is_not_ordered_by_event_time() -> None:
    # DISTINCT <col> is likewise not a row carrying event_time.
    compiled = compile_hunt(_Intents(distinct="user_name"), tenant_id=TENANT)
    assert "DISTINCT" in compiled.sql
    assert "ORDER BY event_time" not in compiled.sql


def test_a_non_aggregate_query_still_orders_by_event_time() -> None:
    # Guard against over-correcting: the event-row projection still sorts newest-first.
    compiled = compile_hunt(_Intents(), tenant_id=TENANT)
    assert "ORDER BY event_time DESC" in compiled.sql


def test_a_grouped_aggregate_still_orders_by_the_count() -> None:
    compiled = compile_hunt(
        _Intents(group_by=["connector_type"], aggregations=[("COUNT", None, "event_count")]),
        tenant_id=TENANT,
    )
    assert "GROUP BY connector_type" in compiled.sql
    assert "ORDER BY count() DESC" in compiled.sql
