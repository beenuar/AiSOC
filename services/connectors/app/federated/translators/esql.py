"""Translate ``UnifiedQuery`` → Elastic ES|QL.

ES|QL is Elastic's piped query language; the shape we emit:

    FROM <index>
    | WHERE @timestamp > NOW() - <Ns>
    | WHERE <free_text predicate>
    | WHERE <indicator>
    ...
    | LIMIT <limit>

Indices are chosen by the caller from ``connector_config`` — typically
``logs-*`` for Beats-shipped data or ``security-*`` for Elastic SIEM.
"""

from __future__ import annotations

from typing import Any

from app.federated.query import Indicator, QueryError, UnifiedQuery


def _esql_quote(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    text = str(value)
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _esql_like_pattern(value: Any, *, leading: bool, trailing: bool) -> str:
    """A quoted LIKE pattern that matches ``value`` literally.

    Two layers deliberately compose here. ES|QL's LIKE wildcards are ``*``
    and ``?`` — not SQL's ``%``, which is an ordinary character, so the
    ``"%…%"`` these branches used to emit matched a literal percent sign and
    the free-text search returned zero rows on a real cluster (issue #2311).
    The value's own ``*``/``?``/``\\`` are backslash-escaped for the wildcard
    engine, the wrapping wildcards are added unescaped, and ``_esql_quote``
    then escapes the result for the string literal — which is also what keeps
    a double quote in the value inside the string instead of ending it.
    """
    body = str(value).replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
    pattern = ("*" if leading else "") + body + ("*" if trailing else "")
    return _esql_quote(pattern)


def _indicator_to_esql(indicator: Indicator) -> str:
    field_token = indicator.field
    op = indicator.operator
    value = indicator.value

    if op == "eq":
        return f"{field_token} == {_esql_quote(value)}"
    if op == "ne":
        return f"{field_token} != {_esql_quote(value)}"
    # ES|QL has no native CONTAINS; LIKE with *...* is the port. The pattern
    # builder escapes the value for both the wildcard engine and the string
    # literal — these used to emit SQL's %, which ES|QL treats as an ordinary
    # character, so a contains() matched nothing but a literal percent sign.
    if op == "contains":
        return f"{field_token} LIKE {_esql_like_pattern(value, leading=True, trailing=True)}"
    if op == "starts_with":
        return f"{field_token} LIKE {_esql_like_pattern(value, leading=False, trailing=True)}"
    if op == "ends_with":
        return f"{field_token} LIKE {_esql_like_pattern(value, leading=True, trailing=False)}"
    if op == "gt":
        return f"{field_token} > {_esql_quote(value)}"
    if op == "gte":
        return f"{field_token} >= {_esql_quote(value)}"
    if op == "lt":
        return f"{field_token} < {_esql_quote(value)}"
    if op == "lte":
        return f"{field_token} <= {_esql_quote(value)}"
    if op == "in":
        joined = ", ".join(_esql_quote(v) for v in value)
        return f"{field_token} IN ({joined})"
    raise QueryError(f"unsupported operator for ES|QL: {op}")


def to_esql(query: UnifiedQuery, *, index: str = "logs-*") -> str:
    """Render a ``UnifiedQuery`` as an ES|QL pipeline."""
    lines: list[str] = [
        f"FROM {index}",
        f"| WHERE @timestamp > NOW() - {query.since_seconds} seconds",
    ]
    if query.free_text:
        # Through the same pattern builder as every indicator value: the text
        # used to be spliced raw — the one unquoted value in the four dialect
        # translators — so a double quote in `free_text` ended the string
        # literal and everything after it ran as caller-chosen ES|QL stages on
        # the customer's cluster (issue #2311, CWE-943).
        lines.append(f"| WHERE message LIKE {_esql_like_pattern(query.free_text, leading=True, trailing=True)}")
    for indicator in query.indicators:
        lines.append(f"| WHERE {_indicator_to_esql(indicator)}")
    lines.append(f"| LIMIT {query.limit}")
    return "\n".join(lines)
