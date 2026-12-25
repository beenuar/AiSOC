"""Translate ``UnifiedQuery`` -> SQL for a data lake queried in place.

Four engines, one shape:

    SELECT * FROM <table>
    WHERE <time column> >= <now minus the window>
      AND <free-text predicate on the text column>
      AND <indicator> ...
    LIMIT <limit>

Dialects differ only where they must:

* **Relative time.** ``DATEADD`` (Snowflake), ``INTERVAL n SECONDS``
  (Databricks SQL), ``TIMESTAMP_SUB`` (BigQuery), ``INTERVAL 'n' SECOND``
  (Athena / Trino, which is how Amazon Security Lake is queried).
* **Case-insensitive substring.** ``ILIKE`` where the engine has it
  (Snowflake, Databricks); ``LOWER(col) LIKE`` with a lower-cased pattern
  elsewhere.
* **LIKE escaping.** A ``contains`` value is matched literally: ``%``, ``_``
  and the escape character in the value are escaped. Snowflake, Databricks
  and Trino take an explicit ``ESCAPE '\\'``; BigQuery treats backslash as
  the escape in LIKE and has no ESCAPE clause.

String values are single-quoted with embedded quotes doubled (and, for
BigQuery, whose string literals also read backslash escapes, backslashes
doubled first). Field names are interpolated as identifiers: ``UnifiedQuery``
has already refused anything that is not one, and a dotted name reads a
nested column (an OCSF struct such as ``src_endpoint.ip``) in Athena,
Databricks and BigQuery. Snowflake reads nested VARIANT data with ``:``, so a
dotted field there must be a real column path; that is the operator's table
to describe, through the table and column settings.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from app.federated.query import Indicator, QueryError, UnifiedQuery

Dialect = Literal["snowflake", "databricks", "bigquery", "athena"]
DIALECTS: tuple[Dialect, ...] = ("snowflake", "databricks", "bigquery", "athena")

#: A table reference: up to three dot-separated identifiers, each optionally
#: backtick- or double-quoted. Anything else is refused rather than escaped.
_TABLE = re.compile(r'^(?:[A-Za-z_][A-Za-z0-9_$-]*|`[^`]+`|"[^"]+")(?:\.(?:[A-Za-z_][A-Za-z0-9_$-]*|`[^`]+`|"[^"]+")){0,2}$')
_COLUMN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,199}$")


def _quote(value: Any, dialect: Dialect) -> str:
    """A string literal the engine reads back as exactly ``value``.

    Snowflake, Databricks SQL and BigQuery process backslash escapes inside
    string literals, so a backslash is doubled and a quote is written ``\\'``
    (Databricks and BigQuery do not read ``''`` as a quote: Databricks would
    concatenate two literals). Athena (Trino) has no backslash escapes and
    reads ``''`` as a quote.
    """
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int | float):
        return str(value)
    text = str(value)
    if dialect == "athena":
        return "'" + text.replace("'", "''") + "'"
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _like_body(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _like(column: str, pattern: str, dialect: Dialect) -> str:
    """Case-insensitive LIKE of a pattern whose wildcards in the value are escaped."""
    if dialect in ("snowflake", "databricks"):
        # The literal '\\\\' is one backslash once the engine has read it.
        return f"{column} ILIKE {_quote(pattern, dialect)} ESCAPE '\\\\'"
    lowered = _quote(pattern.lower(), dialect)
    if dialect == "bigquery":
        # BigQuery's LIKE escapes with backslash and takes no ESCAPE clause.
        return f"LOWER(CAST({column} AS STRING)) LIKE {lowered}"
    return f"LOWER(CAST({column} AS VARCHAR)) LIKE {lowered} ESCAPE '\\'"


def _indicator(indicator: Indicator, dialect: Dialect) -> str:
    field, op, value = indicator.field, indicator.operator, indicator.value
    if op == "eq":
        return f"{field} = {_quote(value, dialect)}"
    if op == "ne":
        return f"{field} <> {_quote(value, dialect)}"
    if op == "contains":
        return _like(field, f"%{_like_body(value)}%", dialect)
    if op == "starts_with":
        return _like(field, f"{_like_body(value)}%", dialect)
    if op == "ends_with":
        return _like(field, f"%{_like_body(value)}", dialect)
    if op in ("gt", "gte", "lt", "lte"):
        sign = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[op]
        return f"{field} {sign} {_quote(value, dialect)}"
    if op == "in":
        return f"{field} IN ({', '.join(_quote(v, dialect) for v in value)})"
    raise QueryError(f"unsupported operator for lake SQL: {op}")


def _since(column: str, seconds: int, dialect: Dialect) -> str:
    if dialect == "snowflake":
        return f"{column} >= DATEADD(second, -{seconds}, CURRENT_TIMESTAMP())"
    if dialect == "databricks":
        return f"{column} >= current_timestamp() - INTERVAL {seconds} SECONDS"
    if dialect == "bigquery":
        return f"{column} >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL {seconds} SECOND)"
    return f"{column} >= current_timestamp - INTERVAL '{seconds}' SECOND"


def to_lake_sql(
    query: UnifiedQuery,
    *,
    dialect: Dialect,
    table: str,
    time_column: str = "time_dt",
    text_column: str = "raw_data",
) -> str:
    """Render a ``UnifiedQuery`` as one SELECT for ``dialect``."""
    if dialect not in DIALECTS:
        raise QueryError(f"unknown lake dialect {dialect!r}; one of {', '.join(DIALECTS)}")
    if not table or not _TABLE.match(table):
        raise QueryError(f"lake table {table!r} is not a table reference (catalog.schema.table at most)")
    for name, column in (("time column", time_column), ("text column", text_column)):
        if not _COLUMN.match(column or ""):
            raise QueryError(f"lake {name} {column!r} is not a column name")

    clauses = [_since(time_column, query.since_seconds, dialect)]
    if query.free_text:
        clauses.append(_like(text_column, f"%{_like_body(query.free_text)}%", dialect))
    clauses.extend(_indicator(i, dialect) for i in query.indicators)
    return f"SELECT * FROM {table} WHERE " + " AND ".join(clauses) + f" LIMIT {query.limit}"


__all__ = ["DIALECTS", "Dialect", "to_lake_sql"]
