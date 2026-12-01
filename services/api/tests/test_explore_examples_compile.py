"""The Data Explorer's example prompts must compile to grouped lake SQL.

``/nl-query/execute`` (the surface behind the Explore examples) runs the
vendored translator and then compiles its IR to ClickHouse through
``compile_hunt``. The example ``Count events by connector type today`` used to
compile to a bare ``count()`` with no GROUP BY — and ``compile_hunt`` did not
even report ``connector type`` as unsupported, so the partial result looked
complete. This pins the real compile path, not just the parser.
"""

from __future__ import annotations

from app._vendor.nl_query.translator import NLQuery, parse_intents
from app.services.lake_hunt import compile_hunt

_TENANT = "00000000-0000-0000-0000-000000000001"


def test_connector_type_example_compiles_to_grouped_sql() -> None:
    intents = parse_intents(NLQuery(question="Count events by connector type today"))
    compiled = compile_hunt(intents, tenant_id=_TENANT, hours=24)
    assert "GROUP BY connector_type" in compiled.sql, compiled.sql
    assert compiled.unsupported_fields == [], compiled.unsupported_fields


def test_which_most_example_compiles_to_grouped_sql() -> None:
    intents = parse_intents(NLQuery(question="Which users triggered the most alerts this week"))
    compiled = compile_hunt(intents, tenant_id=_TENANT, hours=168)
    assert "GROUP BY user_name" in compiled.sql, compiled.sql
