"""A severity question must compile to a numeric lake predicate, not crash.

`event.severity` maps to the numeric `severity_id` column in the lake
compiler. A severity filter carrying the word "critical" made `compile_hunt`
raise `HuntCompileError: severity_id needs a number`; a filter that parses no
severity at all returns every event. Both are pinned through the real compile
path the Explore surface uses.
"""

from __future__ import annotations

from app._vendor.nl_query.translator import NLQuery, parse_intents
from app.services.lake_hunt import compile_hunt

_TENANT = "00000000-0000-0000-0000-000000000001"


def test_critical_events_compiles_to_numeric_severity() -> None:
    intents = parse_intents(NLQuery(question="Show critical events in the last 24 hours"))
    compiled = compile_hunt(intents, tenant_id=_TENANT, hours=24)
    assert "severity_id =" in compiled.sql, compiled.sql
    assert 5 in compiled.params.values(), compiled.params


def test_severity_is_critical_no_longer_crashes_compile() -> None:
    intents = parse_intents(NLQuery(question="severity is critical"))
    # Must not raise HuntCompileError("severity_id needs a number").
    compiled = compile_hunt(intents, tenant_id=_TENANT, hours=24)
    assert "severity_id =" in compiled.sql, compiled.sql
    assert 5 in compiled.params.values(), compiled.params
