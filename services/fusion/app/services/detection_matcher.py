"""Vendored ``match_when`` matcher for the live detection engine (Phase A2).

The canonical matcher lives in ``scripts/generate_detections.py`` (repo root) and
is used by CI fixture-replay. Services only ship their ``app/`` subtree, so the
fusion detection engine cannot import it at runtime. This module is a
**byte-faithful vendored copy** of that matcher's evaluation core
(``OPERATORS`` / ``_split_op`` / ``_check`` / ``_eval_clause`` / ``matches``).

``services/fusion/tests/test_detection_matcher_parity.py`` imports BOTH this
copy and the repo-root original and asserts identical verdicts over every
committed detection fixture, so the two can never silently diverge — the same
"vendored + parity-gated" convention the repo uses for the narrative builder.

Do not hand-edit the operator semantics here; change ``generate_detections.py``
and re-sync (the parity test will fail until they match).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

# (suffix, op_name, condition_token) — sorted longest-suffix-first so `_not_in`
# is not eaten by `_in`. Kept identical to scripts/generate_detections.py.
OPERATORS: list[tuple[str, str, str]] = sorted(
    [
        ("_not_pattern_match_any", "not_pattern_match_any", "NOT PATTERN_MATCH_ANY"),
        ("_pattern_match_any_cs", "pattern_match_any_cs", "PATTERN_MATCH_ANY_CS"),
        ("_pattern_match_any", "pattern_match_any", "PATTERN_MATCH_ANY"),
        ("_in_cidr_any", "in_cidr_any", "IN_CIDR_ANY"),
        ("_not_startswith_any", "not_startswith_any", "NOT STARTSWITH_ANY"),
        ("_not_endswith_any", "not_endswith_any", "NOT ENDSWITH_ANY"),
        ("_not_contains_any", "not_contains_any", "NOT CONTAINS_ANY"),
        ("_pattern_match", "pattern_match", "PATTERN_MATCH"),
        ("_not_startswith", "not_startswith", "NOT STARTSWITH"),
        ("_not_endswith", "not_endswith", "NOT ENDSWITH"),
        ("_startswith_any", "startswith_any", "STARTSWITH_ANY"),
        ("_endswith_any", "endswith_any", "ENDSWITH_ANY"),
        ("_contains_any", "contains_any", "CONTAINS_ANY"),
        ("_contains_all", "contains_all", "CONTAINS_ALL"),
        ("_startswith", "startswith", "STARTSWITH"),
        ("_match_any", "match_any", "MATCH_ANY"),
        ("_endswith", "endswith", "ENDSWITH"),
        ("_contains", "contains", "CONTAINS"),
        ("_has_any", "has_any", "HAS_ANY"),
        ("_not_in", "not_in", "NOT IN"),
        ("_match", "match", "MATCH"),
        # `neq` is used by rules in the shipped corpus and has never
        # existed here, so `approver_role_neq: "codeowner"` was read as a
        # field literally named `approver_role_neq` — which nothing
        # emits, so the rule could not fire. There is deliberately no
        # `_eq` counterpart: bare equality is already the default, and
        # adding the suffix would split any field whose name happens to
        # end in `_eq` for no gain.
        ("_neq", "neq", "!="),
        ("_gte", "gte", ">="),
        ("_lte", "lte", "<="),
        ("_in", "in", "IN"),
        ("_gt", "gt", ">"),
        ("_lt", "lt", "<"),
    ],
    key=lambda x: -len(x[0]),
)


def _split_op(key: str) -> tuple[str, str]:
    """Return (field, op_name). Plain equality / null check => op == 'eq'."""
    for suffix, op_name, _ in OPERATORS:
        if key.endswith(suffix):
            return key[: -len(suffix)], op_name
    return key, "eq"


def _to_lc_str(value: Any) -> str:
    return str(value).lower() if value is not None else ""


def _resolve(field: str, event: dict[str, Any]) -> Any:
    """The event's value for a field name, traversing a dotted path.

    A **literal key wins**, always and at every depth. Several connectors
    emit flattened keys that contain a dot (`aws.region`), and those rules
    shipped against a plain lookup — so traversal is what happens when the
    literal key is absent, never instead of it. Without that ordering this
    change would quietly alter what already-shipped rules match.

    A path that runs into a non-object, or a key that is not there, yields
    None: "this event does not carry that field" rather than an error.
    """
    if field in event:
        return event[field]
    if "." not in field:
        return None
    current: Any = event
    for part in field.split("."):
        if not isinstance(current, dict):
            return None
        if part not in current:
            return None
        current = current[part]
    return current


def _check(field: str, op: str, expected: Any, event: dict[str, Any]) -> bool:
    actual = _resolve(field, event)

    if op == "eq":
        if expected is None:
            return actual is None
        return actual == expected

    if op == "neq":
        # A missing field is not "different from X". Returning True here
        # would make every rule using neq fire on every event that lacks
        # the field, which is a detection that fires on absence of data.
        if actual is None:
            return False
        return actual != expected

    if op in {"gt", "gte", "lt", "lte"}:
        if not isinstance(actual, int | float) or isinstance(actual, bool):
            return False
        if op == "gt":
            return actual > expected
        if op == "gte":
            return actual >= expected
        if op == "lt":
            return actual < expected
        return actual <= expected

    if op == "in":
        return actual in expected if isinstance(expected, list) else False

    if op == "not_in":
        return actual not in expected if isinstance(expected, list) else False

    if op == "contains_any":
        if isinstance(actual, list):
            actual_lc = {_to_lc_str(x) for x in actual}
            return any(_to_lc_str(n) in actual_lc for n in expected)
        haystack = _to_lc_str(actual)
        return any(_to_lc_str(n) in haystack for n in expected)

    if op == "contains_all":
        if isinstance(actual, list):
            actual_lc = {_to_lc_str(x) for x in actual}
            return all(_to_lc_str(n) in actual_lc for n in expected)
        haystack = _to_lc_str(actual)
        return all(_to_lc_str(n) in haystack for n in expected)

    if op == "match_any":
        if not isinstance(expected, list):
            return False
        actual_str = "" if actual is None else str(actual)
        for pat in expected:
            pat_str = str(pat)
            if "*" in pat_str:
                regex = "^" + re.escape(pat_str).replace(r"\*", ".*") + "$"
                if re.match(regex, actual_str):
                    return True
            elif actual_str == pat_str:
                return True
        return False

    if op == "pattern_match_any":
        if not isinstance(expected, list) or actual is None:
            return False
        actual_str = str(actual)
        for pat in expected:
            try:
                if re.search(str(pat), actual_str, re.IGNORECASE):
                    return True
            except re.error:
                if str(pat).lower() in actual_str.lower():
                    return True
        return False

    # The exact complement of `pattern_match_any`, including on absence: a
    # field the event does not carry is True here because it is False there.
    # That is Sigma's `not filter` — a filter that cannot be evaluated excludes
    # nothing — and it is why this operator exists. The other negations here
    # deliberately return False on a missing field, so the Sigma compiler had
    # to refuse every negated equality, prefix and suffix filter (496 rules)
    # rather than compile one that silently narrowed. This one is only ever
    # emitted as the negated half of a filter beside a positive selection, and
    # a rule that compiled to nothing but negation would fire on an empty
    # event, which the compiler's proof step refuses.
    if op == "not_pattern_match_any":
        if not isinstance(expected, list):
            return False
        if actual is None:
            return True
        actual_str = str(actual)
        for pat in expected:
            try:
                if re.search(str(pat), actual_str, re.IGNORECASE):
                    return False
            except re.error:
                if str(pat).lower() in actual_str.lower():
                    return False
        return True

    # The case-sensitive twin of the operator above, and the only one Sigma's
    # `|re` can compile to. Upstream `|re` is case-sensitive, so folding it
    # into `pattern_match_any` would silently widen every such rule — which
    # is why 71 of them were refused rather than translated. Case here is the
    # author's stated intent about a value, not a spelling of a Windows path,
    # so it is honoured exactly. A pattern that does not compile falls back to
    # a literal substring test with its case intact, mirroring the sibling
    # rather than quietly matching nothing.
    # Sigma's `|cidr`. The networks are validated when the rule is compiled,
    # so an unparseable one never reaches here; the address is the side that
    # arrives from a real event, where it can be absent, empty, padded, an
    # `ip:port` pair or simply not an address. Every one of those is "no
    # match" rather than an error — a containment question about something
    # that is not an address has no true answer. A v4 address is never inside
    # a v6 network, which `ipaddress` enforces for us.
    if op == "in_cidr_any":
        if not isinstance(expected, list) or not isinstance(actual, str):
            return False
        try:
            addr = ipaddress.ip_address(actual.strip())
        except ValueError:
            return False
        for net in expected:
            try:
                if addr in ipaddress.ip_network(str(net), strict=False):
                    return True
            except ValueError:
                continue
        return False

    if op == "pattern_match_any_cs":
        if not isinstance(expected, list) or actual is None:
            return False
        actual_str = str(actual)
        for pat in expected:
            try:
                if re.search(str(pat), actual_str):
                    return True
            except re.error:
                if str(pat) in actual_str:
                    return True
        return False

    # Prefix/suffix/substring operators fold case. The namespaces they are
    # used on — Windows paths and process names, DNS labels, registry keys —
    # are themselves case-insensitive, so a case-sensitive comparison is a
    # rename away from being evaded: `PROCDUMP.EXE` ran the same binary that
    # `procdump.exe` did and must not read as a different one. `contains_any`,
    # `contains_all`, `has_any`, `match` and `pattern_match` already folded,
    # so these were also the odd half of a split the rule author could not see.
    # Equality and set membership (`eq`, `in`, `not_in`) stay exact: they carry
    # enum and identifier values where case is meaning, not spelling.
    if op == "endswith":
        return isinstance(actual, str) and actual.lower().endswith(str(expected).lower())

    if op == "endswith_any":
        if not isinstance(expected, list) or not isinstance(actual, str):
            return False
        haystack = actual.lower()
        return any(haystack.endswith(str(s).lower()) for s in expected)

    if op == "startswith":
        return isinstance(actual, str) and actual.lower().startswith(str(expected).lower())

    if op == "startswith_any":
        if not isinstance(expected, list) or not isinstance(actual, str):
            return False
        haystack = actual.lower()
        return any(haystack.startswith(str(s).lower()) for s in expected)

    if op == "not_startswith":
        if not isinstance(actual, str):
            return False
        return not actual.lower().startswith(str(expected).lower())

    if op == "contains":
        if isinstance(actual, list):
            return _to_lc_str(expected) in {_to_lc_str(x) for x in actual}
        if isinstance(actual, str):
            return str(expected).lower() in actual.lower()
        return False

    if op == "has_any":
        if not isinstance(expected, list) or not isinstance(actual, list):
            return False
        actual_lc = {_to_lc_str(x) for x in actual}
        return any(_to_lc_str(n) in actual_lc for n in expected)

    if op == "match":
        if actual is None:
            return False
        try:
            return bool(re.search(str(expected), str(actual), re.IGNORECASE))
        except re.error:
            return str(expected).lower() in str(actual).lower()

    if op == "pattern_match":
        if actual is None:
            return False
        try:
            return bool(re.search(str(expected), str(actual), re.IGNORECASE))
        except re.error:
            return str(expected).lower() in str(actual).lower()

    if op == "not_endswith_any":
        if not isinstance(expected, list) or not isinstance(actual, str):
            return False
        haystack = actual.lower()
        return not any(haystack.endswith(str(s).lower()) for s in expected)

    # Three shipped rules used `not_startswith_any` and it had never been an
    # operator, so `path_not_startswith_any` was read as a field name. The
    # reachability gate hid that by stripping a suffix the matcher did not
    # know, so all three were reported reachable and could not fire.
    #
    # A missing field returns False, exactly as the negations beside it do: a
    # negation that flips to True on an absent field fires on every event
    # that happens not to carry it, which is the failure already recorded for
    # the Sigma import.
    if op == "not_startswith_any":
        if not isinstance(expected, list) or not isinstance(actual, str):
            return False
        haystack = actual.lower()
        return not any(haystack.startswith(str(s).lower()) for s in expected)

    if op == "not_endswith":
        if not isinstance(actual, str):
            return False
        return not actual.lower().endswith(str(expected).lower())

    if op == "not_contains_any":
        if not isinstance(expected, list):
            return False
        if isinstance(actual, list):
            actual_lc = {_to_lc_str(x) for x in actual}
            return not any(_to_lc_str(n) in actual_lc for n in expected)
        haystack = _to_lc_str(actual)
        return not any(_to_lc_str(n) in haystack for n in expected)

    return False


def _eval_clause(clause: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate a clause dict (possibly nested) against an event."""
    for key, expected in clause.items():
        if key == "any_of":
            if not isinstance(expected, list) or not any(_eval_clause(sub, event) for sub in expected):
                return False
            continue
        if key == "all_of":
            if not isinstance(expected, list) or not all(_eval_clause(sub, event) for sub in expected):
                return False
            continue
        field, op = _split_op(key)
        if not _check(field, op, expected, event):
            return False
    return True


def matches(match_when: dict[str, Any], event: dict[str, Any]) -> bool:
    """Return True if ``event`` satisfies every clause in ``match_when``."""
    return _eval_clause(match_when, event)
