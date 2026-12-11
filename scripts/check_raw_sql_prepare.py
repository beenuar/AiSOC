#!/usr/bin/env python3
"""Have Postgres prepare every literal SQL statement the services send it.

Why this exists
---------------
Six statements in ``services/api`` failed on every deployment while every
suite around them passed:

* compliance evidence collection inserted an ``evidence_kind`` the column's
  CHECK refuses, and the passkey attestation read a table no migration creates;
* the inbound ITSM webhook filtered ``case_external_refs`` on a ``tenant_id``
  column that table does not have;
* sandbox upload consent bound a parameter Postgres resolved as ``text`` into a
  ``uuid`` column;
* the detection coverage-gaps panel read ``connectors.enabled`` (the column is
  ``is_enabled``);
* the business-context preview selected ``alerts.risk_score``, which does not
  exist, inside an ``except`` that turned the error into "no alerts".

Each had a unit test. Each unit test drove a fake session that accepts any
SQL, or read the handler's source text, so none of them could fail on a column
name. This gate catches all of those but the CHECK violation: a constraint is
evaluated when a row is written, not when a statement is prepared, so that one
stays the job of a test that writes through the real route. ``check_raw_sql_columns.py`` parses statements against the migration
chain, but it compares the column lists of ``INSERT``/``UPDATE`` and leaves
``WHERE`` clauses, select lists and parameter types alone.

This asks the only authority that cannot be wrong about it. Every statement
that is a string literal (or a concatenation of literals) passed to
``text()``, ``execute()``, ``fetch()``, ``fetchrow()``, ``fetchval()`` or
``executemany()`` under ``services/*/app`` is prepared, never executed, inside
a transaction that is rolled back, against a database the full migration chain
has been applied to. Preparing resolves every table, column, function and
operator and infers every parameter's type, which is exactly the set of facts
those defects got wrong.

What it does not see
--------------------
Statements assembled at runtime (f-strings, ``.format``, joined fragments) are
not literals and are skipped; the count is printed so the gap is visible.
Statements in other dialects (ClickHouse, Cypher) are not sent: a statement is
only prepared when it parses as one of the SQL forms Postgres serves and its
first relation exists or fails in the ways listed below.

Findings that are known and have an open fix are recorded in
``scripts/raw_sql_prepare_baseline.json`` with the reason. A new finding fails;
a recorded finding that no longer occurs is reported so the entry can be
removed, without failing, so the fixes and this gate can merge in any order.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gate_toolkit import SELF_TEST_FLAG, repo_root, self_test_main  # noqa: E402

BASELINE = "scripts/raw_sql_prepare_baseline.json"

#: Callables whose first argument is a statement Postgres will receive.
SQL_CALLS = frozenset({"text", "execute", "fetch", "fetchrow", "fetchval", "executemany"})

#: Only data statements. DDL lives in the migration chain, which is graded by
#: applying it.
SQL_START = re.compile(r"^\s*(WITH|SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)

#: SQLSTATEs that mean the statement names something the schema does not have,
#: or binds a value Postgres cannot place. Everything else (privileges,
#: parameters whose type Postgres cannot infer without the caller's cast, and
#: so on) is not this gate's question.
FAILING = {
    "42703": "undefined column",
    "42P01": "undefined table",
    "42883": "undefined function or operator",
    "42804": "datatype mismatch",
}

_SKIP_PARTS = frozenset({"tests", "test", "_vendor", "node_modules", "__pycache__"})


@dataclass(frozen=True)
class Statement:
    path: str
    line: int
    sql: str

    @property
    def key(self) -> str:
        normalized = " ".join(self.sql.split())
        return hashlib.sha256(normalized.encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Finding:
    statement: Statement
    sqlstate: str
    message: str


def _literal(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _literal(node.left), _literal(node.right)
        return None if left is None or right is None else left + right
    return None


def collect(root: Path) -> tuple[list[Statement], int]:
    """Literal SQL statements under services/*/app, and how many calls were not literal."""
    found: list[Statement] = []
    dynamic = 0
    for path in sorted(root.glob("services/*/app/**/*.py")):
        if _SKIP_PARTS & set(path.relative_to(root).parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name not in SQL_CALLS:
                continue
            sql = _literal(node.args[0])
            if sql is None:
                if isinstance(node.args[0], ast.JoinedStr):
                    dynamic += 1
                continue
            if SQL_START.match(sql):
                found.append(Statement(str(path.relative_to(root)), node.lineno, sql))
    return found, dynamic


_TOKENS = re.compile(
    r"""
    (?P<quoted>'(?:[^']|'')*')                     # a string literal, left alone
  | (?P<cast>::)                                   # a cast, left alone
  | (?P<named>(?<![\w:]):(?P<name>[A-Za-z_]\w*))   # :name (SQLAlchemy text)
  | (?P<pyformat>%\((?P<pyname>\w+)\)s)            # %(name)s (psycopg)
  | (?P<positional>%s)                             # %s (psycopg)
  """,
    re.VERBOSE,
)


def to_positional(sql: str) -> str:
    """Rewrite the bind styles the services use to Postgres's own ``$n``."""
    if re.search(r"\$\d", sql):
        return sql
    numbers: dict[str, int] = {}
    counter = [0]

    def number(key: str | None) -> str:
        if key is None:
            counter[0] += 1
            return f"${counter[0]}"
        if key not in numbers:
            counter[0] += 1
            numbers[key] = counter[0]
        return f"${numbers[key]}"

    def sub(match: re.Match[str]) -> str:
        if match.group("quoted") or match.group("cast"):
            return match.group(0)
        if match.group("named"):
            return number(match.group("name"))
        if match.group("pyformat"):
            return number(match.group("pyname"))
        return number(None)

    return _TOKENS.sub(sub, sql)


async def prepare_all(dsn: str, statements: list[Statement]) -> list[Finding]:
    import asyncpg  # type: ignore[import-untyped]  # imported late: the self-test needs no driver

    findings: list[Finding] = []
    conn = await asyncpg.connect(dsn.replace("postgresql+asyncpg://", "postgresql://", 1))
    try:
        for statement in statements:
            tx = conn.transaction()
            await tx.start()
            try:
                await conn.prepare(to_positional(statement.sql))
            except asyncpg.PostgresError as exc:
                code = getattr(exc, "sqlstate", "") or ""
                if code in FAILING:
                    findings.append(Finding(statement, code, str(exc).splitlines()[0]))
            finally:
                await tx.rollback()
    finally:
        await conn.close()
    return findings


def load_baseline(root: Path) -> dict[tuple[str, str], str]:
    path = root / BASELINE
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {(entry["path"], entry["statement"]): entry["reason"] for entry in data["findings"]}


def main(argv: list[str] | None = None) -> int:
    if argv is None and SELF_TEST_FLAG in sys.argv[1:]:
        return _self_test()
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--dsn", default=os.environ.get("AISOC_TEST_POSTGRES", ""), help="a database with the full migration chain applied")
    parser.add_argument("--list", action="store_true", help="print every finding's baseline key and exit 0")
    parser.add_argument(SELF_TEST_FLAG, action="store_true", help="prove the gate fails closed, then exit")
    args = parser.parse_args(argv)

    root = repo_root()
    statements, dynamic = collect(root)
    if not statements:
        print("raw-sql-prepare: found no literal SQL under services/*/app; refusing to report a tree it never read")
        return 1
    if not args.dsn:
        print(
            "raw-sql-prepare: no database. Pass --dsn or set AISOC_TEST_POSTGRES to a migrated Postgres; "
            "a gate that cannot run is not a pass."
        )
        return 1

    findings = asyncio.run(prepare_all(args.dsn, statements))
    print(f"raw-sql-prepare: prepared {len(statements)} literal statement(s); {dynamic} runtime-assembled call(s) not graded")

    if args.list:
        for finding in findings:
            print(json.dumps({"path": finding.statement.path, "statement": finding.statement.key, "sqlstate": finding.sqlstate}))
        return 0

    baseline = load_baseline(root)
    seen: set[tuple[str, str]] = set()
    new: list[Finding] = []
    for finding in findings:
        key = (finding.statement.path, finding.statement.key)
        if key in baseline:
            seen.add(key)
            print(f"  known  {finding.statement.path}:{finding.statement.line}  {finding.sqlstate}  {baseline[key]}")
        else:
            new.append(finding)
    for key in sorted(set(baseline) - seen):
        print(f"  fixed  {key[0]}  statement {key[1]} prepares now; remove its entry from {BASELINE}")

    if new:
        print()
        for finding in new:
            print(
                f"FAIL {finding.statement.path}:{finding.statement.line}  {finding.sqlstate} {FAILING[finding.sqlstate]}: {finding.message}"
            )
            print(f"     {' '.join(finding.statement.sql.split())[:240]}")
        print(f"\nraw-sql-prepare: {len(new)} statement(s) Postgres refuses to prepare against the migrated schema")
        return 1
    print("raw-sql-prepare: OK")
    return 0


def _self_test() -> int:
    named = to_positional("SELECT a FROM t WHERE x = :x AND y = CAST(:y AS uuid) AND z::text = :x AND w = 'a:b'")
    pyformat = to_positional("SELECT a FROM t WHERE x = %s AND y = %(y)s AND z = %(y)s")
    statement = ast.parse('db.execute(text("SELECT id FROM t " + "WHERE id = :id"))')
    checks = [
        ("numbers :name binds and reuses a repeated name", named.startswith("SELECT a FROM t WHERE x = $1 AND y = CAST($2 AS uuid)")),
        ("leaves casts and quoted text alone", "z::text = $1" in named and "'a:b'" in named),
        ("numbers psycopg %s and %(name)s binds", pyformat == "SELECT a FROM t WHERE x = $1 AND y = $2 AND z = $2"),
        (
            "reads a statement concatenated from literals",
            _literal(statement.body[0].value.args[0].args[0]) == "SELECT id FROM t WHERE id = :id",  # type: ignore[attr-defined]
        ),
    ]
    return self_test_main(Path(__file__).name, [], checks)


if __name__ == "__main__":
    sys.exit(main())
