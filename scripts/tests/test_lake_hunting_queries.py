"""The lake schema page matches the DDL, and every sample hunting query runs.

The page is generated from `services/api/clickhouse/001_init.sql` and the
lake migrations, so a column added without regenerating fails `--check`.
The queries are run, not just parsed: each is executed in an embedded
ClickHouse (the `chdb` package) against tables created from the same DDL
the deployment uses, with its parameters bound. That test is skipped where
chdb is not installed.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import uuid
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


lake = _load("generate_lake_schema_doc")

VALUES = {
    "tenant": str(uuid.uuid4()),
    "user": "alice@example.com",
    "ip": "203.0.113.7",
    "sha256": "0" * 64,
    "technique": "T1078",
}


def test_every_column_in_the_ddl_is_on_the_page() -> None:
    tables = lake.schema()
    raw = tables["aisoc.raw_events"]
    names = [c.name for c in raw.columns]
    assert len(names) == len(set(names))
    for expected in ("tenant_id", "event_time", "user_name", "source_ip", "url", "session_id"):
        assert expected in names
    assert next(c for c in raw.columns if c.name == "hash_sha256").indexed
    assert not next(c for c in raw.columns if c.name == "tenant_id").indexed
    assert raw.order_by == "(tenant_id, event_time, class_uid, event_id)"


def test_a_migration_column_missing_from_the_init_file_is_still_listed() -> None:
    tables = lake.parse_tables("CREATE TABLE IF NOT EXISTS aisoc.t (\n    a String\n) ENGINE = MergeTree() ORDER BY a;")
    extra = lake.migration_columns('X = ["ALTER TABLE aisoc.t ADD COLUMN IF NOT EXISTS b UInt8 DEFAULT 0"]')
    assert extra == [("aisoc.t", "b", "UInt8 DEFAULT 0")]
    assert [c.name for c in tables["aisoc.t"].columns] == ["a"]


def test_every_query_is_tenant_scoped_and_names_its_parameters() -> None:
    for sample in lake.queries():
        assert "tenant_id = {tenant:UUID}" in sample["sql"], sample["title"]
        assert set(re.findall(r"\{(\w+):\w+\}", sample["sql"])) <= set(VALUES), sample["title"]


def test_committed_page_is_current() -> None:
    assert lake.main(["--check"]) == 0


def test_every_query_runs_against_the_lake_ddl() -> None:
    pytest.importorskip("chdb")
    from chdb import session

    db = session.Session()
    for statement in lake._strip_comments(lake.INIT_SQL.read_text(encoding="utf-8")).split(";"):
        if statement.strip():
            db.query(statement)
    tenant = VALUES["tenant"]
    db.query(
        "INSERT INTO aisoc.raw_events (tenant_id, event_time, user_name, outcome, source_ip, src_country_code, "
        "hash_sha256, mitre_techniques, process_name, src_hostname, connector_type) VALUES "
        f"('{tenant}', now64(), 'alice@example.com', 'failure', toIPv6('203.0.113.7'), 'GB', '{'0' * 64}', "
        "['T1078'], 'evil.exe', 'host-1', 'okta')"
    )
    for sample in lake.queries():
        sql = sample["sql"]
        for name, typ in re.findall(r"\{(\w+):(\w+)\}", sql):
            literal = f"toUUID('{VALUES[name]}')" if typ == "UUID" else f"'{VALUES[name]}'"
            sql = sql.replace(f"{{{name}:{typ}}}", literal)
        result = db.query(sql, "CSV")
        assert result is not None, sample["title"]
    rows = db.query(
        lake.queries()[0]["sql"].replace("{tenant:UUID}", f"toUUID('{tenant}')"),
        "CSV",
    )
    assert "okta" in str(rows), "the volume query did not see the event it was given"
