"""Saved connection tests only publish a verdict for the config they probed."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import uuid
from datetime import datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from app.api.v1.endpoints import connectors as routes
from fastapi import HTTPException
from sqlalchemy import String
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.dialects.sqlite.base import SQLiteCompiler
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class _Base(DeclarativeBase):
    pass


class _Connector(_Base):
    __tablename__ = "connectors"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String)
    connector_type: Mapped[str] = mapped_column(String)
    auth_config: Mapped[dict] = mapped_column(postgresql.JSONB)
    connector_config: Mapped[dict] = mapped_column(postgresql.JSONB)
    last_health_check: Mapped[str] = mapped_column(String)
    health_status: Mapped[str] = mapped_column(String)


class _Compiler(SQLiteCompiler):
    """Translate only PostgreSQL's JSONB casts and object-key removal."""

    def visit_column(self, column: Any, **kwargs: Any) -> str:
        return super().visit_column(column, **kwargs).removesuffix("::jsonb")

    def visit_custom_op_binary(self, binary: Any, operator: Any, **kwargs: Any) -> str:
        if operator.opstring == "-":
            return f"drop_json_keys({self.process(binary.left, **kwargs)}, {self.process(binary.right, **kwargs)})"
        return super().visit_custom_op_binary(binary, operator, **kwargs)


class _Session:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.commits = 0
        self.updates: list[tuple[str, dict[str, Any]]] = []

    async def execute(self, stmt: Any) -> SimpleNamespace:
        if stmt.is_update:
            pg = stmt.compile(dialect=postgresql.dialect())
            self.updates.append((str(pg), pg.params))
        dialect = sqlite.dialect(paramstyle="named")
        dialect.statement_compiler = _Compiler
        compiled = stmt.compile(dialect=dialect)
        params = {
            k: json.dumps(v, sort_keys=True)
            if isinstance(compiled.binds[k].type, postgresql.JSONB) or isinstance(v, list | dict)
            else v.isoformat()
            if isinstance(v, datetime)
            else v
            for k, v in compiled.params.items()
        }
        cursor = self.conn.execute(str(compiled), params)
        row = cursor.fetchone()
        value: SimpleNamespace | Any | None
        if stmt.is_select and row:
            data = dict(row)
            for key in ("auth_config", "connector_config"):
                data[key] = json.loads(data[key]) if data[key] is not None else None
            value = SimpleNamespace(**data)
        else:
            value = row[0] if row else None
        return SimpleNamespace(scalar_one_or_none=lambda: value)

    async def commit(self) -> None:
        self.conn.commit()
        self.commits += 1


@pytest.fixture
def db(monkeypatch: pytest.MonkeyPatch):
    # Distinct request connections; the adapter runs real SQLite UPDATEs
    # with a stand-in for the two PostgreSQL JSONB operations. No vendor calls.
    uri = f"file:{uuid.uuid4().hex}?mode=memory&cache=shared"
    conns = [sqlite3.connect(uri, uri=True, isolation_level=None) for _ in range(3)]
    for conn in conns:
        conn.row_factory = sqlite3.Row
        conn.create_function("jsonb_typeof", 1, lambda value: "object" if isinstance(json.loads(value), dict) else "other")
        conn.create_function(
            "drop_json_keys",
            2,
            lambda value, keys: json.dumps({k: v for k, v in json.loads(value).items() if k not in json.loads(keys)}, sort_keys=True),
        )
    writer, first, second = conns
    writer.execute(
        "CREATE TABLE connectors (id TEXT PRIMARY KEY, tenant_id TEXT, connector_type TEXT, "
        "auth_config TEXT, connector_config TEXT, last_health_check TEXT, health_status TEXT)"
    )
    writer.execute(
        "INSERT INTO connectors VALUES ('c1','t1','fixture',?, ?, NULL, 'unknown')",
        (json.dumps({"token": "stored-old"}), json.dumps({"region": "East"})),
    )
    monkeypatch.setattr(routes, "Connector", _Connector)
    monkeypatch.setattr(routes, "get_vault", lambda: SimpleNamespace(decrypt_dict=lambda _: {"token": "fixture-plaintext"}))
    yield writer, _Session(first), _Session(second)
    for conn in conns:
        conn.close()


def _health(writer: sqlite3.Connection) -> tuple[str, str | None]:
    row = writer.execute("SELECT health_status,last_health_check FROM connectors").fetchone()
    return row["health_status"], row["last_health_check"]


def _user(tenant: str = "t1") -> SimpleNamespace:
    return SimpleNamespace(tenant_id=tenant)


@pytest.mark.asyncio
async def test_slow_old_verdict_cannot_overwrite_the_new_settings_verdict(db, monkeypatch) -> None:
    writer, first, second = db
    started, release = asyncio.Event(), asyncio.Event()

    async def probe(_kind, _auth, config, _tenant):
        if config["region"] == "East":
            started.set()
            await release.wait()
            return {"success": False, "message": "old diagnostic"}
        return {"success": True}

    monkeypatch.setattr(routes, "_proxy_test_connection", probe)
    task = asyncio.create_task(routes.test_existing_connector("c1", _user(), first))
    await asyncio.wait_for(started.wait(), timeout=2)
    writer.execute("UPDATE connectors SET connector_config = ?", (json.dumps({"region": "West"}),))
    assert await routes.test_existing_connector("c1", _user(), second) == {"success": True}
    current_health = _health(writer)
    release.set()

    with pytest.raises(HTTPException) as stale:
        await task
    assert stale.value.status_code == 409
    assert "old diagnostic" not in stale.value.detail
    assert _health(writer) == current_health
    assert current_health[0] == "healthy" and current_health[1] is not None
    assert first.commits == 0 and second.commits == 1
    sql, binds = first.updates[0]
    assert "connectors.tenant_id =" in sql and "connectors.id =" in sql
    assert "RETURNING connectors.id" in sql
    assert binds["tested_auth_config"] == {"token": "stored-old"}
    assert "fixture-plaintext" not in repr(binds)


@pytest.mark.parametrize("change", ["auth", "type", "deletion", "tenant", "legacy-shape", "operator-knob"])
@pytest.mark.asyncio
async def test_no_verdict_for_a_row_that_changes_during_probe(db, monkeypatch, change) -> None:
    writer, first, _ = db
    changes = {
        "auth": ("UPDATE connectors SET auth_config = ?", ('{"token": "rotated"}',)),
        "type": ("UPDATE connectors SET connector_type = 'replacement'", ()),
        "deletion": ("DELETE FROM connectors", ()),
        "tenant": ("UPDATE connectors SET tenant_id = 'other-tenant'", ()),
        "legacy-shape": ("UPDATE connectors SET connector_config = ?", ('["legacy"]',)),
        "operator-knob": ("UPDATE connectors SET connector_config = ?", ('{"poll_interval_seconds": 300, "region": "East"}',)),
    }

    async def probe(*_args):
        writer.execute(*changes[change])
        return {"success": True}

    monkeypatch.setattr(routes, "_proxy_test_connection", probe)
    with pytest.raises(HTTPException) as stale:
        await routes.test_existing_connector("c1", _user(), first)
    assert stale.value.status_code == 409
    assert first.commits == 0
    if change != "deletion":
        assert _health(writer) == ("unknown", None)


@pytest.mark.asyncio
async def test_background_cursors_do_not_change_the_tested_settings(db, monkeypatch) -> None:
    writer, first, _ = db
    writer.execute(
        "UPDATE connectors SET connector_config = ?",
        (json.dumps({"checkpoint": {"cursor": 12}, "phishing_report_watermark": "old", "region": "East"}, sort_keys=True),),
    )

    async def probe(_kind, _auth, config, _tenant):
        assert config == {"region": "East"}
        writer.execute(
            "UPDATE connectors SET connector_config = ?",
            (json.dumps({"checkpoint": {"cursor": 13}, "phishing_report_watermark": "new", "region": "East"}, sort_keys=True),),
        )
        return {"success": True}

    monkeypatch.setattr(routes, "_proxy_test_connection", probe)
    assert await routes.test_existing_connector("c1", _user(), first) == {"success": True}
    assert _health(writer)[0] == "healthy"
    config = json.loads(writer.execute("SELECT connector_config FROM connectors").fetchone()[0])
    assert config["checkpoint"] == {"cursor": 13} and config["phishing_report_watermark"] == "new"


@pytest.mark.asyncio
async def test_foreign_tenant_does_not_get_a_probe_or_write(db, monkeypatch) -> None:
    writer, first, _ = db
    probe = AsyncMock()
    monkeypatch.setattr(routes, "_proxy_test_connection", probe)
    with pytest.raises(HTTPException) as missing:
        await routes.test_existing_connector("c1", _user("t2"), first)
    assert missing.value.status_code == 404
    probe.assert_not_called()
    assert first.updates == [] and _health(writer) == ("unknown", None)


@pytest.mark.parametrize("stored", [None, "null", "[]", '"legacy"'])
@pytest.mark.asyncio
async def test_existing_empty_or_odd_config_does_not_raise_from_the_sql_guard(db, monkeypatch, stored) -> None:
    writer, first, _ = db
    writer.execute("UPDATE connectors SET auth_config = NULL, connector_config = ?", (stored,))
    monkeypatch.setattr(routes, "_proxy_test_connection", AsyncMock(return_value={"success": False}))
    assert await routes.test_existing_connector("c1", _user(), first) == {"success": False}
    assert _health(writer)[0] == "unhealthy"
