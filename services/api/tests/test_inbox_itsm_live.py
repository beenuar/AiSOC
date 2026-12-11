"""Inbound ITSM webhooks through HTTP and real PostgreSQL.

A Jira or ServiceNow transition on a linked ticket is meant to move the AiSOC
case. On every deployment it answered 503 and changed nothing, for three
reasons that only the real schema shows:

* the external-ref update filtered on ``case_external_refs.tenant_id``, a
  column that table does not have, so Postgres rejected the statement and the
  handler rolled the whole transition back;
* the case update, the resolution-contract lookup and the system note were all
  keyed on ``ref_row.id``, which is the *external ref's* id, not the case's, so
  even without the first error the case update matched no row and the note
  violated its foreign key;
* nothing exercised the path end to end, because the unit tests drive a fake
  session that accepts any SQL.

These post a real vendor payload to the real router as the runtime role.
"""

from __future__ import annotations

import json
import os
import secrets
import uuid
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
import pytest_asyncio
from app.api.v1.endpoints.inbox_itsm import router
from app.db.database import get_db
from fastapi import FastAPI
from live_rls import bind_tenant
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


@dataclass
class Linked:
    case_id: uuid.UUID
    connector_id: uuid.UUID
    external_id: str


@dataclass
class InboxAPI:
    client: httpx.AsyncClient
    db: AsyncSession
    tenant: uuid.UUID
    token: str

    async def link(self, vendor: str, *, status: str = "new") -> Linked:
        case_id, connector_id = uuid.uuid4(), uuid.uuid4()
        external_id = f"{vendor.upper()}-{uuid.uuid4().hex[:8]}"
        await bind_tenant(self.db, self.tenant)
        await self.db.execute(
            text(
                "INSERT INTO connectors (id, tenant_id, name, connector_type, category, is_enabled) "
                "VALUES (:id, :t, :name, :type, 'itsm', TRUE)"
            ),
            {"id": connector_id, "t": self.tenant, "name": f"{vendor} test", "type": vendor},
        )
        await self.db.execute(
            text(
                "INSERT INTO aisoc_cases (id, tenant_id, case_number, title, severity, status) "
                "VALUES (:id, :t, :number, 'Linked case', 'high', :status)"
            ),
            {"id": case_id, "t": self.tenant, "number": f"ITSM-{case_id.hex[:12]}", "status": status},
        )
        await self.db.execute(
            text(
                "INSERT INTO case_external_refs (case_id, connector_instance_id, vendor, external_id, external_status) "
                "VALUES (:case, :conn, :vendor, :ext, :status)"
            ),
            {"case": case_id, "conn": connector_id, "vendor": vendor, "ext": external_id, "status": status},
        )
        await self.db.commit()
        return Linked(case_id, connector_id, external_id)

    async def post(self, link: Linked, payload: dict[str, Any]) -> httpx.Response:
        return await self.client.post(
            f"/api/v1/inbox/itsm/{self.token}/{link.connector_id}",
            content=json.dumps(payload),
            headers={"content-type": "application/json"},
        )

    async def case(self, case_id: uuid.UUID) -> dict[str, Any]:
        row = (
            (
                await self.db.execute(
                    text("SELECT status, triaged_at FROM aisoc_cases WHERE id = :id"),
                    {"id": case_id},
                )
            )
            .mappings()
            .one()
        )
        return dict(row)

    async def external_status(self, link: Linked) -> str | None:
        return (
            await self.db.execute(
                text("SELECT external_status FROM case_external_refs WHERE connector_instance_id = :c AND external_id = :e"),
                {"c": link.connector_id, "e": link.external_id},
            )
        ).scalar_one()

    async def system_notes(self, case_id: uuid.UUID) -> list[str]:
        rows = await self.db.execute(
            text("SELECT body FROM aisoc_case_comments WHERE case_id = :id AND is_system"),
            {"id": case_id},
        )
        return [r[0] for r in rows]


@pytest_asyncio.fixture
async def api():
    dsn = os.environ.get("DATABASE_URL", "")
    required = os.environ.get("MSSP_ISOLATION_REQUIRED", "").strip() not in ("", "0", "false")
    if "postgres" not in dsn:
        if required:
            pytest.fail("live PostgreSQL is required")
        pytest.skip("requires PostgreSQL with the API migration chain")
    engine = create_async_engine(dsn)
    try:
        async with engine.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except Exception as exc:
        await engine.dispose()
        if required:
            pytest.fail(f"PostgreSQL is required but unavailable: {type(exc).__name__}: {exc}")
        pytest.skip(f"PostgreSQL unavailable ({type(exc).__name__}); integration.yml runs this suite")
    tenant = uuid.uuid4()
    token = secrets.token_urlsafe(24)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as db:
            await db.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'ITSM inbound test', :slug)"),
                {"id": tenant, "slug": f"itsm-inbound-{tenant}"},
            )
            await bind_tenant(db, tenant)
            await db.execute(
                text("INSERT INTO tenant_inbox_tokens (tenant_id, token, template_id) VALUES (:t, :tok, 'itsm-inbound')"),
                {"t": tenant, "tok": token},
            )
            await db.commit()

            app = FastAPI()
            app.include_router(router, prefix="/api/v1")

            async def session():
                # The webhook's DBSession is the plain `get_db`: unbound, one
                # session per request, rolled back on an exception.
                async with factory() as request_db:
                    try:
                        yield request_db
                        await request_db.commit()
                    except Exception:
                        await request_db.rollback()
                        raise

            app.dependency_overrides[get_db] = session
            try:
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://api.test") as client:
                    yield InboxAPI(client, db, tenant, token)
            finally:
                await db.rollback()
                await bind_tenant(db, tenant)
                await db.execute(text("DELETE FROM aisoc_cases WHERE tenant_id = :t"), {"t": tenant})
                await db.execute(text("DELETE FROM connectors WHERE tenant_id = :t"), {"t": tenant})
                await db.execute(text("DELETE FROM tenant_inbox_tokens WHERE tenant_id = :t"), {"t": tenant})
                await db.execute(text("DELETE FROM tenants WHERE id = :t"), {"t": tenant})
                await db.commit()
    finally:
        await engine.dispose()


async def test_servicenow_in_progress_moves_the_linked_case(api: InboxAPI) -> None:
    link = await api.link("servicenow")

    response = await api.post(link, {"sys_id": link.external_id, "state": "2"})

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status_changed"] is True
    assert body["case_id"] == str(link.case_id)
    assert (body["old_status"], body["new_status"]) == ("new", "investigating")
    case = await api.case(link.case_id)
    assert case["status"] == "investigating"
    assert case["triaged_at"] is not None
    assert await api.external_status(link) == "investigating"
    assert await api.system_notes(link.case_id) == [
        f"Servicenow ticket {link.external_id} transitioned. AiSOC case marked 'investigating' via inbound webhook."
    ]


async def test_jira_transition_moves_the_linked_case(api: InboxAPI) -> None:
    link = await api.link("jira", status="triaged")

    response = await api.post(link, {"issue": {"key": link.external_id, "fields": {"status": {"name": "On Hold"}}}})

    assert response.status_code == 200, response.text
    assert response.json()["status_changed"] is True
    assert (await api.case(link.case_id))["status"] == "contained"
    assert await api.external_status(link) == "contained"


async def test_another_tenants_case_with_the_same_ticket_is_untouched(api: InboxAPI) -> None:
    """The ref update is keyed on the ref row the tenant-scoped join found, so
    a second link elsewhere is never reached through this token."""
    mine = await api.link("servicenow")
    other_tenant = uuid.uuid4()
    other_case, other_connector = uuid.uuid4(), uuid.uuid4()
    await api.db.execute(
        text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'ITSM other tenant', :slug)"),
        {"id": other_tenant, "slug": f"itsm-other-{other_tenant}"},
    )
    await bind_tenant(api.db, other_tenant)
    await api.db.execute(
        text(
            "INSERT INTO connectors (id, tenant_id, name, connector_type, category, is_enabled) "
            "VALUES (:id, :t, 'other', 'servicenow', 'itsm', TRUE)"
        ),
        {"id": other_connector, "t": other_tenant},
    )
    await api.db.execute(
        text("INSERT INTO aisoc_cases (id, tenant_id, title, severity, status) VALUES (:id, :t, 'Other', 'low', 'new')"),
        {"id": other_case, "t": other_tenant},
    )
    await api.db.execute(
        text(
            "INSERT INTO case_external_refs (case_id, connector_instance_id, vendor, external_id, external_status) "
            "VALUES (:case, :conn, 'servicenow', :ext, 'new')"
        ),
        {"case": other_case, "conn": other_connector, "ext": mine.external_id},
    )
    await api.db.commit()
    try:
        response = await api.post(mine, {"sys_id": mine.external_id, "state": "3"})
        assert response.status_code == 200, response.text
        assert (await api.case(mine.case_id))["status"] == "contained"
        assert (await api.case(other_case))["status"] == "new"
        other_ref = (
            await api.db.execute(
                text("SELECT external_status FROM case_external_refs WHERE case_id = :c"),
                {"c": other_case},
            )
        ).scalar_one()
        assert other_ref == "new"
    finally:
        await api.db.rollback()
        await bind_tenant(api.db, other_tenant)
        await api.db.execute(text("DELETE FROM aisoc_cases WHERE tenant_id = :t"), {"t": other_tenant})
        await api.db.execute(text("DELETE FROM connectors WHERE tenant_id = :t"), {"t": other_tenant})
        await api.db.execute(text("DELETE FROM tenants WHERE id = :t"), {"t": other_tenant})
        await api.db.commit()


async def test_a_failure_does_not_echo_the_database_error(api: InboxAPI, monkeypatch: pytest.MonkeyPatch) -> None:
    """The webhook is reachable with only a URL token, so a failure must not
    hand the caller the SQL and parameters of the statement that failed."""
    from app.api.v1.endpoints import inbox_itsm

    async def boom(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("SELECT secret FROM somewhere WHERE tenant_id = 'x'")

    monkeypatch.setattr(inbox_itsm, "_apply_status_to_case", boom)
    link = await api.link("servicenow")

    response = await api.post(link, {"sys_id": link.external_id, "state": "2"})

    assert response.status_code == 503
    assert "SELECT" not in response.text
