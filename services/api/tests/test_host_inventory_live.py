"""Hosts that send telemetry, the collectors that relay them, and the ones gone quiet.

Seeded into real ClickHouse and PostgreSQL, through the shipped app. One
tenant has two Windows machines relayed by one Fluent Bit collector (one with
an alert, one without), a firewall relayed by a syslog relay, the same
machine also reported by an EDR in lower case, an event that names no host,
a printer that logs every few hours, a server that stopped three days ago and
a machine last heard from eight days ago. Another tenant has a machine with
the same name. Both belong to one MSSP.

What is checked is the reporter's case (#2687): hosts count whether or not
they alerted, a collector is not one of the hosts it relays for, a quiet
low-volume source is not called stale, two tenants' machines with the same
name are never merged, and nothing leaks between tenants.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

REQUIRED = os.environ.get("HOST_INVENTORY_LIVE_REQUIRED", "").lower() not in ("", "0", "false")


def _skip(reason: str) -> None:
    if REQUIRED:
        pytest.fail(reason)
    pytest.skip(reason)


def _clickhouse():  # noqa: ANN202 - a clickhouse_driver Client
    host = os.environ.get("CLICKHOUSE_HOST", "")
    if not host:
        _skip("requires ClickHouse with the lake schema (CLICKHOUSE_HOST)")
    from clickhouse_driver import Client

    client = Client(
        host=host,
        port=int(os.environ.get("CLICKHOUSE_PORT", "9000")),
        user=os.environ.get("CLICKHOUSE_USER", "default"),
        password=os.environ.get("CLICKHOUSE_PASSWORD", ""),
        database=os.environ.get("CLICKHOUSE_DATABASE", "aisoc"),
    )
    try:
        client.execute("SELECT 1")
    except Exception as exc:  # noqa: BLE001
        _skip(f"ClickHouse did not answer: {type(exc).__name__}")
    return client


@pytest_asyncio.fixture
async def world():
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        _skip("requires live PostgreSQL with the API migration chain")
    ch = _clickhouse()
    seed = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with seed.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        await seed.dispose()
        _skip(f"no database: {type(exc).__name__}")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other, outsider = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    org = uuid.uuid4()
    users = {name: uuid.uuid4() for name in ("analyst", "other_analyst", "mssp_owner")}
    now = datetime.now(UTC)
    async with seed.begin() as conn:
        for t, name in ((tenant, "Customer A"), (other, "Customer B"), (outsider, "Elsewhere")):
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:id, :n, :s)"), {"id": t, "n": name, "s": "hi-" + t.hex})
        for name, uid in users.items():
            home = other if name == "other_analyst" else tenant
            await conn.execute(
                text(
                    "INSERT INTO users (id, tenant_id, email, username, hashed_password, role) VALUES (:id, :t, :e, :e, 'x', 'soc_analyst')"
                ),
                {"id": uid, "t": home, "e": f"{name}-{uid.hex[:8]}@hi.test"},
            )
        await conn.execute(
            text("INSERT INTO organizations (id, slug, name, home_tenant_id) VALUES (:o, :s, 'Provider', :a)"),
            {"o": org, "s": f"hi-{org.hex[:8]}", "a": tenant},
        )
        await conn.execute(
            text("INSERT INTO organization_tenants (org_id, tenant_id) VALUES (:o, :a), (:o, :b)"), {"o": org, "a": tenant, "b": other}
        )
        await conn.execute(
            text("INSERT INTO organization_members (org_id, user_id, org_role) VALUES (:o, :u, 'owner')"),
            {"o": org, "u": users["mssp_owner"]},
        )
        await conn.execute(
            text(
                "INSERT INTO alerts (tenant_id, title, severity, affected_hosts, event_time, first_seen, last_seen, created_at) "
                "VALUES (:t, 'logon anomaly', 'high', CAST(:h AS jsonb), :at, :at, :at, :at)"
            ),
            {"t": tenant, "h": json.dumps(["WS-01"]), "at": now - timedelta(minutes=10)},
        )

    def ev(t: uuid.UUID, host: str, minutes_ago: float, *, connector: str = "inbox:generic-json", collector: str = "") -> dict:
        ocsf = {"metadata": {"collector": {"kind": "inbox", "name": collector}}} if collector else {"metadata": {}}
        return {
            "tenant_id": t,
            "event_time": now - timedelta(minutes=minutes_ago),
            "src_hostname": host,
            "connector_type": connector,
            "ocsf_json": json.dumps(ocsf),
            "class_uid": 1001,
        }

    rows = [
        *(ev(tenant, "WS-01", 5 + i, collector="fluentbit-site-a") for i in range(10)),
        ev(tenant, "ws-01", 7, connector="crowdstrike"),
        *(ev(tenant, "WS-02", 20 + i, collector="fluentbit-site-a") for i in range(3)),
        ev(tenant, "fw-site-a", 30, connector="syslog:syslog", collector="edge firewalls"),
        ev(tenant, "", 3),
        # A printer that logs every six hours: quiet two hours after its last line, not stale.
        *(ev(tenant, "PRINTER-01", 120 + 360 * i) for i in range(27)),
        # A server that logged hourly until three days ago.
        *(ev(tenant, "DB-01", 60 * 24 * 3 + 60 * i) for i in range(24)),
        ev(tenant, "WS-03", 60 * 24 * 8),
        ev(other, "WS-01", 15, collector="fluentbit-site-b"),
        ev(outsider, "WS-01", 15),
    ]
    ch.execute("INSERT INTO aisoc.raw_events (tenant_id, event_time, src_hostname, connector_type, ocsf_json, class_uid) VALUES", rows)

    def as_user(name: str, perms: frozenset[str] = frozenset({"lake:query", "connectors:write"})) -> None:
        home = other if name == "other_analyst" else tenant
        app.dependency_overrides[get_current_user] = lambda: CurrentUser(
            user_id=users[name], tenant_id=home, role="soc_analyst", email="hi@example.test", resolved_permissions=perms
        )

    previous = app.dependency_overrides.get(get_current_user)
    as_user("analyst")
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield {"client": client, "as_user": as_user, "tenant": tenant, "other": other, "outsider": outsider}
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        from app.db import clickhouse as ch_module

        await ch_module.close_clickhouse()
        for t in (tenant, other, outsider):
            ch.execute("ALTER TABLE aisoc.raw_events DELETE WHERE tenant_id = %(t)s", {"t": t})
        ch.disconnect()
        async with seed.begin() as conn:
            ids = {"a": tenant, "b": other, "c": outsider}
            for table in ("expected_telemetry_sources", "alerts"):
                await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id IN (:a, :b, :c)"), ids)  # noqa: S608
            await conn.execute(text("DELETE FROM organizations WHERE id = :o"), {"o": org})
            await conn.execute(text("DELETE FROM users WHERE id = ANY(CAST(:u AS uuid[]))"), {"u": [str(u) for u in users.values()]})
            await conn.execute(text("DELETE FROM tenants WHERE id IN (:a, :b, :c)"), ids)
        await seed.dispose()


async def test_hosts_count_whether_or_not_they_alerted(world) -> None:
    response = await world["client"].get("/api/v1/hosts/inventory", params={"hours": 24})
    assert response.status_code == 200, response.text
    body = response.json()
    hosts = {h["host"].lower(): h for h in body["hosts"]}
    assert set(hosts) == {"ws-01", "ws-02", "fw-site-a", "printer-01"}
    assert body["totals"]["hosts"] == 4
    assert body["totals"]["events_without_host"] == 1
    ws01 = hosts["ws-01"]
    assert ws01["events"] == 11, "the EDR's lower-case name is the same machine in the same tenant"
    assert ws01["alerts"] == 1
    assert hosts["ws-02"]["alerts"] == 0, "a machine with no alert is still a host we hear from"
    assert "fluentbit-site-a" in ws01["collectors"]
    assert {"crowdstrike", "inbox:generic-json"} <= set(ws01["sources"])
    assert ws01["explore"] == "/explore?host=WS-01" or ws01["explore"] == "/explore?host=ws-01"


async def test_a_collector_is_not_one_of_the_machines_it_relays(world) -> None:
    body = (await world["client"].get("/api/v1/hosts/inventory")).json()
    collectors = {c["name"]: c for c in body["collectors"]}
    assert collectors["fluentbit-site-a"]["hosts"] == 2
    assert collectors["edge firewalls"]["hosts"] == 1
    assert "fluentbit-site-a" not in {h["host"] for h in body["hosts"]}
    assert "fluentbit-site-b" not in collectors, "another tenant's collector never appears"


async def test_expected_sources_are_reporting_quiet_stale_or_silent(world) -> None:
    client = world["client"]
    for kind, name in (("host", "WS-02"), ("host", "PRINTER-01"), ("host", "DB-01"), ("host", "WS-03"), ("collector", "fluentbit-site-a")):
        created = await client.post("/api/v1/hosts/expected", json={"kind": kind, "name": name, "stale_after_minutes": 60})
        assert created.status_code == 201, created.text
    duplicate = await client.post("/api/v1/hosts/expected", json={"kind": "host", "name": "ws-02", "stale_after_minutes": 60})
    assert duplicate.status_code == 409

    expected = {e["name"].lower(): e for e in (await client.get("/api/v1/hosts/inventory")).json()["expected"]}
    assert expected["ws-02"]["status"] == "reporting"
    assert expected["fluentbit-site-a"]["status"] == "reporting"
    assert expected["printer-01"]["status"] == "quiet", "two hours after the last line of a six-hourly source is normal"
    assert expected["db-01"]["status"] == "stale"
    assert expected["ws-03"]["status"] == "silent"
    for e in expected.values():
        assert e["explanation"]
    totals = (await client.get("/api/v1/hosts/inventory")).json()["totals"]
    assert totals["expected"] == 5 and totals["stale"] == 1 and totals["silent"] == 1

    gone = await client.delete(f"/api/v1/hosts/expected/{expected['ws-03']['id']}")
    assert gone.status_code == 204
    names = {e["name"].lower() for e in (await client.get("/api/v1/hosts/inventory")).json()["expected"]}
    assert "ws-03" not in names


async def test_registering_expected_sources_needs_connector_write(world) -> None:
    world["as_user"]("analyst", frozenset({"lake:query"}))
    refused = await world["client"].post("/api/v1/hosts/expected", json={"kind": "host", "name": "x", "stale_after_minutes": 60})
    assert refused.status_code == 403


async def test_another_tenant_sees_only_its_own_machine(world) -> None:
    world["as_user"]("other_analyst")
    body = (await world["client"].get("/api/v1/hosts/inventory")).json()
    assert [h["host"] for h in body["hosts"]] == ["WS-01"]
    assert body["hosts"][0]["events"] == 1
    assert [c["name"] for c in body["collectors"]] == ["fluentbit-site-b"]


async def test_the_mssp_view_counts_per_customer_and_never_merges_names(world) -> None:
    world["as_user"]("mssp_owner")
    response = await world["client"].get("/api/v1/mssp/portfolio/hosts", params={"hours": 24})
    assert response.status_code == 200, response.text
    body = response.json()
    per = {t["tenant_id"]: t for t in body["tenants"]}
    assert per[str(world["tenant"])]["hosts"] == 4
    assert per[str(world["other"])]["hosts"] == 1
    assert body["totals"]["hosts"] == 5, "WS-01 in two customers is two machines"
    assert str(world["outsider"]) not in response.text
