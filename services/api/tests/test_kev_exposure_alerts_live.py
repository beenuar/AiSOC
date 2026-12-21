"""A KEV entry for a CVE the tenant has raises the alerts already on those assets.

`check_exposure` opened a case task naming the exposed assets and stopped
there. But exploitation of a listed vulnerability often starts before the
listing, so the alerts that matter most are the ones that already fired on
those hosts. Nothing linked them: the case said "patch these", while an open
alert on the same host sat at its old priority in the queue.

Live because every property here is a query fact: the JSONB array match on
``affected_hosts`` / ``affected_ips``, the status and window predicates, the
RLS-bound writes, and idempotency across a second KEV event. Skips without a
database; fails under ``MSSP_ISOLATION_REQUIRED``.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from app.models.alert import Alert
from app.models.asset import Asset, AssetVulnerability
from app.services.retro_hunt.kev_exposure import check_exposure
from live_rls import bind_tenant
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

DSN = os.environ.get("DATABASE_URL", "")
REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").strip() not in ("", "0", "false")
TENANT = uuid.UUID("0e7b0000-0000-0000-0000-0000000038a1")
OTHER = uuid.UUID("0e7b0000-0000-0000-0000-0000000038a2")
CVE = "CVE-2024-3400"
NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
#: Spelled here rather than imported, so the test reads the behaviour and not
#: the constant: `kev_exposure.EXPOSED_ALERT_PRIORITY` must equal this.
EXPOSED_ALERT_PRIORITY = 85


@pytest_asyncio.fixture
async def db() -> AsyncIterator[AsyncSession]:
    if "postgres" not in DSN and not REQUIRED:
        pytest.skip("needs a live Postgres with the migration chain applied (integration.yml)")
    engine = create_async_engine(DSN)
    try:
        async with engine.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except Exception as exc:
        await engine.dispose()
        if REQUIRED:
            pytest.fail(f"MSSP_ISOLATION_REQUIRED is set and no database answered at DATABASE_URL: {exc}")
        pytest.skip(f"no database at DATABASE_URL ({type(exc).__name__})")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        for tid, slug in ((TENANT, "kev-alerts-a"), (OTHER, "kev-alerts-b")):
            await session.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, :n, :s) ON CONFLICT (id) DO NOTHING"),
                {"id": tid, "n": f"KEV alerts {slug}", "s": slug},
            )
        await session.commit()
        yield session
        await session.rollback()
        for tid in (TENANT, OTHER):
            await bind_tenant(session, tid)
            for table in (
                "alert_asset_correlations",
                "alerts",
                "retro_hunt_sightings",
                "aisoc_case_tasks",
                "aisoc_cases",
                "asset_vulnerabilities",
                "assets",
            ):
                await session.execute(text(f"DELETE FROM {table} WHERE tenant_id = :t"), {"t": tid})  # noqa: S608 - fixed names
            await session.commit()
    await engine.dispose()


def _alert(tenant: uuid.UUID, title: str, *, hosts: list[str] | None = None, ips: list[str] | None = None, **kw: object) -> Alert:
    created = kw.pop("created_at", NOW - timedelta(days=2))
    return Alert(
        tenant_id=tenant,
        title=title,
        severity="medium",
        status=kw.pop("status", "new"),
        priority=kw.pop("priority", 40),
        affected_hosts=hosts or [],
        affected_ips=ips or [],
        tags=[],
        case_id=kw.pop("case_id", None),
        event_time=created,
        first_seen=created,
        last_seen=created,
        created_at=created,
    )


async def _seed(db: AsyncSession) -> dict[str, uuid.UUID]:
    await bind_tenant(db, TENANT)
    fw = Asset(tenant_id=TENANT, name="FW-EDGE-01", fqdn="fw-edge-01.corp.example", ip_addresses=["10.0.0.1"], criticality="critical")
    db.add(fw)
    await db.flush()
    db.add(AssetVulnerability(tenant_id=TENANT, asset_id=fw.id, cve_id=CVE, title="PAN-OS GlobalProtect", source="scanner"))
    other_case = uuid.uuid4()
    await db.execute(
        text("INSERT INTO aisoc_cases (id, tenant_id, case_number, title, status) VALUES (:id, :t, :n, 'Existing', 'new')"),
        {"id": other_case, "t": TENANT, "n": f"EX-{other_case.hex[:8]}"},
    )
    alerts = {
        "by_name": _alert(TENANT, "Odd login on the firewall", hosts=["fw-edge-01"]),
        "by_fqdn": _alert(TENANT, "Config export", hosts=["FW-EDGE-01.corp.example"]),
        "by_ip": _alert(TENANT, "Outbound beacon", ips=["10.0.0.1"]),
        "already_high": _alert(TENANT, "Shell spawned", hosts=["fw-edge-01"], priority=95),
        "in_other_case": _alert(TENANT, "Known case", hosts=["fw-edge-01"], case_id=other_case),
        "closed": _alert(TENANT, "Closed one", hosts=["fw-edge-01"], status="closed"),
        "too_old": _alert(TENANT, "Last quarter", hosts=["fw-edge-01"], created_at=NOW - timedelta(days=45)),
        "other_host": _alert(TENANT, "Unrelated host", hosts=["ws-042"]),
    }
    db.add_all(alerts.values())
    await db.commit()
    await bind_tenant(db, OTHER)
    foreign = _alert(OTHER, "Same hostname, other tenant", hosts=["fw-edge-01"])
    db.add(foreign)
    await db.commit()
    ids = {k: a.id for k, a in alerts.items()}
    ids["foreign"] = foreign.id
    ids["other_case"] = other_case
    return ids


async def _row(db: AsyncSession, alert_id: uuid.UUID) -> tuple[int, list[str], uuid.UUID | None]:
    row = (await db.execute(text("SELECT priority, tags, case_id FROM alerts WHERE id = :i"), {"i": alert_id})).one()
    return int(row[0]), list(row[1] or []), row[2]


@pytest.mark.asyncio
async def test_open_alerts_on_exposed_assets_are_raised_linked_and_correlated(db: AsyncSession) -> None:
    ids = await _seed(db)
    await bind_tenant(db, TENANT)
    result = await check_exposure(db, tenant_id=TENANT, cve_id=CVE, feed_source="cisa_kev", now=NOW)
    await db.commit()

    assert result.exposed and result.case_id is not None

    for key in ("by_name", "by_fqdn", "by_ip"):
        priority, tags, case_id = await _row(db, ids[key])
        assert priority == EXPOSED_ALERT_PRIORITY, key
        assert f"kev:{CVE}" in tags, key
        assert case_id == result.case_id, key

    priority, _, case_id = await _row(db, ids["already_high"])
    assert priority == 95, "a higher priority must never be lowered"
    priority, _, case_id = await _row(db, ids["in_other_case"])
    assert case_id == ids["other_case"], "an alert already in a case must not be moved"
    assert priority == EXPOSED_ALERT_PRIORITY

    for key in ("closed", "too_old", "other_host", "foreign"):
        priority, tags, case_id = await _row(db, ids[key])
        assert f"kev:{CVE}" not in tags, key
        assert case_id is None, key

    correlations = (
        await db.execute(text("SELECT count(*) FROM alert_asset_correlations WHERE tenant_id = :t"), {"t": TENANT})
    ).scalar_one()
    assert correlations == 5

    description = (await db.execute(text("SELECT description FROM aisoc_cases WHERE id = :i"), {"i": result.case_id})).scalar_one()
    assert "Open alerts on these assets in the last 30 days: 5" in description
    assert result.alerts_linked == 5


@pytest.mark.asyncio
async def test_a_second_kev_event_changes_nothing_twice(db: AsyncSession) -> None:
    ids = await _seed(db)
    await bind_tenant(db, TENANT)
    first = await check_exposure(db, tenant_id=TENANT, cve_id=CVE, feed_source="cisa_kev", now=NOW)
    await db.commit()
    await bind_tenant(db, TENANT)
    second = await check_exposure(db, tenant_id=TENANT, cve_id=CVE, feed_source="cisa_kev", now=NOW + timedelta(hours=1))
    await db.commit()

    assert second.deduplicated and second.case_id is None
    _, tags, case_id = await _row(db, ids["by_name"])
    assert tags.count(f"kev:{CVE}") == 1
    assert case_id == first.case_id
    correlations = (
        await db.execute(text("SELECT count(*) FROM alert_asset_correlations WHERE tenant_id = :t"), {"t": TENANT})
    ).scalar_one()
    assert correlations == 5
