"""Each intel feed is scored on what its indicators did in this deployment.

Drives `GET /api/v1/threat-intel/feed-value` through the shipped app as the
runtime role, against alerts carrying the `ti_hits` fusion stores, and checks
the suggestion for three feeds with different evidence:

* `feed-good` matched six alerts, five confirmed and one false positive;
* `feed-noisy` matched six alerts, all decided false positive or benign;
* `feed-silent` holds indicators that matched nothing.

and a fifth, `feed-stale`, whose newest indicator is 30 days old, for freshness.

A fourth tenant's alerts carry `feed-good` hits too, and must not count.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.asyncio

REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").lower() not in ("", "0", "false")


def _hits(source: str) -> str:
    return json.dumps(
        {
            "ti_source": "tenant_ioc_store",
            "ti_hits": [
                {"ioc_type": "ip", "value": "203.0.113.7", "source": source},
                # A second indicator from the same feed on the same alert is
                # still one match for that feed.
                {"ioc_type": "domain", "value": "bad.example", "source": source},
            ],
        }
    )


@pytest_asyncio.fixture
async def api(request):
    dsn = os.environ.get("DATABASE_MIGRATION_URL") or os.environ.get("DATABASE_URL", "")
    if "postgres" not in dsn:
        if REQUIRED:
            pytest.fail("needs live PostgreSQL with the API migration chain")
        pytest.skip("needs live PostgreSQL with the API migration chain (integration.yml)")
    owner = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    try:
        async with owner.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await owner.dispose()
        if REQUIRED:
            pytest.fail(f"no database answered: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database ({type(exc).__name__})")

    from app.api.v1.deps import CurrentUser, get_current_user
    from app.db.database import engine as app_engine
    from app.main import app

    tenant, other = uuid.uuid4(), uuid.uuid4()
    async with owner.begin() as conn:
        for t in (tenant, other):
            await conn.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, 'feed value', :slug)"), {"id": t, "slug": f"fv-{t.hex}"}
            )
        await conn.execute(
            text("INSERT INTO threat_intel_feeds (tenant_id, name, feed_type, last_polled_at) VALUES (:t, 'feed-empty', 'taxii', now())"),
            {"t": tenant},
        )
        for source, n in (("feed-good", 3), ("feed-noisy", 2), ("feed-silent", 4)):
            for i in range(n):
                await conn.execute(
                    text("INSERT INTO threat_intel_iocs (tenant_id, ioc_type, value, source) VALUES (:t, 'ip', :v, :s)"),
                    {"t": tenant, "v": f"198.51.100.{i}-{source}", "s": source},
                )
        await conn.execute(
            text(
                "INSERT INTO threat_intel_iocs (tenant_id, ioc_type, value, source, false_positive) "
                "VALUES (:t, 'domain', 'cdn.example', 'feed-noisy', true)"
            ),
            {"t": tenant},
        )
        rows = [(tenant, "feed-good", "true_positive")] * 5 + [(tenant, "feed-good", "false_positive")]
        rows += [(tenant, "feed-noisy", "false_positive")] * 4 + [(tenant, "feed-noisy", "benign")] * 2
        rows += [(other, "feed-good", "false_positive")] * 6
        for t, source, disposition in rows:
            await conn.execute(
                text("INSERT INTO alerts (tenant_id, title, disposition, enrichment_data) VALUES (:t, 'ti match', :d, CAST(:e AS jsonb))"),
                {"t": t, "d": disposition, "e": _hits(source)},
            )
        # A feed that stopped delivering a month ago.
        await conn.execute(
            text(
                "INSERT INTO threat_intel_iocs (tenant_id, ioc_type, value, source, first_seen, last_seen, created_at, updated_at) "
                "VALUES (:t, 'ip', '192.0.2.44', 'feed-stale', now() - interval '40 days', now() - interval '30 days', "
                "now() - interval '40 days', now() - interval '30 days')"
            ),
            {"t": tenant},
        )
        # Outside the window: must not count.
        await conn.execute(
            text(
                "INSERT INTO alerts (tenant_id, title, disposition, enrichment_data, created_at) "
                "VALUES (:t, 'old match', 'true_positive', CAST(:e AS jsonb), now() - interval '90 days')"
            ),
            {"t": tenant, "e": _hits("feed-silent")},
        )

    principal = CurrentUser(
        user_id=uuid.uuid4(),
        tenant_id=tenant,
        role="analyst",
        email="feeds@example.test",
        resolved_permissions=frozenset(getattr(request, "param", {"threat_intel:read"})),
    )
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: principal
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
            yield client
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous
        await app_engine.dispose()
        async with owner.begin() as conn:
            for t in (tenant, other):
                for table in ("alerts", "threat_intel_iocs", "threat_intel_feeds", "threat_actors"):
                    await conn.execute(text(f"DELETE FROM {table} WHERE tenant_id = :t"), {"t": t})
        await owner.dispose()


async def _feeds(client) -> dict[str, dict]:
    response = await client.get("/api/v1/threat-intel/feed-value", params={"days": 30})
    assert response.status_code == 200, response.text
    return {f["source"]: f for f in response.json()["feeds"]}


async def test_a_feed_whose_matches_are_confirmed_is_kept(api) -> None:
    good = (await _feeds(api))["feed-good"]
    assert good["alerts_matched"] == 6, "another tenant's matches leaked in, or one alert counted twice"
    assert (good["alerts_confirmed"], good["alerts_noise"]) == (5, 1)
    assert good["precision"] == pytest.approx(5 / 6, abs=0.001)
    assert good["suggestion"] == "keep"


async def test_a_feed_whose_matches_are_all_noise_is_a_retire_candidate(api) -> None:
    noisy = (await _feeds(api))["feed-noisy"]
    assert noisy["alerts_noise"] == 6
    assert noisy["precision"] == 0.0
    assert noisy["indicators_marked_false_positive"] == 1
    assert noisy["suggestion"] == "retire_candidate"


async def test_a_feed_that_matched_nothing_in_the_window_is_a_retire_candidate(api) -> None:
    silent = (await _feeds(api))["feed-silent"]
    assert silent["alerts_matched"] == 0, "a match from 90 days ago was counted in a 30-day window"
    assert silent["indicators"] == 4
    assert silent["precision"] is None
    assert silent["suggestion"] == "retire_candidate"


async def test_a_subscribed_feed_with_no_indicators_says_so(api) -> None:
    empty = (await _feeds(api))["feed-empty"]
    assert empty["subscribed"] is True
    assert empty["suggestion"] == "check_ingest"


async def test_each_feed_says_how_fresh_its_indicators_are(api) -> None:
    feeds = await _feeds(api)
    assert feeds["feed-good"]["freshness"] == "fresh"
    assert feeds["feed-good"]["days_since_last_indicator"] == 0
    stale = feeds["feed-stale"]
    assert stale["freshness"] == "stale", "a feed silent for 30 days read as fresh"
    assert stale["days_since_last_indicator"] == 30
    assert datetime.fromisoformat(stale["last_indicator_at"]).tzinfo is not None
    empty = feeds["feed-empty"]
    assert empty["freshness"] == "no_indicators"
    assert empty["last_indicator_at"] is None and empty["days_since_last_indicator"] is None
    assert datetime.fromisoformat(empty["last_polled_at"]).tzinfo is not None


async def test_the_stale_threshold_is_the_callers(api) -> None:
    response = await api.get("/api/v1/threat-intel/feed-value", params={"days": 30, "stale_after_days": 45})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["stale_after_days"] == 45
    assert {f["source"]: f for f in body["feeds"]}["feed-stale"]["freshness"] == "fresh"


async def test_too_few_decided_matches_is_not_a_precision(api) -> None:
    """The same feeds over a window too short to hold enough decisions."""
    from app.services.intel_feed_value import _judge

    precision, note, suggestion, _ = _judge(indicators=3, matched=4, decided=4, confirmed=4, noise=0, days=30)
    assert precision is None
    assert note.startswith("not measured")
    assert suggestion == "watch"


@pytest.mark.parametrize("api", [{"threat_intel:read", "threat_intel:write"}], indirect=True)
@pytest.mark.parametrize("resource", ["feeds", "actors"])
async def test_registered_rows_return_timestamps_on_create_and_list(api, resource):
    path = f"/api/v1/threat-intel/{resource}"
    payload = {"name": "Registered fixture"}
    if resource == "feeds":
        payload["feed_type"] = "taxii"
    response = await api.post(path, json=payload)
    assert response.status_code == 201
    created = response.json()
    assert datetime.fromisoformat(created["created_at"]).tzinfo is not None
    listed = await api.get(path)
    assert listed.status_code == 200
    assert next(r for r in listed.json() if r["id"] == created["id"]) == created
    if resource == "feeds":
        assert created["last_polled_at"] is None
        polled = next(r for r in listed.json() if r["name"] == "feed-empty")
        assert datetime.fromisoformat(polled["last_polled_at"]).tzinfo is not None
        deleted = await api.delete(f"{path}/{created['id']}")
        assert deleted.status_code == 204
        assert all(r["id"] != created["id"] for r in (await api.get(path)).json())
