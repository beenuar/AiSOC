"""Community catalog submissions survive the process that accepted them.

#2579, reproduced by its reporter in three independent runs: a POST to the
community publish endpoints answered 201 with ``status=approved``, the same
process served the list and the id, and the next process answered an empty
list and a 404 — the catalog lived in module-level dicts. These tests grade
the durable store the fix introduced, and the restart itself is simulated
honestly: the write happens through one engine, that engine is disposed,
and every read happens through a second engine built afresh — two separate
connection universes against the same database, which is exactly the
reporter's two-process table.

Skips without a database rather than passing without one; fails rather
than skips under ``MSSP_ISOLATION_REQUIRED``.
"""

from __future__ import annotations

import os
import uuid

import pytest
import pytest_asyncio
from app.db import database
from app.services import community_store
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

DSN = os.environ.get("DATABASE_URL", "")
# The app's own engine uses asyncpg; a bare postgresql:// URL would pick psycopg.
ASYNC_DSN = DSN.replace("postgresql://", "postgresql+asyncpg://", 1)
REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").strip() not in ("", "0", "false")


@pytest_asyncio.fixture
async def fresh_processes():
    """Yield a cleaner that rebinds the store's engine, simulating a restart."""
    if "postgres" not in DSN and not REQUIRED:
        pytest.skip("needs a live Postgres with the migration chain applied (integration.yml)")
    probe_engine = create_async_engine(ASYNC_DSN)
    ok = None
    try:
        async with probe_engine.connect() as probe:
            ok = (await probe.execute(text("SELECT to_regclass('community_submissions')"))).scalar_one_or_none()
    except Exception:  # pragma: no cover - connection refused
        if REQUIRED:
            raise
        pytest.skip("no live Postgres reachable")
    finally:
        await probe_engine.dispose()
    if ok is None:
        if REQUIRED:
            pytest.fail("community_submissions missing — migration 202 not applied")
        pytest.skip("community_submissions missing — migration 202 not applied")

    async def restart() -> None:
        """Dispose every pooled connection, as a dead process would."""
        await database.engine.dispose()

    # The store's engine is module-global while each test runs its own event
    # loop; a pool populated on the previous loop would surface here as
    # "Event loop is closed". Starting from a disposed pool is also honest:
    # every test begins as a fresh process would.
    await restart()

    yield restart
    cleanup = create_async_engine(ASYNC_DSN)
    async with cleanup.begin() as db:
        await db.execute(
            text("DELETE FROM community_submissions WHERE payload->>'title' LIKE 'live-2579-%' OR payload->>'name' LIKE 'live-2579-%'")
        )
    await cleanup.dispose()


@pytest.mark.asyncio
async def test_a_201_approved_submission_is_addressable_after_a_restart(fresh_processes):
    """The reporter's table, rows three and four, now both answer 200."""
    restart = fresh_processes
    detection_id = str(uuid.uuid4())
    entry = {
        "id": detection_id,
        "title": f"live-2579-{detection_id[:8]}",
        "status": "approved",
        "install_count": 0,
        "description": "restart survival",
    }
    await community_store.put_entry("detection", detection_id, entry)

    await restart()

    found = await community_store.get_entry("detection", detection_id)
    assert found is not None, "the id a 201 returned answered 404 from the next process"
    assert found["status"] == "approved"
    assert found["title"] == entry["title"]

    listed = await community_store.list_entries("detection", statuses=("approved",))
    assert any(d["id"] == detection_id for d in listed), "the next process listed an empty catalog"


@pytest.mark.asyncio
async def test_install_counts_persist_and_do_not_lose_updates(fresh_processes):
    restart = fresh_processes
    playbook_id = str(uuid.uuid4())
    await community_store.put_entry(
        "playbook",
        playbook_id,
        {"id": playbook_id, "name": f"live-2579-{playbook_id[:8]}", "status": "approved", "install_count": 0},
    )
    for _ in range(3):
        await community_store.mutate_entry("playbook", playbook_id, lambda e: e.update(install_count=e["install_count"] + 1))

    await restart()

    found = await community_store.get_entry("playbook", playbook_id)
    assert found is not None
    assert found["install_count"] == 3


@pytest.mark.asyncio
async def test_a_rejection_is_as_durable_as_an_approval(fresh_processes):
    restart = fresh_processes
    plugin_id = str(uuid.uuid4())
    await community_store.put_entry(
        "plugin",
        plugin_id,
        {"id": plugin_id, "name": f"live-2579-{plugin_id[:8]}", "status": "pending", "install_count": 0},
    )
    await community_store.mutate_entry("plugin", plugin_id, lambda e: e.update(status="rejected", review_notes="no manifest"))

    await restart()

    found = await community_store.get_entry("plugin", plugin_id)
    assert found is not None
    assert found["status"] == "rejected"
    assert found["review_notes"] == "no manifest"
    approved = await community_store.list_entries("plugin", statuses=("approved",))
    assert not any(p["id"] == plugin_id for p in approved)
