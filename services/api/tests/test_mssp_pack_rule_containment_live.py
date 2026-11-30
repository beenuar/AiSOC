"""Pack-rule containment against real Postgres (GHSA-269m-hc43-wpqm).

``test_mssp_pack_rule_containment.py`` grades the queries on SQLite; this
file repeats the advisory's arrangement against the schema the product
ships — the real foreign keys, the FORCE row-level security from migration
077, and the two-role split — and additionally replays migration 184's
DELETE to prove the data half: a link row planted *before* the write path
refused foreign rules is removed, and every legitimate row survives.

The planted link is inserted with raw SQL because the application now
refuses to create it; that is the point. Skips without a database rather
than passing without one; fails rather than skips under
``MSSP_ISOLATION_REQUIRED``.

One schema fact this file measured rather than assumed: the shipped
``detection_rules.tenant_id`` column is NOT NULL (001), so the ORM model's
"NULL = platform-wide rule" shape cannot exist as a row on a real
deployment — built-ins are served from the compiled corpus, not the table.
The containment predicate's built-in arm is therefore exercised on the
SQLite harness (which models the ORM contract) and unreachable here; this
file seeds only ownable rows.
"""

from __future__ import annotations

import os
import pathlib
import uuid

import pytest
import pytest_asyncio
from app.services.mssp_rule_resolver import assigned_pack_rule_ids, resolve_effective_rules
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

DSN = os.environ.get("DATABASE_URL", "")
MIGRATION_DSN = os.environ.get("DATABASE_MIGRATION_URL", "") or DSN
REQUIRED = os.environ.get("MSSP_ISOLATION_REQUIRED", "").strip() not in ("", "0", "false")

MIGRATION = pathlib.Path(__file__).resolve().parents[1] / "migrations" / "184_mssp_pack_rule_containment.sql"

PARENT = uuid.UUID("0e720000-0000-0000-0000-0000000000c1")
CHILD = uuid.UUID("0e720000-0000-0000-0000-0000000000c2")
VICTIM = uuid.UUID("0e720000-0000-0000-0000-0000000000c3")
PACK = uuid.UUID("0e720000-0000-0000-0000-0000000000c4")

VICTIM_RULE = uuid.UUID("0e720000-0000-0000-0000-0000000000c5")
PARENT_RULE = uuid.UUID("0e720000-0000-0000-0000-0000000000c6")

_RULE_SQL = text(
    """
    INSERT INTO detection_rules
        (id, tenant_id, name, rule_language, rule_body, category, status, severity, is_builtin)
    VALUES
        (:id, :tenant_id, :name, 'sigma', :body, 'credential_access', 'active', 'critical', :is_builtin)
    ON CONFLICT (id) DO NOTHING
    """
)


@pytest_asyncio.fixture
async def db():
    if "postgres" not in DSN and not REQUIRED:
        pytest.skip("needs a live Postgres with the migration chain applied (integration.yml)")
    engine = create_async_engine(DSN)
    try:
        async with engine.connect() as probe:
            await probe.execute(text("SELECT 1"))
    except Exception as exc:
        await engine.dispose()
        if REQUIRED:
            pytest.fail(f"MSSP_ISOLATION_REQUIRED is set and no database answered at DATABASE_URL: {type(exc).__name__}: {exc}")
        pytest.skip(f"no database at DATABASE_URL ({type(exc).__name__}) — runs in integration.yml")

    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        for tid, slug in ((PARENT, "packlink-parent"), (CHILD, "packlink-child"), (VICTIM, "packlink-victim")):
            await session.execute(
                text("INSERT INTO tenants (id, name, slug) VALUES (:id, :name, :slug) ON CONFLICT (id) DO NOTHING"),
                {"id": tid, "name": f"Pack containment {slug}", "slug": slug},
            )
        await session.execute(
            _RULE_SQL,
            {"id": VICTIM_RULE, "tenant_id": VICTIM, "name": "victim-only-live-7f3a", "body": "marker: VICTIM-LIVE", "is_builtin": False},
        )
        await session.execute(
            _RULE_SQL,
            {
                "id": PARENT_RULE,
                "tenant_id": PARENT,
                "name": "parent-curated-live-11b2",
                "body": "marker: PARENT-LIVE",
                "is_builtin": False,
            },
        )
        await session.execute(
            text(
                "INSERT INTO mssp_rule_packs (id, parent_tenant_id, name) VALUES (:id, :parent, 'containment-live')"
                " ON CONFLICT (id) DO NOTHING"
            ),
            {"id": PACK, "parent": PARENT},
        )
        await session.execute(
            text(
                "INSERT INTO mssp_rule_pack_assignments (id, pack_id, child_tenant_id, parent_tenant_id, enabled)"
                " VALUES (:id, :pack, :child, :parent, TRUE) ON CONFLICT DO NOTHING"
            ),
            {"id": uuid.uuid4(), "pack": PACK, "child": CHILD, "parent": PARENT},
        )
        # The planted foreign link, plus the two legitimate rows. Raw SQL on
        # purpose: the application's write path refuses the first one now.
        for rid in (VICTIM_RULE, PARENT_RULE):
            await session.execute(
                text("INSERT INTO mssp_rule_pack_rules (pack_id, rule_id) VALUES (:pack, :rule) ON CONFLICT DO NOTHING"),
                {"pack": PACK, "rule": rid},
            )
        await session.commit()

        yield session

        await session.rollback()
        await session.execute(text("DELETE FROM mssp_rule_pack_rules WHERE pack_id = :p"), {"p": PACK})
        await session.execute(text("DELETE FROM mssp_rule_pack_assignments WHERE pack_id = :p"), {"p": PACK})
        await session.execute(text("DELETE FROM mssp_rule_packs WHERE id = :p"), {"p": PACK})
        await session.execute(
            text("DELETE FROM detection_rules WHERE id IN (:a, :b)"),
            {"a": VICTIM_RULE, "b": PARENT_RULE},
        )
        await session.execute(
            text("DELETE FROM tenants WHERE id IN (:a, :b, :c)"),
            {"a": PARENT, "b": CHILD, "c": VICTIM},
        )
        await session.commit()
    await engine.dispose()


async def test_a_planted_foreign_link_stays_dark_on_the_real_schema(db) -> None:
    resolved = {r.id: r for r in await resolve_effective_rules(db, CHILD)}

    assert VICTIM_RULE not in resolved, "a planted cross-tenant link resolved through the pack branch"
    # Negative control: containment must not eat the legitimate rows.
    assert PARENT_RULE in resolved
    assert resolved[PARENT_RULE].source == "pack"


async def test_the_pack_id_surface_withholds_the_foreign_id(db) -> None:
    ids = await assigned_pack_rule_ids(db, CHILD)

    assert VICTIM_RULE not in ids
    assert PARENT_RULE in ids


async def test_migration_184_deletes_the_planted_link_and_nothing_else(db) -> None:
    """Replay the shipped DELETE as the role migrations actually run as.

    The link table carries FORCE row-level security; the policy's
    ``current_tenant_id() IS NULL`` arm is what lets an unbound migration
    session see every row, and this replay proves that with the real policy
    rather than asserting it from the migration's comment.
    """
    statements = [s.strip() for s in MIGRATION.read_text(encoding="utf-8").split(";")]
    deletes = [s for s in statements if s.upper().startswith("DELETE")]
    assert len(deletes) == 1, "migration 184 should contain exactly one DELETE"

    engine = create_async_engine(MIGRATION_DSN)
    try:
        async with engine.begin() as conn:
            await conn.execute(text(deletes[0]))
        async with engine.connect() as conn:
            rows = {r[0] for r in await conn.execute(text("SELECT rule_id FROM mssp_rule_pack_rules WHERE pack_id = :p"), {"p": PACK})}
    finally:
        await engine.dispose()

    assert VICTIM_RULE not in rows, "the planted foreign link survived the cleanup DELETE"
    assert PARENT_RULE in rows, "the cleanup DELETE removed a legitimate pack row"
