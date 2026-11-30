"""A pack may only publish rules its parent owns, or platform built-ins.

GHSA-269m-hc43-wpqm: ``mssp_rule_pack_rules.rule_id`` is a plain foreign key,
and ``add_rule_to_pack`` checked only that the referenced rule *existed* — so
a parent-tenant user who learned a foreign rule's UUID could link another
tenant's rule into a pack they own, assign the pack to their own child, and
read the rule back: name/severity/category through the effective-rules
preview, and the full ``rule_body`` plus owner ``tenant_id`` through the
child's ``GET /api/v1/rules``.

The write path now refuses foreign rules
(``tests/test_mssp_cross_tenant_authz.py``), but a link row planted before
that fix would still be in the table, so both read paths apply the same
containment predicate. These tests grade the *SQL*: the resolver's own suite
drives a mocked session that answers any join with whatever rows the test
feeds it, which is exactly how the missing predicate stayed invisible. Here
the queries execute against a real engine, and the planted link is a real
row. ``test_mssp_pack_rule_containment_live.py`` repeats the seed against a
real Postgres with the full migration chain and additionally replays the
cleanup migration's DELETE.

Every leak assertion fails against the pre-fix queries; the controls (the
parent's own rule and the built-in still resolve, the victim still sees its
own rule) pin that the predicate contains rather than over-filters.
"""

from __future__ import annotations

import uuid

import pytest_asyncio
from app.api.v1.deps import CurrentUser, get_current_user
from app.api.v1.endpoints.detection_rules import router as rules_router
from app.db.database import Base, get_db
from app.models.detection_rule import DetectionRule
from app.models.mssp import (
    MSSPRuleOverride,
    MSSPRulePack,
    MSSPRulePackAssignment,
    MSSPRulePackRule,
)
from app.services.mssp_rule_resolver import assigned_pack_rule_ids, resolve_effective_rules
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.ext.compiler import compiles

PARENT = uuid.UUID("aaaaaaaa-0000-0000-0000-0000000000a1")
CHILD = uuid.UUID("aaaaaaaa-0000-0000-0000-0000000000a2")
VICTIM = uuid.UUID("aaaaaaaa-0000-0000-0000-0000000000a3")
PACK = uuid.UUID("aaaaaaaa-0000-0000-0000-0000000000a4")

VICTIM_MARKER = "victim-only-credential-access-7f3a"
PARENT_MARKER = "parent-curated-lateral-movement-11b2"


@compiles(JSONB, "sqlite")
def _jsonb_sqlite(_type_, _compiler_, **_kw_):
    return "TEXT"


@compiles(PgUUID, "sqlite")
def _uuid_sqlite(_type_, _compiler_, **_kw_):
    return "CHAR(36)"


def _rule(*, tenant_id: uuid.UUID | None, name: str, is_builtin: bool = False) -> DetectionRule:
    return DetectionRule(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name=name,
        rule_language="sigma",
        rule_body=f"title: {name}\ndetection:\n  selection:\n    EventID: 4625\n  condition: selection\n",
        category="credential_access",
        severity="critical",
        status="active",
        is_builtin=is_builtin,
    )


@pytest_asyncio.fixture
async def session_factory():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(
            Base.metadata.create_all,
            tables=[
                DetectionRule.__table__,
                MSSPRulePack.__table__,
                MSSPRulePackAssignment.__table__,
                MSSPRulePackRule.__table__,
                MSSPRuleOverride.__table__,
            ],
        )
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest_asyncio.fixture
async def seeded(session_factory):
    """The advisory's exact arrangement, plus the two legitimate pack rows.

    The victim's rule is linked into the parent's pack by inserting the link
    row directly — the write path refuses it now, and the point of these
    tests is that a row which nevertheless exists stays dark.
    """
    victim_rule = _rule(tenant_id=VICTIM, name=VICTIM_MARKER)
    parent_rule = _rule(tenant_id=PARENT, name=PARENT_MARKER)
    builtin_rule = _rule(tenant_id=None, name="platform-builtin-persistence", is_builtin=True)

    async with session_factory() as s:
        s.add_all([victim_rule, parent_rule, builtin_rule])
        s.add(MSSPRulePack(id=PACK, parent_tenant_id=PARENT, name="curated"))
        s.add(
            MSSPRulePackAssignment(
                pack_id=PACK,
                child_tenant_id=CHILD,
                parent_tenant_id=PARENT,
                enabled=True,
            )
        )
        s.add_all(
            [
                MSSPRulePackRule(pack_id=PACK, rule_id=victim_rule.id),
                MSSPRulePackRule(pack_id=PACK, rule_id=parent_rule.id),
                MSSPRulePackRule(pack_id=PACK, rule_id=builtin_rule.id),
            ]
        )
        await s.commit()

    return {"victim": victim_rule.id, "parent": parent_rule.id, "builtin": builtin_rule.id}


class TestResolverContainment:
    async def test_a_planted_foreign_link_does_not_resolve(self, session_factory, seeded) -> None:
        async with session_factory() as s:
            resolved = {r.id for r in await resolve_effective_rules(s, CHILD)}

        assert seeded["victim"] not in resolved

    async def test_the_parents_own_rule_and_the_builtin_still_resolve(self, session_factory, seeded) -> None:
        """The containment predicate must not eat the legitimate pack rows."""
        async with session_factory() as s:
            resolved = {r.id: r for r in await resolve_effective_rules(s, CHILD)}

        assert seeded["parent"] in resolved
        assert resolved[seeded["parent"]].source == "pack"
        assert seeded["builtin"] in resolved

    async def test_assigned_pack_rule_ids_withholds_the_foreign_id(self, session_factory, seeded) -> None:
        async with session_factory() as s:
            ids = await assigned_pack_rule_ids(s, CHILD)

        assert ids == {seeded["parent"], seeded["builtin"]}


@pytest_asyncio.fixture
async def client(session_factory):
    """The real router behind a real ASGI app, caller switchable per request.

    Calling the handler as a function leaves every ``Query(...)`` default
    unresolved; the transport is what production runs.
    """
    app = FastAPI()
    app.include_router(rules_router, prefix="/api/v1")

    caller = {"tenant_id": CHILD}

    def _current_user() -> CurrentUser:
        return CurrentUser(
            user_id=uuid.UUID("bbbbbbbb-0000-0000-0000-0000000000b1"),
            tenant_id=caller["tenant_id"],
            role="admin",
            email="analyst@example.com",
        )

    async def _override_db():
        async with session_factory() as db:
            try:
                yield db
                await db.commit()
            except Exception:
                await db.rollback()
                raise

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_user] = _current_user
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://rules.test") as http:
        yield http, caller


class TestChildRuleLibraryThroughTheRealTransport:
    """The sharper half of the leak: ``GET /api/v1/rules`` returned the full
    ``rule_body`` and owner ``tenant_id`` of the planted rule to any user of
    the assigned child tenant."""

    async def test_the_planted_rule_is_absent_from_the_childs_library(self, client, seeded) -> None:
        """Pack rows are appended to every page regardless of the search
        term (search filters only the catalogue half), so the assertion is
        the foreign row's absence, not an empty page. Pre-fix this returned
        the victim's id, full ``rule_body`` and owner ``tenant_id``."""
        http, _ = client
        resp = await http.get(
            "/api/v1/rules",
            params={"search": VICTIM_MARKER, "include_builtin": "false"},
        )
        assert resp.status_code == 200
        rows = resp.json()
        assert str(seeded["victim"]) not in {row["id"] for row in rows}
        assert all(VICTIM_MARKER not in row["name"] for row in rows)

    async def test_the_legitimate_pack_rule_still_reaches_the_child(self, client, seeded) -> None:
        """Control for the assertion above: the same search path, the same
        pack machinery, one row difference — ownership."""
        http, _ = client
        resp = await http.get(
            "/api/v1/rules",
            params={"search": PARENT_MARKER, "include_builtin": "false"},
        )
        assert resp.status_code == 200
        ids = {row["id"] for row in resp.json()}
        assert str(seeded["parent"]) in ids

    async def test_the_victim_still_sees_its_own_rule(self, client, seeded) -> None:
        """Second control: the search is capable of finding the marker, so
        the empty answer above is containment, not a broken filter."""
        http, caller = client
        caller["tenant_id"] = VICTIM
        try:
            resp = await http.get(
                "/api/v1/rules",
                params={"search": VICTIM_MARKER, "include_builtin": "false"},
            )
        finally:
            caller["tenant_id"] = CHILD
        assert resp.status_code == 200
        ids = {row["id"] for row in resp.json()}
        assert str(seeded["victim"]) in ids
