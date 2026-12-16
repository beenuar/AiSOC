"""Sharded connector scheduling against real Postgres.

One lease made one replica poll every connector for every tenant while the
others waited. Sharding spreads the work across replicas, and the property
the single lease exists for has to survive it: no shard, and so no
connector, is ever polled by two replicas at once. Every step below asserts
that, including while a replica joins and while one dies.

Skips when ``ISOLATION_LEASE_DSN`` is unset; the workflow that owns this
suite sets it unconditionally.
"""

from __future__ import annotations

import asyncio
import os
import uuid

import pytest
import pytest_asyncio

pytestmark = [
    pytest.mark.asyncio(loop_scope="module"),
    pytest.mark.skipif(
        not os.environ.get("ISOLATION_LEASE_DSN", "").strip(),
        reason="ISOLATION_LEASE_DSN is not set; this suite needs a live Postgres",
    ),
]

SHARDS = 8


def _dsn() -> str:
    value = os.environ.get("ISOLATION_LEASE_DSN", "").strip()
    return value.replace("postgresql://", "postgresql+asyncpg://", 1) if value.startswith("postgresql://") else value


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def engine():
    from sqlalchemy.ext.asyncio import create_async_engine

    eng = create_async_engine(_dsn())
    try:
        yield eng
    finally:
        await eng.dispose()


@pytest_asyncio.fixture(loop_scope="module")
async def prefix(engine):
    from sqlalchemy import text

    name = f"test-shards-{uuid.uuid4().hex[:12]}"
    yield name
    async with engine.begin() as conn:
        await conn.execute(text("DELETE FROM scheduler_leases WHERE starts_with(scope, :p)"), {"p": name})


def _replica(engine, prefix: str, holder: str, lease: float = 60.0):
    from app.leader_lease import ShardedLeases

    return ShardedLeases(engine, shards=SHARDS, prefix=prefix, holder=holder, lease=lease)


def _disjoint(*replicas) -> None:
    sets = [r.held for r in replicas]
    for i, a in enumerate(sets):
        for b in sets[i + 1 :]:
            assert not (a & b), f"a shard is polled by two replicas: {sets}"


async def test_a_lone_replica_takes_every_shard(engine, prefix) -> None:
    a = _replica(engine, prefix, "replica-a")
    await a.maintain()
    assert a.held == frozenset(range(SHARDS))


async def test_a_joining_replica_is_given_half_and_no_shard_is_ever_shared(engine, prefix) -> None:
    a = _replica(engine, prefix, "replica-a")
    b = _replica(engine, prefix, "replica-b")
    await a.maintain()
    assert len(a.held) == SHARDS

    for _ in range(4):
        await b.maintain()
        _disjoint(a, b)
        await a.maintain()
        _disjoint(a, b)

    assert len(a.held) == len(b.held) == SHARDS // 2
    assert a.held | b.held == frozenset(range(SHARDS))


async def test_a_dead_replicas_shards_are_taken_over_after_its_leases_expire(engine, prefix) -> None:
    a = _replica(engine, prefix, "replica-a", lease=2.0)
    b = _replica(engine, prefix, "replica-b", lease=2.0)
    for _ in range(4):
        await a.maintain()
        await b.maintain()
    assert len(a.held) == len(b.held) == SHARDS // 2

    # replica-a stops renewing. Until its leases expire, b may not take them.
    await b.maintain()
    _disjoint(a, b)
    assert len(b.held) == SHARDS // 2

    await asyncio.sleep(2.5)
    await b.maintain()
    assert b.held == frozenset(range(SHARDS)), "the surviving replica takes every expired shard"


async def test_every_connector_lands_in_exactly_one_replica(engine, prefix) -> None:
    from app.leader_lease import shard_of

    a = _replica(engine, prefix, "replica-a")
    b = _replica(engine, prefix, "replica-b")
    c = _replica(engine, prefix, "replica-c")
    for _ in range(5):
        for r in (a, b, c):
            await r.maintain()
            _disjoint(a, b, c)
    assert a.held | b.held | c.held == frozenset(range(SHARDS))
    connectors = [uuid.uuid4() for _ in range(300)]
    for cid in connectors:
        assert sum(r.owns(cid) for r in (a, b, c)) == 1
        assert shard_of(cid, SHARDS) == shard_of(str(cid), SHARDS)
