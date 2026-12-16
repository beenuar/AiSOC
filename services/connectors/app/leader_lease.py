"""Leader election for the connector scheduler (parity 6.8 / depth 4.5).

Why it is needed
----------------
``ConnectorScheduler`` adds one APScheduler job per enabled connector
instance, in process. Two replicas therefore each run every job: every
vendor is polled twice on every cycle. On a rate-limited vendor API that
is worse than duplication, because the second replica's poll is what gets
throttled and a throttled connector looks identical to one whose
credentials have expired.

Without this, `connectors` has to be pinned to one replica — which the
Helm chart does — and a deployment that scales it for availability
silently doubles its vendor call volume.

The mechanism, and the one thing that makes it correct
------------------------------------------------------
``UPDATE scheduler_leases SET ... WHERE scope = :scope AND expires_at < now()``.

Postgres takes a row lock on the UPDATE, so a second challenger blocks
until the first commits and then re-evaluates the predicate against the
committed row — finding a fresh expiry, matching nothing, and learning
that it lost. A SELECT followed by an unconditional UPDATE has no such
re-evaluation: both challengers read an expired lease and both become
leader. That distinction is the whole of this module, and
``tests/isolation/test_scheduler_lease_live.py`` proves it with two
interleaved transactions rather than with a race, because a race between
two coroutines on one loop passes under the broken implementation as
well.

What a lost lease means
-----------------------
A follower does not poll. A leader that fails to renew **stops polling
before its lease expires**, not after: the renewal deadline is earlier
than the expiry by a margin, so there is a window in which the old leader
has stopped and no new one has started. That gap is deliberate. Polling
twice is worse than polling late — late costs one cycle, twice costs the
vendor's rate limit — and a design that overlaps instead would have to
assume the two clocks agree.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import math
import os
import socket
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

logger = logging.getLogger(__name__)

#: The scope this scheduler leads. One row per scope, so a future second
#: scheduler does not contend with this one.
CONNECTOR_SCHEDULER_SCOPE = "connector-scheduler"

#: How long a lease is valid once taken. Long enough that an ordinary
#: garbage-collection pause or a slow query does not lose it; short enough
#: that a replica which dies is replaced within a poll cycle. The default
#: poll cadence is five minutes, so a 90-second lease means at most one
#: missed cycle.
DEFAULT_LEASE_SECONDS = 90.0

#: How often the holder renews. A third of the lease, so two consecutive
#: renewals can fail before the lease is lost — one failed renewal is a
#: transient database blip and should not cause a leadership change.
#:
#: The relation is what matters, not either number: renewal must be
#: strictly less than the lease with room for at least two attempts. A
#: test asserts the relation rather than the values, because two constants
#: describing one budget and drifting apart is how this repository came to
#: have a retry capped at a sixth of its own window.
RENEW_FRACTION = 1.0 / 3.0

_ENABLED_ENV = "AISOC_SCHEDULER_LEADER_ELECTION"
_LEASE_ENV = "AISOC_SCHEDULER_LEASE_SECONDS"


def election_enabled() -> bool:
    """Whether to elect at all.

    Off by default. A single-replica deployment — which is every Compose
    install and the chart's own default — gains nothing from an election
    and would gain a new way to fail to start if Postgres is slow. The
    Helm values turn it on, because that is where a second replica is
    possible.
    """
    return os.environ.get(_ENABLED_ENV, "false").strip().lower() in {"1", "true", "yes"}


def lease_seconds() -> float:
    raw = os.environ.get(_LEASE_ENV, "").strip()
    if not raw:
        return DEFAULT_LEASE_SECONDS
    try:
        value = float(raw)
    except ValueError:
        logger.error("scheduler.lease.bad_duration value=%r using=%s", raw, DEFAULT_LEASE_SECONDS)
        return DEFAULT_LEASE_SECONDS
    # A lease shorter than two renewal intervals cannot survive one failed
    # renewal, which turns every database blip into a leadership change.
    if value < 10.0:
        logger.error("scheduler.lease.too_short value=%s using=%s", value, DEFAULT_LEASE_SECONDS)
        return DEFAULT_LEASE_SECONDS
    return value


def renew_interval(lease: float) -> float:
    return lease * RENEW_FRACTION


def holder_identity() -> str:
    """Who this process is, for the log.

    The pod name when Kubernetes supplies one, the hostname otherwise.
    Never compared for correctness except by the holder renewing its own
    lease; a lease is held by whoever last satisfied the predicate, not by
    whoever has the right name.
    """
    for env in ("POD_NAME", "HOSTNAME"):
        value = os.environ.get(env, "").strip()
        if value:
            return value
    with contextlib.suppress(OSError):
        return socket.gethostname()
    return "unknown"


@dataclass
class LeaseState:
    held: bool
    holder: str
    term: int
    expires_at: datetime | None


#: Taking a lease nobody holds, or one that has expired. `fenced_at`
#: increments only here, never on renewal, so the term counts leadership
#: changes rather than heartbeats.
_ACQUIRE_SQL = text(
    """
    INSERT INTO scheduler_leases (scope, holder, fenced_at, acquired_at, renewed_at, expires_at)
    VALUES (:scope, :holder, 1, now(), now(), now() + make_interval(secs => :lease))
    ON CONFLICT (scope) DO UPDATE
       SET holder      = EXCLUDED.holder,
           fenced_at   = scheduler_leases.fenced_at + 1,
           acquired_at = now(),
           renewed_at  = now(),
           expires_at  = now() + make_interval(secs => :lease)
     WHERE scheduler_leases.expires_at < now()
    RETURNING fenced_at, expires_at
    """
)

#: Renewing. Conditional on still being the holder *and* on the lease not
#: having already lapsed: a process that was paused past its expiry must
#: not resume and renew a lease someone else has taken.
_RENEW_SQL = text(
    """
    UPDATE scheduler_leases
       SET renewed_at = now(),
           expires_at = now() + make_interval(secs => :lease)
     WHERE scope = :scope
       AND holder = :holder
       AND expires_at >= now()
    RETURNING fenced_at, expires_at
    """
)

#: Releasing on a clean shutdown, so a rolling restart does not wait out
#: the whole lease with nobody polling.
_RELEASE_SQL = text(
    """
    UPDATE scheduler_leases
       SET expires_at = now()
     WHERE scope = :scope AND holder = :holder
    """
)


class LeaderLease:
    """Acquire, renew and release one scope's lease."""

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        scope: str = CONNECTOR_SCHEDULER_SCOPE,
        holder: str | None = None,
        lease: float | None = None,
    ) -> None:
        self._engine = engine
        self._scope = scope
        self._holder = holder or holder_identity()
        self._lease = lease if lease is not None else lease_seconds()
        self._term = 0
        self._held = False

    @property
    def holder(self) -> str:
        return self._holder

    @property
    def lease_seconds(self) -> float:
        return self._lease

    @property
    def renew_after(self) -> float:
        return renew_interval(self._lease)

    @property
    def held(self) -> bool:
        return self._held

    @property
    def term(self) -> int:
        return self._term

    async def acquire(self) -> bool:
        """Try to become leader. Returns whether this process now leads."""
        async with self._engine.begin() as conn:
            row = (await conn.execute(_ACQUIRE_SQL, {"scope": self._scope, "holder": self._holder, "lease": self._lease})).first()
        if row is None:
            self._held = False
            return False
        self._term = int(row[0])
        self._held = True
        logger.info(
            "scheduler.lease.acquired scope=%s holder=%s term=%s expires=%s",
            self._scope,
            self._holder,
            self._term,
            row[1],
        )
        return True

    async def renew(self) -> bool:
        """Extend the lease. Returns whether it is still held.

        A ``False`` here is a leadership loss and the caller must stop
        scheduling. It is not an error to retry past: the lease has gone
        to someone else, or this process was paused past its own expiry,
        and continuing to poll in either case is the double-poll this
        exists to prevent.
        """
        async with self._engine.begin() as conn:
            row = (await conn.execute(_RENEW_SQL, {"scope": self._scope, "holder": self._holder, "lease": self._lease})).first()
        if row is None:
            if self._held:
                logger.warning(
                    "scheduler.lease.lost scope=%s holder=%s term=%s — stopping scheduling",
                    self._scope,
                    self._holder,
                    self._term,
                )
            self._held = False
            return False
        self._held = True
        return True

    async def release(self) -> None:
        """Give the lease up on a clean shutdown.

        Best effort and never raising: a shutdown path that can fail is a
        shutdown path that leaves a pod terminating. The worst case is the
        lease expiring on its own, which is the same outcome one lease
        period later.
        """
        try:
            async with self._engine.begin() as conn:
                await conn.execute(_RELEASE_SQL, {"scope": self._scope, "holder": self._holder})
        except Exception as exc:  # noqa: BLE001 — see the docstring
            logger.warning("scheduler.lease.release_failed scope=%s error=%s", self._scope, exc)
        finally:
            self._held = False

    async def state(self) -> LeaseState:
        """What readiness reports.

        A follower is healthy. The thing worth surfacing is *which* it is,
        because a deployment where every replica is a follower — which a
        clock skew or a stuck row can produce — is one where nothing is
        polling, and every replica reporting 200 is how that stays
        invisible.
        """
        async with self._engine.connect() as conn:
            row = (
                await conn.execute(
                    text("SELECT holder, fenced_at, expires_at FROM scheduler_leases WHERE scope = :scope"),
                    {"scope": self._scope},
                )
            ).first()
        if row is None:
            return LeaseState(held=False, holder="", term=0, expires_at=None)
        expires = row[2]
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        return LeaseState(
            held=row[0] == self._holder and expires is not None and expires > datetime.now(UTC),
            holder=str(row[0]),
            term=int(row[1]),
            expires_at=expires,
        )


def lease_is_longer_than_two_renewals(lease: float) -> bool:
    """The relation the two constants have to keep.

    Asserted by a test rather than left to the numbers: two constants
    describing one budget and drifting apart is how this repository came
    to have a documented retry capped at a sixth of its own window.
    """
    return lease > 2 * renew_interval(lease) + timedelta(seconds=0).total_seconds()


# ---------------------------------------------------------------------------
# Sharded scheduling
# ---------------------------------------------------------------------------
#
# One lease means one replica polls every connector for every tenant while the
# others wait, which caps a multi-tenant deployment at one process however
# many replicas run. Sharding keeps the one property the single lease exists
# for — no connector is ever polled by two replicas — and spreads the work:
#
# * Each connector belongs to exactly one shard, by a stable hash of its id.
# * Each shard is its own lease row, taken with the same conditional UPDATE
#   as the single lease, so two replicas can never hold one shard.
# * Each replica also keeps a membership row, and holds at most its fair share
#   (shards divided by live members, rounded up). A replica over its share
#   releases the excess; one under it takes expired shards. A new replica is
#   therefore given work as the others shed it, and a dead replica's shards
#   are taken over once its leases expire.
#
# AISOC_SCHEDULER_SHARDS=1, the default, is exactly the single lease above:
# same scope name, same rows, no membership table traffic.

_SHARDS_ENV = "AISOC_SCHEDULER_SHARDS"
MAX_SHARDS = 256
_MEMBER_INFIX = "/member/"
_SHARD_INFIX = "/shard-"


def shard_count() -> int:
    raw = os.environ.get(_SHARDS_ENV, "").strip()
    if not raw:
        return 1
    try:
        value = int(raw)
    except ValueError:
        logger.error("scheduler.shards.bad_value value=%r using=1", raw)
        return 1
    if value < 1 or value > MAX_SHARDS:
        logger.error("scheduler.shards.out_of_range value=%s using=1", value)
        return 1
    return value


def shard_of(connector_id: object, shards: int) -> int:
    """The shard a connector belongs to. Stable across processes and restarts.

    SHA-256 rather than ``hash()``, which is salted per process: two replicas
    disagreeing about which shard a connector is in would both poll it.
    """
    if shards <= 1:
        return 0
    digest = hashlib.sha256(str(connector_id).encode()).digest()
    return int.from_bytes(digest[:8], "big") % shards


def shard_scope(index: int, shards: int, *, prefix: str = CONNECTOR_SCHEDULER_SCOPE) -> str:
    return prefix if shards <= 1 else f"{prefix}{_SHARD_INFIX}{index}"


_LIVE_MEMBERS_SQL = text(
    """
    SELECT count(*) FROM scheduler_leases
     WHERE starts_with(scope, :prefix) AND expires_at > now()
    """
)


class ShardedLeases:
    """Hold a fair share of ``shards`` leases, and only ever a shard nobody else holds."""

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        shards: int,
        prefix: str = CONNECTOR_SCHEDULER_SCOPE,
        holder: str | None = None,
        lease: float | None = None,
    ) -> None:
        if shards < 1:
            raise ValueError("shards must be at least 1")
        self._engine = engine
        self._shards = shards
        self._prefix = prefix
        self._holder = holder or holder_identity()
        self._lease_s = lease if lease is not None else lease_seconds()
        self._member = LeaderLease(engine, scope=f"{prefix}{_MEMBER_INFIX}{self._holder}", holder=self._holder, lease=self._lease_s)
        self._leases = [
            LeaderLease(engine, scope=shard_scope(i, shards, prefix=prefix), holder=self._holder, lease=self._lease_s)
            for i in range(shards)
        ]
        # Where this replica starts looking for a free shard, so replicas
        # starting together do not all reach for shard 0 first.
        self._start = int.from_bytes(hashlib.sha256(self._holder.encode()).digest()[:4], "big") % shards
        # Shards being given up: still held and renewed, no longer polled.
        # They are released on the next tick, after the scheduler has dropped
        # their jobs, so the next holder cannot start while this one polls.
        self._draining: set[int] = set()

    @property
    def shards(self) -> int:
        return self._shards

    @property
    def holder(self) -> str:
        return self._holder

    @property
    def renew_after(self) -> float:
        return renew_interval(self._lease_s)

    @property
    def held(self) -> frozenset[int]:
        """Shards this replica polls: held, and not being given up."""
        return frozenset(i for i, lease in enumerate(self._leases) if lease.held and i not in self._draining)

    def owns(self, connector_id: object) -> bool:
        return shard_of(connector_id, self._shards) in self.held

    async def live_members(self) -> int:
        async with self._engine.connect() as conn:
            row = (await conn.execute(_LIVE_MEMBERS_SQL, {"prefix": f"{self._prefix}{_MEMBER_INFIX}"})).first()
        return int(row[0]) if row is not None else 0

    async def fair_share(self) -> int:
        return math.ceil(self._shards / max(1, await self.live_members()))

    async def maintain(self) -> bool:
        """Renew, shed or take shards. Returns whether the held set changed."""
        before = self.held
        # Membership first, so this replica is counted in its own share.
        # A restart under the same name finds its own unexpired row, which
        # acquire refuses and renew accepts.
        if not (self._member.held and await self._member.renew()) and not await self._member.acquire():
            await self._member.renew()
        # Release what was set aside last tick; the scheduler has dropped
        # those jobs since.
        for index in sorted(self._draining):
            await self._leases[index].release()
        self._draining.clear()
        for lease in self._leases:
            if lease.held:
                await lease.renew()
        fair = await self.fair_share()
        held = sorted(self.held, reverse=True)
        self._draining.update(held[: max(0, len(held) - fair)])
        for step in range(self._shards):
            if len(self.held) >= fair:
                break
            lease = self._leases[(self._start + step) % self._shards]
            if not lease.held:
                await lease.acquire()
        after = self.held
        if after != before:
            logger.info(
                "scheduler.shards.changed holder=%s held=%s fair_share=%s shards=%s",
                self._holder,
                sorted(after),
                fair,
                self._shards,
            )
        return after != before

    async def release_all(self) -> None:
        for lease in self._leases:
            if lease.held:
                await lease.release()
        await self._member.release()
