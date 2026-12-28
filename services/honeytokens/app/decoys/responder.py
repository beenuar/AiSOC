"""The decoy responder: what answers when an agent touches a decoy.

A separate ASGI app on a separate port from the token API
(``HONEYTOKEN_DECOY_PORT``, started by ``serve.py decoys``). The token API is
authenticated and private; this is reachable by whoever the customer's
reverse proxy sends to it, which is the point, so the two never share a
listener and nothing in this module can reach a token route.

Per request:

1. Resolve the host and client address. ``X-Forwarded-Host`` and
   ``X-Forwarded-For`` are believed only from a peer inside
   ``HONEYTOKEN_DECOY_TRUSTED_PROXIES``: from anyone else they would let an
   attacker choose the address recorded against them.
2. Find the decoy that owns ``(host, path)`` in an in-memory index re-read
   from Postgres every ``decoy_index_refresh_seconds``. No decoy: a plain
   404 and no trip, so the responder cannot be used to raise alerts about
   paths nobody planted.
3. Record the touch through :func:`app.services.trips.record_trip`, the same
   journalled path every trip takes. One agent hammering one decoy raises
   one alert per ``decoy_realert_seconds``; every touch is still recorded,
   up to a cap, because hit counts are how a decoy is judged.
4. Answer with :func:`app.decoys.catalog.render`. Pages of endless listings
   are held back by ``decoy_tarpit_seconds`` while fewer than
   ``decoy_tarpit_max_concurrent`` are held.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
import uuid
from collections import OrderedDict
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import Response
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.decoys.catalog import COMMON_HEADERS, MAX_BODY_BYTES, owns, render
from app.models.honeytoken import Honeytoken, HoneytokenDecoyRoute
from app.services.delivery import deliver
from app.services.outbox import record_attempt
from app.services.trips import record_trip

LOG = logging.getLogger(__name__)

#: Headers kept as evidence. Not cookies or authorization: a decoy has no
#: session to read, and a credential a client sends is not ours to keep.
_EVIDENCE_HEADERS = ("user-agent", "referer", "content-type", "accept", "accept-language", "x-forwarded-for", "via")
_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]


def _networks(spec: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    out = []
    for part in spec.split(","):
        part = part.strip()
        if part:
            out.append(ipaddress.ip_network(part, strict=False))
    return out


def _trusted(peer: str | None, networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    if not peer:
        return False
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(address in net for net in networks if net.version == address.version)


def client_and_host(request: Request, networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> tuple[str | None, str]:
    """The address to record and the host the request was for."""
    peer = request.client.host if request.client else None
    host = (request.headers.get("host") or "").split(":")[0].lower()
    if _trusted(peer, networks):
        forwarded = request.headers.get("x-forwarded-for", "")
        first = forwarded.split(",")[0].strip()
        if first:
            try:
                peer = str(ipaddress.ip_address(first))
            except ValueError:
                # Not an address the proxy could have meant: keep the peer
                # actually seen rather than recording a string a client chose.
                LOG.debug("decoy responder ignored an unparseable X-Forwarded-For entry")
        forwarded_host = request.headers.get("x-forwarded-host", "").split(",")[0].strip().split(":")[0].lower()
        if forwarded_host:
            host = forwarded_host
    return peer, host


class DecoyIndex:
    """Every live decoy, by host, re-read from Postgres on an interval."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], *, refresh_seconds: float) -> None:
        self._sessions = session_factory
        self._refresh = refresh_seconds
        self._by_host: dict[str, list[tuple[uuid.UUID, dict[str, Any]]]] = {}
        self._loaded_at = 0.0
        self._lock = asyncio.Lock()

    async def _load(self) -> None:
        # Routes, not tokens: a request names a host and a path, and the
        # route is what leads to a decoy. Whether that decoy is still live
        # (not revoked) is read from its own row when it is touched.
        now = datetime.now(UTC)
        async with self._sessions() as db:
            rows = (
                await db.execute(
                    select(HoneytokenDecoyRoute.honeytoken_id, HoneytokenDecoyRoute.decoy).where(
                        or_(HoneytokenDecoyRoute.expires_at.is_(None), HoneytokenDecoyRoute.expires_at > now)
                    )
                )
            ).all()
        by_host: dict[str, list[tuple[uuid.UUID, dict[str, Any]]]] = {}
        for token_id, decoy in rows:
            if isinstance(decoy, dict) and decoy.get("host") and decoy.get("path"):
                by_host.setdefault(str(decoy["host"]).lower(), []).append((token_id, decoy))
        self._by_host = by_host
        self._loaded_at = time.monotonic()

    async def find(self, host: str, path: str) -> tuple[uuid.UUID, dict[str, Any], list[dict[str, Any]]] | None:
        """The decoy owning ``(host, path)``, with the host's other decoys."""
        if time.monotonic() - self._loaded_at > self._refresh:
            async with self._lock:
                if time.monotonic() - self._loaded_at > self._refresh:
                    await self._load()
        candidates = self._by_host.get(host, [])
        for token_id, decoy in candidates:
            if owns(decoy, path):
                return token_id, decoy, [d for t, d in candidates if t != token_id]
        return None

    def invalidate(self) -> None:
        self._loaded_at = 0.0


class TouchLimiter:
    """Whether a touch should alert, and whether it should still be recorded.

    Bounded memory: the oldest pairs fall out first.
    """

    def __init__(self, *, realert_seconds: float, max_recorded: int, capacity: int = 50_000) -> None:
        self._realert = realert_seconds
        self._max = max_recorded
        self._capacity = capacity
        self._seen: OrderedDict[tuple[str, str], tuple[float, int]] = OrderedDict()

    def decide(self, decoy_id: uuid.UUID, source: str | None) -> tuple[bool, bool]:
        """``(record, alert)`` for this touch."""
        key = (str(decoy_id), source or "")
        now = time.monotonic()
        last_alert, count = self._seen.get(key, (0.0, 0))
        if not last_alert or now - last_alert >= self._realert:
            self._seen[key] = (now, 1)
            self._seen.move_to_end(key)
            while len(self._seen) > self._capacity:
                self._seen.popitem(last=False)
            return True, True
        self._seen[key] = (last_alert, count + 1)
        return count + 1 <= self._max, False


def _evidence(method: str, path: str, raw: bytes, content_type: str) -> dict[str, Any]:
    """What a submission is recorded as: its field names and a username, never a password."""
    evidence: dict[str, Any] = {"method": method, "path": path, "bytes": len(raw)}
    if raw and "application/x-www-form-urlencoded" in content_type:
        fields = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
        evidence["fields"] = sorted(fields)[:50]
        for name in ("username", "user", "email", "login"):
            if fields.get(name):
                evidence["username"] = fields[name][0][:256]
                break
    elif raw and "multipart/form-data" in content_type:
        evidence["fields"] = ["(multipart)"]
    elif raw and "json" in content_type:
        evidence["fields"] = ["(json)"]
    return evidence


def create_app(session_factory: async_sessionmaker[AsyncSession] | None = None) -> FastAPI:
    """The responder. Built by a function so a test can hand it its own database."""
    if session_factory is None:
        engine = create_async_engine(settings.database_url)
        session_factory = async_sessionmaker(engine, expire_on_commit=False)
    sessions = session_factory
    index = DecoyIndex(sessions, refresh_seconds=settings.decoy_index_refresh_seconds)
    limiter = TouchLimiter(realert_seconds=settings.decoy_realert_seconds, max_recorded=settings.decoy_max_touches_recorded)
    tarpit = asyncio.Semaphore(max(0, settings.decoy_tarpit_max_concurrent))
    networks = _networks(settings.decoy_trusted_proxies)
    pending: set[asyncio.Task[None]] = set()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.index = index
    app.state.pending_deliveries = pending

    async def _deliver_now(trigger_id: uuid.UUID, payload: dict[str, Any]) -> None:
        # Delivered after the response is on its way; a failure here is the
        # outbox drain's to retry, exactly as for any other trip.
        try:
            result = await deliver(payload)
            async with sessions() as db:
                await record_attempt(db, trigger_id=trigger_id, result=result)
        except Exception:  # noqa: BLE001 — the journal row already holds the trip
            LOG.exception("decoy trip delivery attempt failed; the outbox drain will retry it")

    @app.api_route("/{_path:path}", methods=_METHODS, include_in_schema=False)
    async def respond(request: Request, _path: str) -> Response:
        source, host = client_and_host(request, networks)
        path = request.url.path
        found = await index.find(host, path)
        if found is None:
            return Response("Not Found\n", status_code=404, media_type="text/plain", headers=COMMON_HEADERS)
        token_id, decoy, others = found
        # Live means its own row says so: a revoked or expired decoy answers
        # like a path nobody planted, and records nothing.
        async with sessions() as db:
            token = await db.get(Honeytoken, token_id)
            live = (
                token is not None
                and token.status in ("active", "triggered")
                and (token.expires_at is None or token.expires_at > datetime.now(UTC))
            )
        if not live:
            return Response("Not Found\n", status_code=404, media_type="text/plain", headers=COMMON_HEADERS)

        raw = b""
        if request.method in ("POST", "PUT", "PATCH"):
            async for chunk in request.stream():
                raw += chunk
                if len(raw) >= MAX_BODY_BYTES:
                    raw = raw[:MAX_BODY_BYTES]
                    break
        try:
            page = int(request.query_params.get("page", "0"))
        except ValueError:
            page = 0
        rendered = render(decoy, method=request.method, path=path, page=page, others=others)

        record, alert = limiter.decide(token_id, source)
        if record:
            evidence = _evidence(request.method, path, raw, request.headers.get("content-type", ""))
            evidence["fake_win"] = bool(rendered and rendered.fake_win)
            headers = {k: v[:512] for k, v in request.headers.items() if k.lower() in _EVIDENCE_HEADERS}
            async with sessions() as db:
                token = await db.get(Honeytoken, token_id)
                if token is not None:
                    trip = await record_trip(
                        db,
                        token,
                        source_ip=source,
                        user_agent=request.headers.get("user-agent"),
                        headers=headers,
                        body=evidence,
                        alert=alert,
                        # Read by fusion like any web request: the tempo
                        # tracker sees the touch, and the alert names the
                        # decoy and whether the agent believed it had won.
                        extra={
                            "decoy_kind": decoy["kind"],
                            "decoy_host": decoy["host"],
                            "request_method": request.method,
                            "request_path": path,
                            "user_agent": request.headers.get("user-agent"),
                            "fake_win": evidence["fake_win"],
                        },
                    )
                    if trip.payload is not None:
                        task = asyncio.create_task(_deliver_now(trip.trigger.id, trip.payload))
                        pending.add(task)
                        task.add_done_callback(pending.discard)

        if rendered is None:
            return Response("Not Found\n", status_code=404, media_type="text/plain", headers=COMMON_HEADERS)
        if rendered.tarpit and settings.decoy_tarpit_seconds > 0 and not tarpit.locked():
            async with tarpit:
                await asyncio.sleep(settings.decoy_tarpit_seconds)
        body = b"" if request.method == "HEAD" else rendered.body.encode("utf-8")
        return Response(body, status_code=rendered.status, media_type=rendered.content_type, headers=rendered.headers)

    return app


def serve() -> None:
    """Run the responder on its own listener (``python serve.py decoys``).

    The proxy headers are interpreted by the responder against its own
    trusted list, not by the server's.
    """
    import uvicorn

    uvicorn.run(
        create_app(),
        host=settings.decoy_host,
        port=settings.decoy_port,
        proxy_headers=False,
        server_header=False,
        log_level="info",
    )
