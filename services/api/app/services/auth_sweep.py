"""Which of a tenant's exposed services answer without a login.

An AI attack agent tries the services whose default configuration has no
login before anything else, because the default is so often what is running:
Redis, Memcached, Elasticsearch, CouchDB, the Docker API, kubelet, Jupyter,
Ollama, Ray, Qdrant, ComfyUI. The exposure score (``agentic_exposure``) can
only say such a service is open *by default*; this finds out.

For each port attack-surface discovery found open on one of the tenant's own
external assets, where discovery named one of those services or one normally
listens, the
sweep asks one read-only question without a credential (Redis ``PING``,
Elasticsearch ``GET /``, Docker ``GET /version``, Ollama ``GET /api/tags``...)
and records whether the service answered it, asked for a login, did not
answer, or answered as something else.

What it will not do
-------------------
* **Guess a password.** No default-credential list is tried, ever: a guessed
  login can lock out a real account, and the answer an agent gets from a
  service with no login at all is the one that matters at machine speed.
* **Scan.** Only ports discovery already recorded as open are asked, once.
* **Reach inside.** Every target is resolved first and refused if any address
  it resolves to is not globally routable (private, loopback, link-local,
  metadata, reserved), so a tenant's asset list cannot point it at the
  deployment's own network; the request then goes to the address that was
  checked, so a second DNS answer cannot move it. Air-gapped mode refuses
  every public target. ``AISOC_EASM_ALLOW_PRIVATE_TARGETS`` lifts the address
  rule for a lab, and nothing else does.
* **Run unless the deployment allows active probing**
  (``AISOC_EASM_ACTIVE_SCAN_ENABLED``, off by default) and an operator asks.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.airgap import AirgapViolation, enforce_airgap_for_url
from app.core.config import settings
from app.services.agentic_exposure import host_of

TIMEOUT = 3.0
MAX_BODY = 65536
MAX_TARGETS = 200
CONCURRENCY = 10


@dataclass(frozen=True)
class Probe:
    service: str
    kind: str  # "http" or "tcp"
    request: str  # HTTP path, or the bytes sent over TCP
    #: For HTTP: a key the JSON answer must contain (or "[]" for a JSON list).
    #: For TCP: the prefix of an answer given without a login.
    answered: str
    #: For TCP: prefixes of an answer that asks for a login.
    asks_login: tuple[str, ...] = ()


PROBES: dict[int, Probe] = {
    6379: Probe("Redis", "tcp", "PING\r\n", "+PONG", ("-NOAUTH", "-WRONGPASS", "-ERR AUTH")),
    11211: Probe("Memcached", "tcp", "stats\r\n", "STAT "),
    9200: Probe("Elasticsearch", "http", "/", "cluster_name"),
    5984: Probe("CouchDB", "http", "/_all_dbs", "[]"),
    2375: Probe("Docker API", "http", "/version", "ApiVersion"),
    # The kubelet's read-only port. Its authenticated port (10250) is HTTPS
    # with a certificate nothing here can verify, and this sweep does not
    # turn certificate checks off to ask a question, so 10250 stays scored
    # by what usually listens there.
    10255: Probe("kubelet (read-only port)", "http", "/pods", "items"),
    8888: Probe("Jupyter", "http", "/api/kernels", "[]"),
    11434: Probe("Ollama", "http", "/api/tags", "models"),
    8265: Probe("Ray dashboard", "http", "/api/version", "ray_version"),
    6333: Probe("Qdrant", "http", "/collections", "result"),
    8188: Probe("ComfyUI", "http", "/system_stats", "system"),
}


#: The same probes by the service name discovery records for a port (Censys
#: reports one per service), so a service moved off its default port is
#: still asked the right question.
BY_NAME: dict[str, Probe] = {
    "redis": PROBES[6379],
    "memcached": PROBES[11211],
    "elasticsearch": PROBES[9200],
    "couchdb": PROBES[5984],
    "docker": PROBES[2375],
    "kubelet": PROBES[10255],
    "jupyter": PROBES[8888],
    "ollama": PROBES[11434],
    "ray": PROBES[8265],
    "qdrant": PROBES[6333],
    "comfyui": PROBES[8188],
}


def probe_for(port: int, meta: dict[str, Any]) -> Probe | None:
    """The probe for a port: by the service discovery named there, else by what usually listens on it."""
    services = (meta or {}).get("services") or {}
    named = str(services.get(str(port)) or "").strip().lower() if isinstance(services, dict) else ""
    by_name = BY_NAME.get(named.split()[0].replace("_", "").replace("-", "")) if named else None
    # A name with no probe of its own (HTTP on 9200, say) falls back to what usually listens on the port.
    return by_name or PROBES.get(port)


class SweepDisabled(RuntimeError):
    """The deployment does not allow active probing."""


def _clip(value: str) -> str:
    return " ".join(value.split())[:200]


async def _resolve(target: str) -> list[str]:
    try:
        return [str(ipaddress.ip_address(target))]
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def refusal(addresses: list[str]) -> str | None:
    """Why these addresses may not be probed, or None when they may."""
    if not addresses:
        return "the name did not resolve"
    if settings.AISOC_EASM_ALLOW_PRIVATE_TARGETS:
        return None
    for a in addresses:
        ip = ipaddress.ip_address(a)
        mapped = getattr(ip, "ipv4_mapped", None)
        if not (mapped or ip).is_global:
            return f"{a} is not a public address"
    return None


async def _tcp(address: str, port: int, probe: Probe) -> tuple[str, str]:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), TIMEOUT)
    try:
        writer.write(probe.request.encode())
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(512), TIMEOUT)
    finally:
        writer.close()
    answer = raw.decode("latin-1", "replace")
    if answer.startswith(probe.answered):
        return "no_auth", f"{probe.request.strip()} answered {_clip(answer)[:40]}"
    if any(answer.startswith(p) for p in probe.asks_login):
        return "auth_required", f"{probe.request.strip()} answered {_clip(answer)[:60]}"
    return "inconclusive", f"unrecognised answer {_clip(answer)[:60]!r}"


async def _http(target: str, address: str, port: int, probe: Probe) -> tuple[str, str]:
    host = f"[{address}]" if ":" in address else address
    url = f"{probe.kind}://{host}:{port}{probe.request}"
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False) as client:
        response = await client.get(url, headers={"Host": target, "Accept": "application/json"})
    if response.status_code in (401, 403):
        return "auth_required", f"GET {probe.request} returned {response.status_code}"
    if response.status_code != 200:
        return "inconclusive", f"GET {probe.request} returned {response.status_code}"
    body = response.content[:MAX_BODY]
    try:
        parsed = json.loads(body)
    except ValueError:
        return "inconclusive", f"GET {probe.request} returned 200 with a body that is not JSON"
    recognised = isinstance(parsed, list) if probe.answered == "[]" else isinstance(parsed, dict) and probe.answered in parsed
    if recognised:
        return "no_auth", f"GET {probe.request} returned 200 without a credential"
    return "inconclusive", f"GET {probe.request} returned 200, not recognisably {probe.service}"


async def probe_one(target: str, port: int, probe: Probe) -> dict[str, Any]:
    row: dict[str, Any] = {"target": target, "port": port, "service": probe.service, "address": None}
    try:
        enforce_airgap_for_url(f"http://{target}:{port}/")
    except AirgapViolation:
        return {**row, "state": "refused_target", "evidence": "air-gapped mode allows no probe of a public address"}
    try:
        addresses = await _resolve(target)
    except OSError as exc:
        return {**row, "state": "unreachable", "evidence": f"did not resolve: {type(exc).__name__}"}
    why = refusal(addresses)
    if why:
        return {**row, "state": "refused_target", "evidence": why}
    address = addresses[0]
    row["address"] = address
    try:
        if probe.kind == "tcp":
            state, evidence = await _tcp(address, port, probe)
        else:
            state, evidence = await _http(target, address, port, probe)
    except (TimeoutError, OSError, httpx.HTTPError) as exc:
        return {**row, "state": "unreachable", "evidence": f"no answer within {TIMEOUT:g}s ({type(exc).__name__})"}
    return {**row, "state": state, "evidence": evidence}


_TARGETS_SQL = text("SELECT asset_type::text, value, metadata_json FROM external_assets WHERE tenant_id = CAST(:t AS uuid)")
_UPSERT_SQL = text(
    "INSERT INTO auth_sweep_findings (tenant_id, target, address, port, service, state, evidence, checked_at) "
    "VALUES (CAST(:t AS uuid), :target, :address, :port, :service, :state, :evidence, :at) "
    "ON CONFLICT (tenant_id, target, port) DO UPDATE SET address = EXCLUDED.address, service = EXCLUDED.service, "
    "state = EXCLUDED.state, evidence = EXCLUDED.evidence, checked_at = EXCLUDED.checked_at"
)
_FINDINGS_SQL = text(
    "SELECT target, address, port, service, state, evidence, checked_at FROM auth_sweep_findings "
    "WHERE tenant_id = CAST(:t AS uuid) ORDER BY (state = 'no_auth') DESC, target, port"
)


async def targets(db: AsyncSession, tenant_id: uuid.UUID) -> list[tuple[str, int, Probe]]:
    """(host, port, probe) for each open port where a no-login-by-default service listens."""
    out: dict[tuple[str, int], Probe] = {}
    for kind, value, meta in (await db.execute(_TARGETS_SQL, {"t": str(tenant_id)})).fetchall():
        host = host_of(kind, value)
        if not host:
            continue
        for p in (meta or {}).get("ports", []) or []:
            try:
                port = int(p)
            except (TypeError, ValueError):
                continue
            probe = probe_for(port, meta or {})
            if probe:
                out[(host, port)] = probe
    return [(h, p, out[(h, p)]) for h, p in sorted(out)]


async def sweep(db: AsyncSession, tenant_id: uuid.UUID, *, now: datetime | None = None) -> dict[str, Any]:
    if not settings.AISOC_EASM_ACTIVE_SCAN_ENABLED:
        raise SweepDisabled("Active probing is off for this deployment. An operator turns it on with AISOC_EASM_ACTIVE_SCAN_ENABLED.")
    now = now or datetime.now(UTC)
    pairs = await targets(db, tenant_id)
    skipped = max(0, len(pairs) - MAX_TARGETS)
    pairs = pairs[:MAX_TARGETS]
    gate = asyncio.Semaphore(CONCURRENCY)

    async def bounded(target: str, port: int, probe: Probe) -> dict[str, Any]:
        async with gate:
            return await probe_one(target, port, probe)

    results = await asyncio.gather(*(bounded(t, p, probe) for t, p, probe in pairs))
    for r in results:
        await db.execute(
            _UPSERT_SQL,
            {
                "t": str(tenant_id),
                "target": r["target"],
                "address": r["address"],
                "port": r["port"],
                "service": r["service"],
                "state": r["state"],
                "evidence": r["evidence"][:300],
                "at": now,
            },
        )
    counts: dict[str, int] = {}
    for r in results:
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    return {"checked": len(results), "not_checked_over_limit": skipped, "by_state": counts, "findings": results}


async def findings(db: AsyncSession, tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    return [
        {
            "target": r[0],
            "address": r[1],
            "port": r[2],
            "service": r[3],
            "state": r[4],
            "evidence": r[5],
            "checked_at": r[6].isoformat() if r[6] else None,
        }
        for r in (await db.execute(_FINDINGS_SQL, {"t": str(tenant_id)})).fetchall()
    ]
