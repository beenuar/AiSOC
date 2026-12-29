"""API endpoints that take traffic and that nobody said they serve.

An AI attack agent finds the endpoints a team forgot: an old ``/v1`` left
running beside ``/v2``, a debug route, an internal API that answers from the
internet, an ``/actuator`` or ``/.env`` a framework exposed by default. It
finds them by asking, thousands of times a minute, so they show up in the
request logs long before anyone writes them down.

This reads the lake for the request URLs the tenant's WAF, CDN, load balancer
and API gateway connectors reported, folds each path into a template
(numbers, UUIDs, long hex and tokens become ``{id}``, ``{uuid}``, ``{hash}``,
``{token}``), and compares the API-shaped ones with the tenant's API
inventory (``api_inventory``: declared by an analyst or imported from an
OpenAPI document). What is left is the shadow surface.

For each endpoint it reports the traffic, how many distinct sources asked,
how many requests were refused, and how many came from an address that the
agentic actor view says ran an AI attack agent's loop in the window. Paths an
agent probes for by name (``/.env``, ``/actuator``, ``/swagger``, debug and
admin routes) are flagged as sensitive whether documented or not.

Nothing here is reported as "no shadow APIs" when it could not be measured:
no lake, or no URLs in it, comes back as ``not_measured`` with the reason and
what fixes it.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.clickhouse import LakeQueryError, execute_lake_query
from app.services.agentic_actors import list_actors

logger = structlog.get_logger(__name__)

LAKE_TABLE = "aisoc.raw_events"
MAX_GROUPS = 20000
MAX_OPENAPI_PATHS = 2000

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_NUMBER = re.compile(r"^\d+$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_TOKEN = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_\-]{24,}$")
# Domain labels exclude the dot, so there is one way to split a domain and
# matching stays linear on request data (the earlier `[^@/\s]+\.[^@/\s]+`
# backtracked polynomially on long runs of '!.').
_EMAIL = re.compile(r"^[^@/\s]{1,64}@[^@/\s.]+(?:\.[^@/\s.]+)+$")
_EMAIL_MAX = 254
_API = re.compile(r"^/(?:api|apis|graphql|rest|rpc|gql|v\d+)(?:/|$)|/api/|/v\d+/|\.json$", re.IGNORECASE)
_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")

#: Paths an agent asks for by name, because a framework or a mistake often
#: leaves them answering. Matched on the template's first segments.
SENSITIVE = (
    ("/.env", "environment file"),
    ("/.git", "source repository"),
    ("/actuator", "Spring actuator"),
    ("/swagger", "API documentation"),
    ("/openapi.json", "API description"),
    ("/openapi.yaml", "API description"),
    ("/api-docs", "API documentation"),
    ("/v2/api-docs", "API documentation"),
    ("/v3/api-docs", "API documentation"),
    ("/graphql", "GraphQL (introspection)"),
    ("/debug", "debug route"),
    ("/internal", "internal route"),
    ("/admin", "admin route"),
    ("/metrics", "metrics"),
    ("/server-status", "server status"),
    ("/phpinfo.php", "PHP info"),
)


class InventoryError(ValueError):
    """A declared endpoint or an OpenAPI document that cannot be recorded."""


def segment(value: str) -> str:
    if _NUMBER.match(value):
        return "{id}"
    if _UUID.match(value):
        return "{uuid}"
    if _HEX.match(value):
        return "{hash}"
    if len(value) <= _EMAIL_MAX and _EMAIL.match(value):
        return "{email}"
    if _TOKEN.match(value):
        return "{token}"
    return value


def template(path: str) -> str:
    """A request path with its variable segments folded, without query or trailing slash."""
    path = (path or "/").split("?", 1)[0].split("#", 1)[0]
    parts = [segment(p) for p in path.split("/") if p]
    return "/" + "/".join(parts)


def is_api(path_template: str) -> bool:
    return bool(_API.search(path_template))


def sensitive(path_template: str) -> str | None:
    low = path_template.lower()
    for prefix, label in SENSITIVE:
        if low == prefix or low.startswith(prefix + "/") or low.startswith(prefix + "."):
            return label
    return None


def _is_variable(seg: str) -> bool:
    return seg.startswith("{") and seg.endswith("}")


def covers(declared: str, observed: str) -> bool:
    """Whether a declared template covers an observed one: equal segments, or a variable where the declaration has one."""
    a = [s for s in declared.split("/") if s]
    b = [s for s in observed.split("/") if s]
    if len(a) != len(b):
        return False
    return all(_is_variable(x) or x == y for x, y in zip(a, b, strict=True))


def edge_prefix(path_template: str) -> str | None:
    """The literal path before the first variable segment, which an edge rule can match as a prefix."""
    literal = []
    for seg in (s for s in path_template.split("/") if s):
        if _is_variable(seg):
            break
        literal.append(seg)
    return "/" + "/".join(literal) if literal else None


def clean_host(value: str) -> str:
    host = (value or "").strip().lower().rstrip(".")
    if "://" in host:
        host = urlsplit(host).hostname or ""
    if not _HOST.match(host):
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError as exc:
            raise InventoryError(f"not a host name or address: {value!r}") from exc
    return host


def clean_template(value: str) -> str:
    raw = (value or "").strip()
    if not raw.startswith("/") or len(raw) > 600 or any(c in raw for c in "?# \t\n"):
        raise InventoryError("a path template starts with / and has no query, fragment or spaces")
    # A declared {param} is kept as written; a literal number or UUID is folded like traffic is.
    parts = [p if _is_variable(p) else segment(p) for p in raw.split("/") if p]
    return "/" + "/".join(parts)


# ── Inventory ────────────────────────────────────────────────────────────────

_INVENTORY_SQL = text(
    "SELECT id, host, path_template, source, note, created_at FROM api_inventory "
    "WHERE tenant_id = CAST(:t AS uuid) ORDER BY host, path_template"
)
_INSERT_SQL = text(
    "INSERT INTO api_inventory (tenant_id, host, path_template, source, note, created_by) "
    "VALUES (CAST(:t AS uuid), :host, :path, :source, :note, :by) "
    "ON CONFLICT (tenant_id, host, path_template) DO NOTHING RETURNING id"
)
_DELETE_SQL = text("DELETE FROM api_inventory WHERE tenant_id = CAST(:t AS uuid) AND id = CAST(:id AS uuid) RETURNING id")


def _row(r: Any) -> dict[str, Any]:
    return {
        "id": str(r[0]),
        "host": r[1],
        "path_template": r[2],
        "source": r[3],
        "note": r[4],
        "created_at": r[5].isoformat() if r[5] else None,
    }


async def inventory(db: AsyncSession, tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    return [_row(r) for r in (await db.execute(_INVENTORY_SQL, {"t": str(tenant_id)})).fetchall()]


async def declare(
    db: AsyncSession, tenant_id: uuid.UUID, *, host: str, path_template: str, note: str | None, created_by: uuid.UUID | None
) -> dict[str, Any]:
    h, p = clean_host(host), clean_template(path_template)
    row = (
        await db.execute(_INSERT_SQL, {"t": str(tenant_id), "host": h, "path": p, "source": "declared", "note": note, "by": created_by})
    ).first()
    return {"host": h, "path_template": p, "added": row is not None, "id": str(row[0]) if row else None}


def openapi_endpoints(spec: dict[str, Any], host: str | None) -> list[tuple[str, str]]:
    """(host, template) pairs from an OpenAPI 3 or Swagger 2 document."""
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise InventoryError("the document has no paths object")
    hosts: list[str] = []
    prefixes: list[str] = []
    if host:
        hosts.append(clean_host(host))
    for server in spec.get("servers") or []:
        url = str((server or {}).get("url") or "") if isinstance(server, dict) else ""
        parts = urlsplit(url)
        if parts.hostname and "{" not in parts.hostname:
            hosts.append(clean_host(parts.hostname))
        prefixes.append(parts.path.rstrip("/"))
    if spec.get("host"):  # Swagger 2
        hosts.append(clean_host(str(spec["host"]).split(":", 1)[0]))
        prefixes.append(str(spec.get("basePath") or "").rstrip("/"))
    hosts = sorted(set(hosts))
    if not hosts:
        raise InventoryError("the document names no server host; give the host it is served on")
    prefixes = sorted({p for p in prefixes if p.startswith("/")}) or [""]
    paths = list(spec["paths"])
    if len(paths) > MAX_OPENAPI_PATHS:
        raise InventoryError(f"the document has {len(paths)} paths; at most {MAX_OPENAPI_PATHS} are imported at once")
    out: set[tuple[str, str]] = set()
    for raw in paths:
        for prefix in prefixes:
            out.update((h, clean_template(prefix + str(raw))) for h in hosts)
    return sorted(out)


async def import_openapi(
    db: AsyncSession, tenant_id: uuid.UUID, spec: dict[str, Any], *, host: str | None, created_by: uuid.UUID | None
) -> dict[str, Any]:
    pairs = openapi_endpoints(spec, host)
    added = 0
    for h, p in pairs:
        row = (
            await db.execute(_INSERT_SQL, {"t": str(tenant_id), "host": h, "path": p, "source": "openapi", "note": None, "by": created_by})
        ).first()
        added += row is not None
    return {"endpoints": len(pairs), "added": added, "already_present": len(pairs) - added, "hosts": sorted({h for h, _ in pairs})}


async def forget(db: AsyncSession, tenant_id: uuid.UUID, entry_id: uuid.UUID) -> bool:
    return (await db.execute(_DELETE_SQL, {"t": str(tenant_id), "id": str(entry_id)})).first() is not None


# ── Discovery ────────────────────────────────────────────────────────────────

_SELECT = f"""
    SELECT lower(domain(url)) AS host, path(url) AS p, count() AS hits, uniqExact(source_ip) AS sources,
           countIf(outcome = 'failure') AS refused, {{agents}} AS agent_hits,
           min(event_time) AS first_seen, max(event_time) AS last_seen
    FROM {LAKE_TABLE}
    WHERE tenant_id = %(tenant_id)s AND event_time >= %(since)s AND url != ''
    GROUP BY host, p
    ORDER BY hits DESC
    LIMIT %(limit)s
"""
_LAKE_SQL_WITH_AGENTS = _SELECT.replace("{agents}", "countIf(has(arrayMap(x -> toIPv6(x), %(agents)s), source_ip))")
_LAKE_SQL = _SELECT.replace("{agents}", "0")


def _ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


async def discover(db: AsyncSession, tenant_id: uuid.UUID, *, days: int = 7, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    since = now - timedelta(days=days)
    declared = await inventory(db, tenant_id)
    overview = await list_actors(db, tenant_id, hours=days * 24, mode="agentic")
    agents = sorted({ip for a in overview.actors for addr in a.addresses if (ip := _ip(addr))})

    base: dict[str, Any] = {"window_days": days, "inventory_size": len(declared), "agentic_sources": len(agents)}
    params: dict[str, Any] = {"tenant_id": str(tenant_id), "since": since, "limit": MAX_GROUPS}
    if agents:
        params["agents"] = agents
    try:
        result = await execute_lake_query(_LAKE_SQL_WITH_AGENTS if agents else _LAKE_SQL, params=params)
    except LakeQueryError as exc:
        logger.warning("shadow_apis.lake_failed", error=type(exc).__name__)
        return {
            **base,
            "status": "not_measured",
            "reason": f"The event lake could not be read ({type(exc).__name__}). Nothing here says no shadow API exists.",
            "endpoints": [],
            "totals": None,
        }

    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for host, path, hits, sources, refused, agent_hits, first_seen, last_seen in result.rows:
        key = (str(host or ""), template(str(path or "/")))
        e = merged.setdefault(
            key,
            {"hits": 0, "sources": 0, "refused": 0, "agent_hits": 0, "first_seen": first_seen, "last_seen": last_seen, "paths": 0},
        )
        e["hits"] += int(hits)
        e["sources"] = max(e["sources"], int(sources))  # distinct per raw path; the max is a floor, never inflated
        e["refused"] += int(refused)
        e["agent_hits"] += int(agent_hits)
        e["first_seen"] = min(e["first_seen"], first_seen)
        e["last_seen"] = max(e["last_seen"], last_seen)
        e["paths"] += 1

    if not merged:
        return {
            **base,
            "status": "not_measured",
            "reason": (
                f"No request URLs reached the lake in the last {days} days. Connect a WAF, CDN, load balancer or API "
                "gateway connector that reports the URL of each request, then this compares them with your API inventory."
            ),
            "endpoints": [],
            "totals": None,
        }

    rows = []
    for (host, tmpl), e in merged.items():
        label = sensitive(tmpl)
        if not is_api(tmpl) and not label:
            continue
        documented = any(d["host"] == host and covers(d["path_template"], tmpl) for d in declared)
        rows.append(
            {
                "host": host,
                "path_template": tmpl,
                "documented": documented,
                "sensitive": label,
                "edge_prefix": edge_prefix(tmpl),
                "hits": e["hits"],
                "sources_at_least": e["sources"],
                "refused": e["refused"],
                "agent_hits": e["agent_hits"],
                "distinct_paths": e["paths"],
                "first_seen": e["first_seen"].isoformat() if hasattr(e["first_seen"], "isoformat") else str(e["first_seen"]),
                "last_seen": e["last_seen"].isoformat() if hasattr(e["last_seen"], "isoformat") else str(e["last_seen"]),
            }
        )
    rows.sort(key=lambda r: (r["documented"], -(r["agent_hits"] > 0), r["sensitive"] is None, -r["hits"], r["host"], r["path_template"]))
    shadow = [r for r in rows if not r["documented"]]
    return {
        **base,
        "status": "measured",
        "reason": "",
        "endpoints": rows,
        "totals": {
            "api_endpoints": len(rows),
            "shadow": len(shadow),
            "shadow_hit_by_agents": sum(1 for r in shadow if r["agent_hits"]),
            "sensitive": sum(1 for r in rows if r["sensitive"]),
        },
    }
