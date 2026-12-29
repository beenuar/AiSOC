"""What an AI attack agent does once it is past the front door.

The tempo tracker (app/services/agentic_tempo.py) watches the requests an
agent makes against the estate. This module watches three things agents are
reported doing next, each of which is ordinary as a single event and a
finding only as a sequence or against a history:

**A web shell's upgrade chain, per host.** A web server process writes a
script into a served directory; the same server later starts a shell; a
download or install follows. Each half has a rule of its own already, and
the attack-story grouper deliberately refuses to join two different rules on
a bare host name, so until now the chain was three alerts that never met.
Here the stages are kept in order per host and become one finding that
lists them.

**Rotating webhook and callback endpoints, per source.** Agents verify blind
injection and move data out through capture services: request bins, webhook
relays, tunnels and out-of-band interaction hosts. One such call can be a
developer; three different endpoints from one source inside a quarter of an
hour is an agent verifying or exfiltrating.

**A model API the source has never called.** A source with an established
history in this tenant reaching a model provider's API for the first time is
how an agent running inside the estate shows on the network. The first call
from a source fusion has never seen before is not reported: a new laptop is
not news.

Everything here is fail-soft, keyed per tenant, uses the event's own time
for ordering, and fires once per subject per window.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import structlog

from app.models.alert import AlertSeverity, RawAlert
from app.services.agentic_tempo import event_time
from app.services.provenance import extract_provenance

logger = structlog.get_logger()

WEB_SHELL_WINDOW_SECONDS = int(os.getenv("AISOC_WEB_SHELL_CHAIN_WINDOW_SECONDS", str(6 * 3600)))
CALLBACK_WINDOW_SECONDS = int(os.getenv("AISOC_CALLBACK_WINDOW_SECONDS", "900"))
MIN_CALLBACK_ENDPOINTS = int(os.getenv("AISOC_MIN_CALLBACK_ENDPOINTS", "3"))
#: How long a source must have been known before a first model-API call is news.
LLM_ESTABLISHED_SECONDS = int(os.getenv("AISOC_LLM_EGRESS_ESTABLISHED_SECONDS", str(24 * 3600)))
_STATE_TTL = int(os.getenv("AISOC_AGENTIC_BEHAVIOUR_TTL_SECONDS", str(90 * 86400)))

#: The ATT&CK techniques each finding observes, read by the alerts below and,
#: by its literal, by `scripts/build_agentic_coverage.py`.
DETECTION_TECHNIQUES: dict[str, list[str]] = {
    "agentic-web-shell-chain": ["T1505.003", "T1059", "T1105"],
    "agentic-callback-rotation": ["T1567.004", "T1102"],
    "agentic-llm-egress-first": ["T1102", "T1071.001"],
    # The marker came out of a decoy's credentials and hosts: the agent read
    # them from a file it found and is now using them.
    "agentic-decoy-marker-used": ["T1552.001", "T1078"],
    # An agent using a person's delegated access for something the person
    # never does: the person's valid account, through the token the agent
    # was given for it.
    "agentic-delegated-action-unprecedented": ["T1078", "T1550.001"],
    # An agent taking a sensitive action with nobody's authority named.
    "agentic-unattributed-sensitive-action": ["T1078"],
}

# ── Shared reading ───────────────────────────────────────────────────────────


def _first(fields: dict[str, Any], *names: str) -> Any:
    for name in names:
        value = fields.get(name)
        if value not in (None, "", [], {}):
            return value
    return None


def _host(fields: dict[str, Any]) -> str | None:
    value = _first(fields, "hostname", "Computer", "computer", "host", "device", "src_hostname")
    return str(value).lower() if isinstance(value, str) and value.strip() else None


def _source(fields: dict[str, Any]) -> tuple[str, str] | None:
    """The thing making an outbound call: a named host first, then an address."""
    host = _host(fields)
    if host:
        return "host", host
    ip = _first(fields, "src_ip", "internalIp", "client_ip", "id.orig_h", "src")
    if isinstance(ip, str) and ip.strip():
        return "address", ip.strip()
    return None


def egress_target(fields: dict[str, Any]) -> tuple[str, str] | None:
    """(host, path) of an outbound request or lookup, lowercased host.

    Read from the URL a web proxy recorded, then the domain a DNS resolver
    answered. A DNS record has no path, which is honest: it says a name was
    resolved, not what was sent.
    """
    url = _first(fields, "http_url", "url", "request_url", "requested_url", "dest_url")
    if isinstance(url, str) and url.strip():
        text = url.strip()
        parts = urlsplit(text if "://" in text else f"https://{text}")
        if parts.hostname:
            return parts.hostname.lower().rstrip("."), parts.path or "/"
    domain = _first(fields, "domain", "query", "dns_query", "dest_host", "dst_domain", "server_name", "sni")
    if isinstance(domain, str) and domain.strip() and "." in domain:
        return domain.strip().lower().rstrip("."), ""
    return None


def _suffix(host: str, suffixes: tuple[str, ...]) -> str | None:
    for suffix in suffixes:
        if host == suffix or host.endswith("." + suffix):
            return suffix
    return None


@dataclass
class BehaviourFinding:
    """One sequence or first sighting that clears its bar."""

    kind: str
    rule_id: str
    title: str
    description: str
    severity: AlertSeverity
    tactics: list[str]
    techniques: list[str]
    at: float | None
    src_ip: str | None = None
    hostname: str | None = None
    domain: str | None = None
    url: str | None = None
    #: The identity containment acts on (revoke its sessions, disable it).
    username: str | None = None
    evidence: list[dict[str, Any]] = field(default_factory=list)


async def _claim(redis: Any, key: str, ttl: int) -> bool:
    """Once per subject per window: SET NX is the claim between workers."""
    return bool(await redis.set(key, "1", ex=ttl, nx=True))


# ── Web shell upgrade chain ──────────────────────────────────────────────────

_WEB_SERVERS = re.compile(r"(?:^|[\\/])(w3wp|httpd|nginx|php-cgi|php|tomcat\d*|apache2?|lighttpd|caddy)(?:\.exe)?$", re.IGNORECASE)
_SCRIPT_EXTENSIONS = re.compile(r"\.(aspx|asp|ashx|asmx|jsp|jspx|php\d?|phtml|cfm|war)$", re.IGNORECASE)
_SHELLS = re.compile(
    r"(?:^|[\\/])(cmd|powershell|pwsh|sh|bash|dash|zsh|python\d?(?:\.\d+)?|perl|wscript|cscript|mshta|rundll32)(?:\.exe)?$", re.IGNORECASE
)
_TOOLING = re.compile(
    r"(certutil\S*\s+.*-urlcache|bitsadmin\S*\s+/transfer|invoke-webrequest|iwr\s+http|downloadstring|downloadfile|"
    r"curl\S*\s+.*(-o\s|--output|\|\s*(ba)?sh)|wget\s+|pip\d?\s+install|python\d?(?:\.\d+)?\s+-m\s+pip\s+install|go\s+install\s|"
    r"npm\s+(i|install)\s+-g|choco\s+install|winget\s+install|apt(-get)?\s+install|yum\s+install)",
    re.IGNORECASE,
)
WEB_SHELL_STAGES = ("script_dropped", "server_spawned_shell", "tooling_fetched")
_STAGE_LABEL = {
    "script_dropped": "A web server process wrote a server-side script",
    "server_spawned_shell": "A web server process started a shell or interpreter",
    "tooling_fetched": "A download or package install followed",
}


def web_shell_stage(fields: dict[str, Any]) -> tuple[str, str] | None:
    """The chain stage a Sysmon-shaped event is, with the detail that shows it."""
    event_id = _first(fields, "EventID", "event_id", "EventId")
    try:
        eid = int(event_id) if event_id is not None and not isinstance(event_id, bool) else None
    except (TypeError, ValueError):
        eid = None
    image = str(_first(fields, "Image", "image", "process_path") or "")
    parent = str(_first(fields, "ParentImage", "parent_image", "parent_process_path") or "")
    command = str(_first(fields, "CommandLine", "command_line", "cmdline") or "")
    target = str(_first(fields, "TargetFilename", "target_filename", "file_path") or "")
    if eid == 11 and _WEB_SERVERS.search(image) and _SCRIPT_EXTENSIONS.search(target):
        return "script_dropped", target[:300]
    if eid == 1 and _WEB_SERVERS.search(parent) and _SHELLS.search(image):
        return "server_spawned_shell", (command or image)[:300]
    if eid == 1 and _TOOLING.search(command):
        return "tooling_fetched", command[:300]
    return None


class WebShellChainWatch:
    def __init__(self, redis: Any, *, prefix: str = "aisoc:agb:webshell", window_seconds: int | None = None) -> None:
        self._redis = redis
        self._prefix = prefix
        self._window = window_seconds if window_seconds is not None else WEB_SHELL_WINDOW_SECONDS

    async def observe(self, tenant: str, fields: dict[str, Any]) -> BehaviourFinding | None:
        stage = web_shell_stage(fields)
        host = _host(fields)
        if stage is None or host is None:
            return None
        at = event_time(fields)
        if at is None:
            return None  # ordering is the whole claim; an untimed event cannot place itself
        kind, detail = stage
        key = f"{self._prefix}:{tenant}:{host}"
        member = json.dumps({"s": kind, "d": detail})
        await self._redis.zadd(key, {member: at})
        newest = await self._redis.zrange(key, -1, -1, withscores=True)
        horizon = (float(newest[0][1]) if newest else at) - self._window
        await self._redis.zremrangebyscore(key, "-inf", horizon)
        await self._redis.expire(key, _STATE_TTL)
        rows = await self._redis.zrange(key, 0, -1, withscores=True)

        # Walk the stages in chain order, taking for each the earliest
        # sighting at or after the stage before it. A shell that predates any
        # script, or an install that predates the shell, is ordinary
        # administration on that host and does not count as this chain.
        sightings: dict[str, list[tuple[float, str]]] = {name: [] for name in WEB_SHELL_STAGES}
        for raw, score in rows:
            parsed = json.loads(raw.decode() if isinstance(raw, bytes) else raw)
            name = parsed.get("s")
            if name in sightings:
                sightings[name].append((float(score), str(parsed.get("d"))))
        ordered: list[tuple[str, float, str]] = []
        last = float("-inf")
        for name in WEB_SHELL_STAGES:
            later = sorted(s for s in sightings[name] if s[0] >= last)
            if later:
                ordered.append((name, later[0][0], later[0][1]))
                last = later[0][0]
        names = [o[0] for o in ordered]
        # Two stages are a chain only when the server itself ran something:
        # a script written and, separately, an install on the same host has
        # nothing joining them.
        if len(ordered) < 2 or "server_spawned_shell" not in names:
            return None
        level = len(ordered)
        if not await _claim(self._redis, f"{key}:fired:{level}", self._window):
            return None
        steps = "; ".join(f"{_STAGE_LABEL[n]} ({datetime.fromtimestamp(t, tz=UTC):%H:%M:%S} UTC: {d})" for n, t, d in ordered)
        return BehaviourFinding(
            kind="web_shell_chain",
            rule_id="agentic-web-shell-chain",
            title=f"Web shell upgrade chain on {host}: {level} stages in order",
            description=f"On one host, in event-time order: {steps}.",
            severity=AlertSeverity.CRITICAL if level == 3 else AlertSeverity.HIGH,
            tactics=["persistence", "execution"] + (["command-and-control"] if level == 3 else []),
            techniques=[t for t in DETECTION_TECHNIQUES["agentic-web-shell-chain"] if level == 3 or t != "T1105"],
            at=ordered[-1][1],
            hostname=host,
            evidence=[{"stage": n, "label": _STAGE_LABEL[n], "at": t, "detail": d} for n, t, d in ordered],
        )


# ── Rotating webhook and callback endpoints ──────────────────────────────────

#: Capture and callback services, by registrable suffix. Each is a service
#: whose purpose is receiving requests from somewhere you do not control.
#: Chat-platform incoming webhooks for the tenant's own workspace are not
#: here: applications post to those all day.
CALLBACK_SUFFIXES: tuple[str, ...] = (
    "webhook.site",
    "requestbin.com",
    "requestbin.net",
    "requestcatcher.com",
    "pipedream.net",
    "beeceptor.com",
    "hookbin.com",
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "trycloudflare.com",
    "loca.lt",
    "serveo.net",
    "interact.sh",
    "interactsh.com",
    "oast.fun",
    "oast.live",
    "oast.me",
    "oast.online",
    "oast.pro",
    "oast.site",
    "oastify.com",
    "burpcollaborator.net",
    "dnslog.cn",
    "ceye.io",
)
#: Hosts whose webhook endpoints live under a path rather than a subdomain.
_PATH_CALLBACKS: dict[str, str] = {
    "discord.com": "/api/webhooks/",
    "discordapp.com": "/api/webhooks/",
    "canary.discord.com": "/api/webhooks/",
}


def callback_endpoint(host: str, path: str) -> str | None:
    """The distinct endpoint this call reached, or None if it is not a capture service."""
    suffix = _suffix(host, CALLBACK_SUFFIXES)
    if suffix is not None:
        # The subdomain is the endpoint on most of these services; on the
        # path-routed ones the first path segment is.
        if host == suffix:
            segment = path.strip("/").split("/", 1)[0]
            return f"{host}/{segment}" if segment else host
        return host
    prefix = _PATH_CALLBACKS.get(host)
    if prefix and path.lower().startswith(prefix):
        parts = path[len(prefix) :].split("/")
        return f"{host}{prefix}{parts[0]}" if parts and parts[0] else None
    return None


class CallbackRotationWatch:
    def __init__(self, redis: Any, *, prefix: str = "aisoc:agb:callback", window_seconds: int | None = None) -> None:
        self._redis = redis
        self._prefix = prefix
        self._window = window_seconds if window_seconds is not None else CALLBACK_WINDOW_SECONDS

    async def observe(self, tenant: str, fields: dict[str, Any]) -> BehaviourFinding | None:
        target = egress_target(fields)
        source = _source(fields)
        if target is None or source is None:
            return None
        endpoint = callback_endpoint(*target)
        if endpoint is None:
            return None
        at = event_time(fields)
        if at is None:
            return None
        kind, subject = source
        key = f"{self._prefix}:{tenant}:{kind}:{subject}"
        await self._redis.zadd(key, {endpoint: at})
        newest = await self._redis.zrange(key, -1, -1, withscores=True)
        horizon = (float(newest[0][1]) if newest else at) - self._window
        await self._redis.zremrangebyscore(key, "-inf", horizon)
        await self._redis.expire(key, _STATE_TTL)
        endpoints = [e.decode() if isinstance(e, bytes) else str(e) for e in await self._redis.zrange(key, 0, -1)]
        if len(endpoints) < MIN_CALLBACK_ENDPOINTS:
            return None
        if not await _claim(self._redis, f"{key}:fired", self._window):
            return None
        return BehaviourFinding(
            kind="callback_rotation",
            rule_id="agentic-callback-rotation",
            title=f"{len(endpoints)} webhook and callback endpoints from one {kind}: {subject}",
            description=(
                f"Within {self._window // 60} minutes of event time, {subject} reached {len(endpoints)} different "
                f"capture or out-of-band endpoints ({', '.join(endpoints[:6])}). Agents use these to confirm blind "
                "injection and to move data out a little at a time."
            ),
            severity=AlertSeverity.HIGH,
            tactics=["exfiltration", "command-and-control"],
            techniques=DETECTION_TECHNIQUES["agentic-callback-rotation"],
            at=at,
            src_ip=subject if kind == "address" else None,
            hostname=subject if kind == "host" else None,
            domain=target[0],
            evidence=[{"endpoint": e} for e in endpoints[:20]],
        )


# ── A model API the source has never called ─────────────────────────────────

#: Model providers' API hosts, by suffix. API hosts rather than chat web
#: front ends: a browser user opening a chat site is not this signal.
LLM_API_SUFFIXES: dict[str, str] = {
    "api.openai.com": "OpenAI",
    "openai.azure.com": "Azure OpenAI",
    "api.anthropic.com": "Anthropic",
    "generativelanguage.googleapis.com": "Google Gemini",
    "aiplatform.googleapis.com": "Google Vertex AI",
    "api.mistral.ai": "Mistral",
    "api.deepseek.com": "DeepSeek",
    "openrouter.ai": "OpenRouter",
    "api.groq.com": "Groq",
    "api.together.xyz": "Together",
    "api.together.ai": "Together",
    "api.cohere.com": "Cohere",
    "api.cohere.ai": "Cohere",
    "api.x.ai": "xAI",
    "api.perplexity.ai": "Perplexity",
    "api.fireworks.ai": "Fireworks",
    "dashscope.aliyuncs.com": "Alibaba Model Studio",
    "dashscope-intl.aliyuncs.com": "Alibaba Model Studio",
    "api.moonshot.cn": "Moonshot",
    "open.bigmodel.cn": "Zhipu",
}
_BEDROCK = re.compile(r"^bedrock-runtime(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com$")


def llm_provider(host: str) -> str | None:
    if _BEDROCK.match(host):
        return "Amazon Bedrock"
    suffix = _suffix(host, tuple(LLM_API_SUFFIXES))
    return LLM_API_SUFFIXES[suffix] if suffix else None


class LlmEgressWatch:
    def __init__(self, redis: Any, *, prefix: str = "aisoc:agb:llm", established_seconds: int | None = None) -> None:
        self._redis = redis
        self._prefix = prefix
        self._established = established_seconds if established_seconds is not None else LLM_ESTABLISHED_SECONDS

    async def observe(self, tenant: str, fields: dict[str, Any], *, now: float | None = None) -> BehaviourFinding | None:
        """Record the source; report its first call to a provider if it is established.

        The source's own first sighting is recorded for every outbound event
        that names a source, not only model calls: "established" has to mean
        fusion has watched this source for a day, not that it called a model
        a day ago.
        """
        source = _source(fields)
        target = egress_target(fields)
        if source is None or target is None:
            return None
        clock = now if now is not None else time.time()
        kind, subject = source
        source_key = f"{self._prefix}:src:{tenant}:{kind}:{subject}"
        previous = await self._redis.set(source_key, str(clock), nx=True, ex=_STATE_TTL, get=True)
        first_seen = float(previous.decode() if isinstance(previous, bytes) else previous) if previous else clock
        provider = llm_provider(target[0])
        if provider is None:
            return None
        pair_key = f"{self._prefix}:pair:{tenant}:{kind}:{subject}:{provider}"
        if not await self._redis.set(pair_key, str(clock), nx=True, ex=_STATE_TTL):
            return None  # this source has called this provider before
        known_for = clock - first_seen
        if known_for < self._established:
            return None  # a source fusion has barely seen; its first call is not news
        return BehaviourFinding(
            kind="llm_egress",
            rule_id="agentic-llm-egress-first",
            title=f"{subject} called the {provider} API for the first time",
            description=(
                f"{subject} reached {target[0]}, the {provider} model API, and has not done so in the "
                f"{_STATE_TTL // 86400} days fusion keeps. Fusion has watched this {kind} for "
                f"{known_for / 3600:.0f} hours. An AI agent running inside the estate shows as exactly this; "
                "so does a new sanctioned integration."
            ),
            severity=AlertSeverity.MEDIUM,
            tactics=["command-and-control"],
            techniques=DETECTION_TECHNIQUES["agentic-llm-egress-first"],
            at=event_time(fields),
            src_ip=subject if kind == "address" else None,
            hostname=subject if kind == "host" else None,
            domain=target[0],
            evidence=[{"provider": provider, "host": target[0], "source_known_hours": round(known_for / 3600, 1)}],
        )


# ── Decoy markers used later ─────────────────────────────────────────────────
#
# A decoy for AI attack agents (services/honeytokens/app/decoys) carries
# hostnames under a private-use domain that exist nowhere else: a database
# host in its environment file, an internal server in its API description.
# Nothing but a reader of that decoy can know one. When a marker appears in
# any later event (a DNS lookup, a proxy request, a connection attempt, a
# login naming it), whatever touched the decoy is now acting on what it read.

DECOY_MARKER_CACHE_SECONDS = float(os.getenv("AISOC_DECOY_MARKER_CACHE_SECONDS", "60"))
#: One alert per marker, source and hour: the first use is the news.
DECOY_MARKER_REALERT_SECONDS = int(os.getenv("AISOC_DECOY_MARKER_REALERT_SECONDS", "3600"))
#: How much of one event's text is searched for markers.
_MARKER_SCAN_BYTES = 64 * 1024

_DECOY_MARKER_SQL = """
SELECT id::text AS id, metadata->'decoy' AS decoy
  FROM honeytokens
 WHERE tenant_id = $1::uuid
   AND token_type = 'decoy'
   AND status IN ('active', 'triggered')
   AND (expires_at IS NULL OR expires_at > now())
"""


class DecoyMarkerSource:
    """This tenant's live decoy markers, read from the decoys' own rows.

    Read per tenant with a tenant predicate and cached briefly. Fail-soft: a
    database without the honeytokens tables (honeytokens is an extras
    service) has no decoys, and that is an empty set, not an error.
    """

    def __init__(self, dsn_or_pool: Any, *, cache_seconds: float | None = None) -> None:
        self._dsn = dsn_or_pool if isinstance(dsn_or_pool, str) else None
        self._pool = None if isinstance(dsn_or_pool, str) else dsn_or_pool
        self._ttl = DECOY_MARKER_CACHE_SECONDS if cache_seconds is None else cache_seconds
        self._cache: dict[str, tuple[float, dict[str, dict[str, Any]]]] = {}
        self._quiet_until = 0.0

    async def _ensure_pool(self) -> Any:
        if self._pool is not None or not self._dsn:
            return self._pool
        import asyncpg

        dsn = self._dsn
        for prefix in ("postgresql+asyncpg://", "postgres+asyncpg://"):
            if dsn.startswith(prefix):
                dsn = "postgresql://" + dsn[len(prefix) :]
                break
        self._pool = await asyncpg.create_pool(dsn, min_size=1, max_size=2)
        return self._pool

    async def markers(self, tenant: str) -> dict[str, dict[str, Any]]:
        """marker (lower case) -> the decoy it belongs to."""
        now = time.monotonic()
        cached = self._cache.get(tenant)
        if cached and now - cached[0] < self._ttl:
            return cached[1]
        if now < self._quiet_until:
            return {}
        try:
            uuid.UUID(tenant)
            pool = await self._ensure_pool()
            if pool is None:
                return {}
            rows = await pool.fetch(_DECOY_MARKER_SQL, tenant)
        except Exception as exc:  # noqa: BLE001 - no decoys is the honest reading of "cannot read decoys"
            logger.debug("decoy_markers.unavailable", error=str(exc)[:200])
            self._quiet_until = now + 600
            return {}
        found: dict[str, dict[str, Any]] = {}
        for row in rows:
            decoy = row["decoy"]
            if isinstance(decoy, str):
                decoy = json.loads(decoy)
            if not isinstance(decoy, dict):
                continue
            # Markers retired by a rotation stay watched: whatever read the
            # decoy before it was rotated still holds them.
            for marker in [*(decoy.get("markers") or []), *(decoy.get("retired_markers") or [])]:
                if isinstance(marker, str) and marker:
                    found[marker.lower()] = {"decoy_id": row["id"], "kind": decoy.get("kind"), "host": decoy.get("host")}
        self._cache[tenant] = (now, found)
        return found


def _event_text(fields: dict[str, Any]) -> str:
    parts: list[str] = []
    size = 0
    for value in fields.values():
        if isinstance(value, dict):
            value = json.dumps(value, default=str)
        if not isinstance(value, str):
            continue
        parts.append(value)
        size += len(value)
        if size >= _MARKER_SCAN_BYTES:
            break
    return " ".join(parts)[:_MARKER_SCAN_BYTES].lower()


class DecoyMarkerWatch:
    def __init__(self, redis: Any, source: DecoyMarkerSource, *, prefix: str = "aisoc:agb:decoymarker") -> None:
        self._redis = redis
        self._source = source
        self._prefix = prefix

    async def observe(self, tenant: str, fields: dict[str, Any]) -> BehaviourFinding | None:
        # The trip a decoy touch raises is the touch itself, not a later use.
        if fields.get("event") == "honeytoken.triggered":
            return None
        markers = await self._source.markers(tenant)
        if not markers:
            return None
        text = _event_text(fields)
        hit = next((m for m in markers if m in text), None)
        if hit is None:
            return None
        decoy = markers[hit]
        src = _first(fields, "src_ip", "clientIP", "client_ip", "id.orig_h", "src", "ip", "source_ip")
        src = str(src) if isinstance(src, str) else None
        claim = f"{self._prefix}:{tenant}:{hit}:{src or '-'}"
        if not await self._redis.set(claim, "1", ex=DECOY_MARKER_REALERT_SECONDS, nx=True):
            return None
        where = f" on {decoy.get('host')}" if decoy.get("host") else ""
        kind = str(decoy.get("kind") or "decoy").replace("_", " ")
        return BehaviourFinding(
            kind="decoy_marker_used",
            rule_id="agentic-decoy-marker-used",
            title=f"Decoy marker {hit} used" + (f" by {src}" if src else ""),
            description=(
                f"{hit} exists only inside the {kind} decoy{where}. It appeared in a later event, so whatever "
                "read the decoy is now acting on what it found there: the decoy's credentials or hosts."
            ),
            severity=AlertSeverity.CRITICAL,
            tactics=["credential-access"],
            techniques=DETECTION_TECHNIQUES["agentic-decoy-marker-used"],
            at=event_time(fields),
            src_ip=src,
            hostname=str(fields.get("host") or fields.get("hostname") or "") or None,
            domain=hit,
            evidence=[{"marker": hit, "decoy_id": decoy.get("decoy_id"), "decoy_kind": decoy.get("kind"), "decoy_host": decoy.get("host")}],
        )


# ── Delegation ───────────────────────────────────────────────────────────────
#
# An AI agent acts with someone's delegated access: the mail assistant reads
# a mailbox, the coding agent pushes to a repository, the workflow agent
# changes a policy. The vendor's audit record names the person; ingest says
# an agent acted (`actor_kind`, from the vendor's own field) and the event
# catalogue says how sensitive the action is (`event_sensitivity`).
#
# Two shapes are findings. An agent doing something sensitive that the person
# it acts for has never done themselves is the confused deputy: either the
# agent was told to by something that is not the person, or the access it
# holds is wider than what the person uses it for. And an agent doing
# something sensitive for nobody at all has no human accountable for it.

DELEGATION_REALERT_SECONDS = int(os.getenv("AISOC_DELEGATION_REALERT_SECONDS", str(86400)))
#: Catalogue sensitivities that make an agent's action worth a finding.
SENSITIVE = frozenset({"high", "critical"})
#: The person's own rarity at or above which the action is "never done". The
#: baseline reports nothing below its minimum history, so this is never a
#: guess about a person with no history.
UNPRECEDENTED_RARITY = 0.99


class DelegationWatch:
    def __init__(self, redis: Any, *, prefix: str = "aisoc:agb:deleg") -> None:
        self._redis = redis
        self._prefix = prefix

    async def observe(self, tenant: str, fields: dict[str, Any], *, now: float | None = None) -> BehaviourFinding | None:
        if fields.get("actor_kind") != "ai_agent":
            return None
        sensitivity = str(fields.get("event_sensitivity") or "")
        if sensitivity not in SENSITIVE:
            return None
        agent = str(fields.get("actor_id") or "").strip()
        if not agent:
            return None
        action = str(_first(fields, "event_name", "eventName", "action", "event_type") or "").strip() or "an action"
        person = str(fields.get("actor_on_behalf_of") or "").strip()
        if person:
            rarity = fields.get("baseline_action_rarity")
            if not isinstance(rarity, int | float) or rarity < UNPRECEDENTED_RARITY:
                return None
            key = f"{self._prefix}:{tenant}:{agent}:{person}:{action}"
            if not await _claim(self._redis, key, DELEGATION_REALERT_SECONDS):
                return None
            return BehaviourFinding(
                kind="delegated_unprecedented",
                rule_id="agentic-delegated-action-unprecedented",
                title=f"{agent} did something for {person} they never do themselves: {action}",
                description=(
                    f"The AI agent {agent} took a {sensitivity}-sensitivity action ({action}) with the access "
                    f"{person} delegated to it. {person} has not taken this action themselves in the history "
                    "fusion keeps. Either something other than the person told the agent to (an instruction "
                    "planted in what it read), or the access it holds is wider than what the person uses it for."
                ),
                severity=AlertSeverity.HIGH,
                tactics=["defense-evasion", "privilege-escalation"],
                techniques=DETECTION_TECHNIQUES["agentic-delegated-action-unprecedented"],
                at=event_time(fields),
                # The agent's own principal: revoking it stops the agent, and
                # leaves the person whose access it borrowed signed in.
                username=agent,
                evidence=[
                    {
                        "agent": agent,
                        "on_behalf_of": person,
                        "action": action,
                        "sensitivity": sensitivity,
                        "person_rarity": float(rarity),
                    }
                ],
            )
        key = f"{self._prefix}:nobody:{tenant}:{agent}:{action}"
        if not await _claim(self._redis, key, DELEGATION_REALERT_SECONDS):
            return None
        return BehaviourFinding(
            kind="unattributed_sensitive",
            rule_id="agentic-unattributed-sensitive-action",
            title=f"{agent} took a {sensitivity}-sensitivity action for no person: {action}",
            description=(
                f"The AI agent {agent} took a {sensitivity}-sensitivity action ({action}) and the record names "
                "no person it acted for. An agent running on its own authority is fine when someone owns it; "
                "with no person on the record, nobody is accountable for what it does."
            ),
            severity=AlertSeverity.MEDIUM,
            tactics=["defense-evasion"],
            techniques=DETECTION_TECHNIQUES["agentic-unattributed-sensitive-action"],
            at=event_time(fields),
            username=agent,
            evidence=[{"agent": agent, "action": action, "sensitivity": sensitivity}],
        )


class AgenticBehaviours:
    """The watches, run together on one event. Fail-soft per watch."""

    def __init__(self, redis: Any, *, decoy_markers: DecoyMarkerSource | None = None) -> None:
        self.web_shell = WebShellChainWatch(redis)
        self.callbacks = CallbackRotationWatch(redis)
        self.llm = LlmEgressWatch(redis)
        self.delegation = DelegationWatch(redis)
        self.decoy_markers = DecoyMarkerWatch(redis, decoy_markers) if decoy_markers is not None else None

    async def observe(self, tenant: str, fields: dict[str, Any]) -> list[BehaviourFinding]:
        if not tenant:
            return []
        out: list[BehaviourFinding] = []
        watches: list[Any] = [self.web_shell, self.callbacks, self.llm, self.delegation]
        if self.decoy_markers is not None:
            watches.append(self.decoy_markers)
        for watch in watches:
            try:
                finding = await watch.observe(tenant, fields)
            except Exception as exc:  # noqa: BLE001 - advisory; detections are not
                logger.debug("agentic_behaviours.unavailable", watch=type(watch).__name__, error=str(exc)[:200])
                continue
            if finding is not None:
                out.append(finding)
        return out


def build_alert(message: dict[str, Any], finding: BehaviourFinding) -> RawAlert | None:
    ocsf = message.get("ocsf_event") or {}
    tenant_raw = message.get("tenant_id") or ocsf.get("tenant_uid")
    try:
        tenant_id = uuid.UUID(str(tenant_raw))
    except (ValueError, TypeError):
        return None
    connector_id, connector_type, class_uid = extract_provenance(message, ocsf)
    digest = hashlib.sha256(json.dumps(finding.evidence, sort_keys=True, default=str).encode()).hexdigest()[:12]
    return RawAlert(
        tenant_id=tenant_id,
        source=f"detection:{finding.rule_id}",
        title=finding.title,
        description=finding.description,
        severity=finding.severity,
        src_ip=finding.src_ip,
        hostname=finding.hostname,
        domain=finding.domain,
        url=finding.url,
        username=finding.username,
        mitre_tactics=finding.tactics,
        mitre_techniques=finding.techniques,
        raw_event=ocsf,
        event_time=datetime.fromtimestamp(finding.at, tz=UTC) if finding.at is not None else None,
        tags=["agentic", f"agentic-behaviour:{finding.kind}", f"evidence:{digest}"],
        connector_id=connector_id,
        connector_type=connector_type,
        ocsf_class_uid=class_uid,
        rule_id=finding.rule_id,
        rule_name=finding.title.split(":")[0] if finding.kind == "web_shell_chain" else finding.rule_id,
    )
