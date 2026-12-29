"""Agentic tempo: telling an AI attack agent from a person and from a scanner.

An agentic offensive framework runs the same tools a human red team does. What
it cannot hide is the loop it runs in: a model reads each result before it
picks the next action, so requests arrive in tight bursts separated by the
seconds the model spends thinking, and a blocked payload comes back moments
later re-encoded, split or padded. A person is slower and irregular; a
scanner is fast and never adapts. This module measures the loop.

What it tracks, per actor and per window
----------------------------------------
* **Burst and think cycles.** Requests grouped into bursts by a short gap,
  and the pauses between bursts in the range a model call takes. Three or
  more such cycles is the shape of plan, act, read, plan again.
* **Blocked, then mutated.** A request the WAF or the server refused, followed
  within a minute by the same path with a payload that normalises to the same
  thing and differs as sent: the evasion step. This is the strongest single
  signal here, because a scanner replays and a person rarely re-encodes.
* **Rotating addresses on one fingerprint.** When the source carries a TLS
  fingerprint (JA4 or JA3), the actor is keyed on the fingerprint, user agent
  and target host rather than the address, so a framework that rotates
  residential proxies or TOR exits stays one actor. Three or more addresses
  behind one fingerprint inside the window is recorded as rotation.
* **Breadth and fallback.** Many distinct paths in the window, and a turn to
  API paths after repeated blocks.

What it will not claim
----------------------
An actor with no adaptive signal (no think cycles and no mutation) is never
called agentic, however fast it is. It may be recorded as ``automated``,
which is a different and much weaker statement. A finding fires once per
actor per window; the state behind it is kept so every later alert from the
same actor can carry it.

Time is the event's, not the worker's
-------------------------------------
Connectors poll in batches, so the moment an event reaches this worker says
nothing about when the request was made: a minute of traffic polled at once
would look like one enormous burst. Every timing here uses the event's own
timestamp, and an event with none contributes no timing at all rather than a
guessed one. Re-delivery is idempotent: each request is recorded under a
member derived from what it is, so the same event counted twice is one entry.
"""

from __future__ import annotations

import hashlib
import html
import json
import math
import os
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote_plus

import structlog

from app.models.alert import AlertSeverity, RawAlert
from app.services.provenance import extract_provenance
from app.services.raw_data import decode_raw_data

logger = structlog.get_logger()

#: How far back, in event time, an actor's requests are considered together.
WINDOW_SECONDS = int(os.getenv("AISOC_AGENTIC_WINDOW_SECONDS", "900"))

#: Two requests closer than this are in the same burst.
BURST_GAP_SECONDS = float(os.getenv("AISOC_AGENTIC_BURST_GAP_SECONDS", "1.5"))

#: A burst needs at least this many requests.
BURST_MIN_REQUESTS = int(os.getenv("AISOC_AGENTIC_BURST_MIN_REQUESTS", "3"))

#: The pause between bursts that counts as a model "thinking". Shorter is a
#: burst that never ended; longer is a person, a schedule or a lull.
THINK_MIN_SECONDS = float(os.getenv("AISOC_AGENTIC_THINK_MIN_SECONDS", "2"))
THINK_MAX_SECONDS = float(os.getenv("AISOC_AGENTIC_THINK_MAX_SECONDS", "90"))

#: Cycles of burst-then-think that make the tempo signal.
MIN_THINK_CYCLES = int(os.getenv("AISOC_AGENTIC_MIN_THINK_CYCLES", "3"))

#: Routes a burst must ask for that the actor has not asked for earlier in
#: the window before the pause after it counts as thinking. An agent's burst
#: is its next set of questions; a person's is a page and its assets, or a
#: view calling the same few API routes with different ids. Measured by
#: `scripts/benchmark_agentic_tempo.py`: without it, every simulated person browsing
#: a site was called an agent.
MIN_NOVEL_ROUTES = int(os.getenv("AISOC_AGENTIC_MIN_NOVEL_ROUTES", "2"))

#: How soon after a block a re-encoded payload counts as an evasion attempt.
MUTATION_WINDOW_SECONDS = float(os.getenv("AISOC_AGENTIC_MUTATION_WINDOW_SECONDS", "60"))

#: Distinct addresses behind one fingerprint that count as rotation.
MIN_ROTATING_ADDRESSES = int(os.getenv("AISOC_AGENTIC_MIN_ROTATING_ADDRESSES", "3"))

#: Distinct paths in the window that count as breadth.
MIN_PATH_BREADTH = int(os.getenv("AISOC_AGENTIC_MIN_PATH_BREADTH", "40"))

#: Requests in the window, at a median gap under a second, that count as a
#: machine rate. On its own this makes an actor ``automated``, never agentic.
MIN_MACHINE_RATE_REQUESTS = int(os.getenv("AISOC_AGENTIC_MIN_MACHINE_RATE_REQUESTS", "60"))

#: And at a mean gap under this. The median alone is the gap inside bursts,
#: so a person clicking through an app in bunches minutes apart read as a
#: sustained machine rate; the mean is what makes it sustained.
MACHINE_RATE_MAX_MEAN_GAP_SECONDS = float(os.getenv("AISOC_AGENTIC_MACHINE_RATE_MAX_MEAN_GAP_SECONDS", "2"))

#: Score a finding needs. Every adaptive signal alone sits at or above it, and
#: no non-adaptive signal reaches it alone; `test_no_passive_signal_fires_alone`
#: holds that so a fast scanner can never be called agentic.
SCORE_THRESHOLD = float(os.getenv("AISOC_AGENTIC_SCORE_THRESHOLD", "2.0"))

#: How long the per-actor state outlives the window in wall-clock time. Polled
#: connectors deliver late, so the keys have to survive the polling lag.
STATE_TTL_SECONDS = int(os.getenv("AISOC_AGENTIC_STATE_TTL_SECONDS", str(4 * 3600)))

#: Signals, what each is worth, and whether it shows adaptation.
SIGNAL_WEIGHTS: dict[str, float] = {
    "blocked_then_mutated": 2.4,
    "burst_think_cycles": 2.0,
    "rotating_addresses": 1.2,
    "api_fallback_after_blocks": 0.9,
    "path_breadth": 0.6,
    "anonymizer_egress": 0.5,
    "client_shift": 0.6,
    "random_marker_names": 0.5,
    "machine_rate": 0.4,
}
ADAPTIVE_SIGNALS = frozenset({"blocked_then_mutated", "burst_think_cycles"})

#: The ATT&CK techniques each signal observes. The alert carries the union
#: for the signals present, and `scripts/build_agentic_coverage.py` reads this
#: table (by its literal, without importing the service) to say which of an
#: agentic framework's techniques fusion covers. One table, so the two cannot
#: disagree.
SIGNAL_TECHNIQUES: dict[str, list[str]] = {
    "blocked_then_mutated": ["T1190"],
    "burst_think_cycles": ["T1595.002"],
    "rotating_addresses": ["T1090.002", "T1090.003"],
    "api_fallback_after_blocks": ["T1190"],
    "path_breadth": ["T1595.003", "T1594"],
    "anonymizer_egress": ["T1090.003"],
    "client_shift": ["T1595.002"],
    "random_marker_names": ["T1595.002"],
    "machine_rate": ["T1595.002"],
}

#: What each signal means, in the words the console and the alert use.
SIGNAL_LABELS: dict[str, str] = {
    "blocked_then_mutated": "A blocked payload came back re-encoded, split or padded",
    "burst_think_cycles": "Bursts of requests separated by model-length pauses",
    "rotating_addresses": "One TLS fingerprint behind several source addresses",
    "api_fallback_after_blocks": "Turned to API paths after repeated blocks",
    "path_breadth": "Many distinct paths in a short window",
    "anonymizer_egress": "Requests from an anonymizing network",
    "client_shift": "Switched from a plain client to a headless browser or automation framework",
    "random_marker_names": "Probes and marker files with machine-generated names",
    "machine_rate": "A sustained machine request rate",
}

_BLOCKING_ACTIONS = frozenset(
    {
        "block",
        "blocked",
        "deny",
        "denied",
        "drop",
        "dropped",
        "reject",
        "rejected",
        "challenge",
        "managed_challenge",
        "jschallenge",
        "js_challenge",
        "captcha",
    }
)
_BLOCKING_STATUSES = frozenset({403, 406, 429})
_ANONYMIZER_CLASSES = frozenset({"vpn", "tor_exit", "public_proxy", "residential_proxy"})
_API_PATH = re.compile(r"(?:^|/)(?:api|graphql|v\d+|rest|rpc|odata|swagger|openapi)(?:/|$|\.)", re.IGNORECASE)
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_CONCAT = re.compile(r"""['"]\s*(?:\|\||\+|\.)\s*['"]""")
_WHITESPACE = re.compile(r"[\s\x00]+")
_MAX_BLOCKED_REMEMBERED = 25
_MAX_MARKERS_REMEMBERED = 200

#: Distinct machine-generated marker names that make the signal.
MIN_RANDOM_MARKERS = int(os.getenv("AISOC_AGENTIC_MIN_RANDOM_MARKERS", "3"))

#: User-agent families that are an automation framework or headless browser,
#: and the plain clients an agent typically starts from. A source seen as
#: both inside the window switched tools part-way, which is what the reports
#: on agentic frameworks describe them doing when simple clients are blocked.
_AUTOMATION_FAMILIES = frozenset({"headlesschrome", "phantomjs", "playwright", "puppeteer", "selenium"})
_PLAIN_FAMILIES = frozenset(
    {
        "python-requests",
        "python-httpx",
        "aiohttp",
        "go-http-client",
        "curl",
        "wget",
        "okhttp",
        "java/",
        "chrome",
        "firefox",
        "safari",
        "edg",
        "other",
    }
)

_TOKEN = re.compile(r"[A-Za-z0-9]{10,64}")
_HEX = re.compile(r"^[0-9a-fA-F]+$")

#: What a browser fetches by itself to draw a page. Not a request a person or
#: an agent chose, so it is not part of a burst and not a path explored.
_STATIC_ASSET = re.compile(
    r"\.(?:css|m?js|map|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|otf|eot|mp4|webm|mp3|wav)$",
    re.IGNORECASE,
)
#: A path segment that is an identifier rather than a name: digits, a UUID,
#: or a long hex string. Two requests that differ only here ask one question.
_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{12,})$")
_FILE_STEM = re.compile(r"/([^/?#]+?)\.[A-Za-z0-9]{1,5}$")
_MAX_PATHS_REMEMBERED = 500


# ── Reading a web request out of whatever the connector called it ────────────


def _first(fields: dict[str, Any], *names: str) -> Any:
    for name in names:
        value = fields.get(name)
        if value not in (None, "", [], {}):
            return value
    return None


@dataclass(frozen=True)
class WebRequest:
    """The parts of one request this module reads. All strings, all optional
    except the address."""

    ip: str
    at: float | None
    path: str = ""
    query: str = ""
    method: str = ""
    user_agent: str = ""
    host: str = ""
    tls_fingerprint: str = ""
    tls_kind: str = ""
    blocked: bool = False
    ip_class: str = ""

    @property
    def target(self) -> str:
        return f"{self.path}?{self.query}" if self.query else self.path


def event_time(fields: dict[str, Any]) -> float | None:
    """The request's own time as epoch seconds, or None.

    Accepts epoch seconds, epoch milliseconds and ISO 8601. Anything else is
    None, never the processing time: see the module docstring.
    """
    raw = _first(
        fields,
        "datetime",
        "event_time",
        "time",
        "timestamp",
        "@timestamp",
        "ts",
        "startTime",
        "created_at",
        "occurred_at",
        "rt",
        "TimeCreated",
    )
    if isinstance(raw, dict):
        # Windows event JSON carries `TimeCreated` as {"SystemTime": "..."}.
        raw = raw.get("SystemTime") or raw.get("@SystemTime")
    if raw is None:
        return None
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int | float):
        value = float(raw)
    else:
        text = str(raw).strip()
        try:
            value = float(text)
        except ValueError:
            try:
                parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError:
                return None
            if parsed.tzinfo is None:
                return None
            return parsed.timestamp()
    if value > 1e14:  # microseconds
        value /= 1e6
    elif value > 1e11:  # milliseconds
        value /= 1e3
    return value if value > 0 else None


def vendor_event_time(ocsf: dict[str, Any]) -> datetime | None:
    """When the vendor says the event happened, from the connector's own dict.

    Deliberately not the OCSF ``time``: ingest fills that with its own clock
    when it cannot parse the vendor's, and a polled batch of such events would
    then carry one shared instant, which every timing measure here would read
    as machine speed. The connector's dict and its nested vendor payload are
    read instead, and an event naming no time it can parse has none.
    """
    decoded = decode_raw_data(ocsf) if isinstance(ocsf, dict) else None
    if not isinstance(decoded, dict):
        return None
    fields = dict(decoded)
    nested = decoded.get("raw_event")
    if isinstance(nested, dict):
        fields = {**nested, **decoded}
    seconds = event_time(fields)
    if seconds is None:
        return None
    return datetime.fromtimestamp(seconds, tz=UTC)


def extract_request(fields: dict[str, Any]) -> WebRequest | None:
    """One web request, or None when this event is not one.

    The spellings are the ones the connectors in this tree publish: the
    Cloudflare WAF dataset's camelCase columns, Imperva's, Zeek's HTTP log,
    CEF's `request` and `requestClientApplication`, and the generic snake_case
    names hand-written fixtures use. An event needs an address and at least
    one of a path, a user agent or a TLS fingerprint to be a request at all.
    """
    ip = _first(fields, "src_ip", "clientIP", "client_ip", "clientIPAddress", "id.orig_h", "src", "ip")
    if not isinstance(ip, str):
        return None
    uri = str(_first(fields, "clientRequestPath", "request_uri", "uri", "url_path", "path", "request", "url") or "")
    query = str(_first(fields, "clientRequestQuery", "query_string", "query", "args") or "")
    if "?" in uri and not query:
        uri, _, query = uri.partition("?")
    query = query.lstrip("?")
    if uri.startswith(("http://", "https://")):
        after_scheme = uri.split("://", 1)[1]
        uri = "/" + after_scheme.split("/", 1)[1] if "/" in after_scheme else "/"
    user_agent = str(_first(fields, "userAgent", "user_agent", "http_user_agent", "requestClientApplication", "ua") or "")
    ja4 = _first(fields, "ja4", "ja4Fingerprint", "ja4_fingerprint", "tls_ja4")
    ja3 = _first(fields, "ja3", "ja3Hash", "ja3_hash", "tls_ja3")
    tls_kind, tls_fp = ("ja4", str(ja4)) if ja4 else (("ja3", str(ja3)) if ja3 else ("", ""))
    if not (uri or user_agent or tls_fp):
        return None

    action = str(_first(fields, "action", "waf_action", "securityAction", "disposition", "act") or "").lower()
    status_raw = _first(fields, "status_code", "edgeResponseStatus", "status", "http_status", "response_code")
    try:
        status = int(status_raw) if status_raw is not None and not isinstance(status_raw, bool) else None
    except (TypeError, ValueError):
        status = None
    blocked = action in _BLOCKING_ACTIONS or (status in _BLOCKING_STATUSES)

    return WebRequest(
        ip=ip,
        at=event_time(fields),
        path=uri,
        query=query,
        method=str(_first(fields, "clientRequestHTTPMethodName", "method", "http_method", "requestMethod") or "").upper(),
        user_agent=user_agent,
        host=str(_first(fields, "clientRequestHTTPHost", "host", "http_host", "dhost") or "").lower(),
        tls_fingerprint=tls_fp,
        tls_kind=tls_kind,
        blocked=blocked,
        ip_class=str(fields.get("ip_class") or ""),
    )


def _ua_family(user_agent: str) -> str:
    """Coarse family so a version bump mid-campaign does not split an actor."""
    lowered = user_agent.lower()
    for marker in (
        "headlesschrome",
        "phantomjs",
        "playwright",
        "puppeteer",
        "selenium",
        "python-requests",
        "python-httpx",
        "aiohttp",
        "go-http-client",
        "curl",
        "wget",
        "okhttp",
        "java/",
        "nmap",
        "sqlmap",
        "nuclei",
        "ffuf",
        "gobuster",
    ):
        if marker in lowered:
            return marker
    for marker in ("edg/", "firefox", "chrome", "safari"):
        if marker in lowered:
            return marker.rstrip("/")
    return "other" if user_agent else "none"


def _entropy(token: str) -> float:
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(token)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def marker_names(request: WebRequest) -> list[str]:
    """Names in this request that look machine-generated.

    Read from two places a legitimate application rarely puts random text:
    the stem of a requested file (`/x8Kq2vLm4Zr.php`) and the *names* of
    query parameters (`?a7Hk29dPq=1`). Values are not read: random ids in
    parameter values are ordinary. A token counts when it is 10 to 64
    letters and digits, mixes both, is not pure hexadecimal (hashes and
    object ids are), switches between letters and digits at least three
    times (a readable name such as `report2026final` switches twice), and
    carries at least three bits of entropy per character.
    """
    candidates: list[str] = []
    stem = _FILE_STEM.search(request.path)
    if stem:
        candidates.append(stem.group(1))
    for part in request.query.split("&"):
        name = part.split("=", 1)[0]
        if name:
            candidates.append(name)
    out: list[str] = []
    for candidate in candidates:
        if not _TOKEN.fullmatch(candidate) or _HEX.fullmatch(candidate):
            continue
        if not (any(c.isdigit() for c in candidate) and any(c.isalpha() for c in candidate)):
            continue
        switches = sum(1 for a, b in zip(candidate, candidate[1:], strict=False) if a.isdigit() != b.isdigit())
        if switches < 3:
            continue
        if _entropy(candidate) >= 3.0:
            out.append(candidate)
    return out


def marker_style(token: str) -> str:
    """A coarse naming style, so a convention that drifts mid-campaign shows."""
    case = "mixed" if any(c.isupper() for c in token) and any(c.islower() for c in token) else ("upper" if token.isupper() else "lower")
    length = "short" if len(token) < 16 else ("medium" if len(token) < 32 else "long")
    return f"{case}-{length}"


def actor_key(request: WebRequest) -> tuple[str, str]:
    """The actor this request belongs to, and how the key was formed.

    ``fingerprint`` when the source carries a TLS fingerprint: keyed on the
    fingerprint, the user-agent family and the target host, so an operator
    rotating proxies stays one actor. ``address`` otherwise, which is the
    honest fallback: without a fingerprint nothing on a request ties two
    addresses together, and inventing a tie would merge unrelated clients.
    """
    if request.tls_fingerprint:
        material = f"{request.tls_kind}:{request.tls_fingerprint}|{_ua_family(request.user_agent)}|{request.host}"
        return "fp:" + hashlib.sha256(material.encode()).hexdigest()[:20], "fingerprint"
    return f"ip:{request.ip}", "address"


def is_static_asset(path: str) -> bool:
    return bool(_STATIC_ASSET.search(path.split("?", 1)[0]))


def route(request: WebRequest) -> str:
    """The question a request asks: its path with identifiers removed, and
    its parameter names without their values."""
    segments = ["{id}" if _ID_SEGMENT.match(seg) else seg.lower() for seg in request.path.split("/")]
    names = sorted({part.split("=", 1)[0].lower() for part in request.query.split("&") if part})
    return "/".join(segments) + ("?" + "&".join(names) if names else "")


def skeleton(target: str) -> str:
    """What a payload means once its disguises are removed.

    Repeated URL decoding (double and triple encoding are an evasion), HTML
    entities, SQL inline comments used to split keywords, string
    concatenation used the same way, case, and runs of whitespace or null
    bytes used as padding. Two targets with one skeleton and different raw
    text are the same attempt dressed differently.
    """
    text = target
    for _ in range(3):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    text = html.unescape(text)
    text = _SQL_COMMENT.sub("", text)
    text = _CONCAT.sub("", text)
    text = _WHITESPACE.sub(" ", text)
    return text.strip().lower()


# ── Findings ─────────────────────────────────────────────────────────────────


@dataclass
class TempoSignal:
    kind: str
    detail: str

    @property
    def weight(self) -> float:
        return SIGNAL_WEIGHTS.get(self.kind, 0.0)


@dataclass
class ActorState:
    """What is known about one actor right now. Stored, and stamped onto every
    alert that names one of its addresses."""

    actor_key: str
    key_kind: str
    mode: str  # agentic | automated | unknown
    score: float
    signals: list[TempoSignal] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)
    requests_in_window: int = 0
    think_cycles: int = 0
    mutations: int = 0
    distinct_paths: int = 0
    user_agent_family: str = ""
    tls_kind: str = ""
    #: The JA4 or JA3 itself, so an analyst can block the client at the edge
    #: (``POST /api/v1/agentic/edge-rules``). Empty for an address-keyed actor.
    tls_fingerprint: str = ""
    host: str = ""
    first_seen: float | None = None
    last_seen: float | None = None
    mutation_examples: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "actor_key": self.actor_key,
            "key_kind": self.key_kind,
            "mode": self.mode,
            "score": round(self.score, 3),
            "threshold": SCORE_THRESHOLD,
            "signals": [
                {"kind": s.kind, "label": SIGNAL_LABELS.get(s.kind, s.kind), "detail": s.detail, "weight": s.weight} for s in self.signals
            ],
            "addresses": self.addresses,
            "requests_in_window": self.requests_in_window,
            "think_cycles": self.think_cycles,
            "mutations": self.mutations,
            "distinct_paths": self.distinct_paths,
            "user_agent_family": self.user_agent_family,
            "tls_kind": self.tls_kind,
            "tls_fingerprint": self.tls_fingerprint,
            "host": self.host,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "window_seconds": WINDOW_SECONDS,
            "mutation_examples": self.mutation_examples,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ActorState:
        return cls(
            actor_key=str(data.get("actor_key") or ""),
            key_kind=str(data.get("key_kind") or ""),
            mode=str(data.get("mode") or "unknown"),
            score=float(data.get("score") or 0.0),
            signals=[
                TempoSignal(kind=str(s.get("kind")), detail=str(s.get("detail"))) for s in data.get("signals") or [] if isinstance(s, dict)
            ],
            addresses=[str(a) for a in data.get("addresses") or []],
            requests_in_window=int(data.get("requests_in_window") or 0),
            think_cycles=int(data.get("think_cycles") or 0),
            mutations=int(data.get("mutations") or 0),
            distinct_paths=int(data.get("distinct_paths") or 0),
            user_agent_family=str(data.get("user_agent_family") or ""),
            tls_kind=str(data.get("tls_kind") or ""),
            tls_fingerprint=str(data.get("tls_fingerprint") or ""),
            host=str(data.get("host") or ""),
            first_seen=data.get("first_seen"),
            last_seen=data.get("last_seen"),
            mutation_examples=[m for m in data.get("mutation_examples") or [] if isinstance(m, dict)],
        )


@dataclass
class TempoFinding:
    """An actor that has just crossed the threshold, once per window."""

    state: ActorState
    request: WebRequest


def think_cycles(timestamps: list[float], routes: list[str] | None = None) -> int:
    """Bursts of at least `BURST_MIN_REQUESTS` followed by a model-length pause.

    The last burst counts only once the pause after it has been seen, which
    is why a single burst still in progress is zero cycles. With ``routes``
    (one per timestamp), a burst also has to ask for `MIN_NOVEL_ROUTES`
    routes not asked for in an earlier burst: the tracker always passes them.
    """
    if len(timestamps) < BURST_MIN_REQUESTS:
        return 0
    pairs = sorted(zip(timestamps, routes if routes is not None else [None] * len(timestamps), strict=False), key=lambda p: p[0])
    bursts: list[list[tuple[float, str | None]]] = [[pairs[0]]]
    for previous, current in zip(pairs, pairs[1:], strict=False):
        if current[0] - previous[0] <= BURST_GAP_SECONDS:
            bursts[-1].append(current)
        else:
            bursts.append([current])
    cycles = 0
    seen: set[str] = set()
    for burst, following in zip(bursts, bursts[1:], strict=False):
        pause = following[0][0] - burst[-1][0]
        novel = {r for _, r in burst if r is not None} - seen
        seen |= {r for _, r in burst if r is not None}
        if routes is not None and len(novel) < MIN_NOVEL_ROUTES:
            continue
        if len(burst) >= BURST_MIN_REQUESTS and THINK_MIN_SECONDS <= pause <= THINK_MAX_SECONDS:
            cycles += 1
    return cycles


def _median_gap(timestamps: list[float]) -> float | None:
    ordered = sorted(timestamps)
    gaps = sorted(b - a for a, b in zip(ordered, ordered[1:], strict=False))
    if not gaps:
        return None
    middle = len(gaps) // 2
    return gaps[middle] if len(gaps) % 2 else (gaps[middle - 1] + gaps[middle]) / 2


def classify(signals: list[TempoSignal]) -> tuple[str, float]:
    """Mode and score from the signals present. Each kind counts once."""
    kinds = {s.kind for s in signals}
    score = sum(SIGNAL_WEIGHTS.get(kind, 0.0) for kind in kinds)
    if kinds & ADAPTIVE_SIGNALS and score >= SCORE_THRESHOLD:
        return "agentic", score
    if kinds & {"machine_rate", "path_breadth", "burst_think_cycles", "blocked_then_mutated", "client_shift", "random_marker_names"}:
        return "automated", score
    return "unknown", score


class AgenticTempoTracker:
    """Per-actor tempo state in the Redis fusion already runs. Fail-soft."""

    def __init__(self, redis: Any, *, key_prefix: str = "aisoc:agentic", window_seconds: int | None = None) -> None:
        self._redis = redis
        self._prefix = key_prefix
        self._window = window_seconds if window_seconds is not None else WINDOW_SECONDS

    def _key(self, kind: str, tenant: str, subject: str) -> str:
        return f"{self._prefix}:{kind}:{tenant}:{subject}"

    async def observe(self, tenant: str, fields: dict[str, Any]) -> TempoFinding | None:
        """Record one event; return a finding the first time its actor crosses."""
        request = extract_request(fields)
        if request is None or not tenant:
            return None
        try:
            return await self._observe(tenant, request)
        except Exception as exc:  # noqa: BLE001 - advisory; detections are not
            logger.debug("agentic_tempo.unavailable", error=str(exc)[:200])
            return None

    async def _observe(self, tenant: str, request: WebRequest) -> TempoFinding | None:
        actor, key_kind = actor_key(request)
        r = self._redis
        ttl = STATE_TTL_SECONDS
        member_material = f"{request.at}|{request.ip}|{request.method}|{request.target}"
        member = hashlib.sha256(member_material.encode()).hexdigest()[:24]

        # The address resolves to the actor for every later alert, whatever
        # produced it. Written before anything can fail on timing.
        await r.set(self._key("ip2actor", tenant, request.ip), actor, ex=ttl)

        ips_key = self._key("ips", tenant, actor)
        await r.hset(ips_key, request.ip, str(request.at or time.time()))
        await r.expire(ips_key, ttl)

        markers = marker_names(request)
        if markers:
            markers_key = self._key("markers", tenant, actor)
            if await r.scard(markers_key) < _MAX_MARKERS_REMEMBERED:
                await r.sadd(markers_key, *markers)
            await r.expire(markers_key, ttl)
        families_key = self._key("uafamilies", tenant, actor)
        await r.sadd(families_key, _ua_family(request.user_agent))
        await r.expire(families_key, ttl)

        # A page's assets are fetched by the browser, not chosen: they are not
        # paths explored and not part of a burst. The request still binds the
        # address to the actor and still counts toward its user agents above.
        chosen = not is_static_asset(request.path)
        paths_key = self._key("paths", tenant, actor)
        if chosen and request.path and await r.scard(paths_key) < _MAX_PATHS_REMEMBERED:
            await r.sadd(paths_key, request.path)
        await r.expire(paths_key, ttl)

        timestamps: list[float] = []
        routes: list[str] = []
        mutations = 0
        examples: list[dict[str, str]] = []
        api_fallback = False
        blocked_count = 0
        if request.at is not None:
            ts_key = self._key("ts", tenant, actor)
            if chosen:
                # The route rides in the member, so the window holds when and
                # what each request asked in one structure.
                await r.zadd(ts_key, {f"{member}|{route(request)}": request.at})
            newest = await r.zrange(ts_key, -1, -1, withscores=True)
            horizon = (float(newest[0][1]) if newest else request.at) - self._window
            await r.zremrangebyscore(ts_key, "-inf", horizon)
            await r.expire(ts_key, ttl)
            for raw_member, score in await r.zrange(ts_key, 0, -1, withscores=True):
                text = raw_member.decode() if isinstance(raw_member, bytes) else str(raw_member)
                timestamps.append(float(score))
                # A member written before routes were stored is its own route.
                routes.append(text.split("|", 1)[1] if "|" in text else text)

            mutations, examples, blocked_count, api_fallback = await self._mutations(tenant, actor, request, horizon)

        state = await self._state(tenant, actor, key_kind, request, timestamps, mutations, examples, blocked_count, api_fallback, routes)
        await r.set(self._key("state", tenant, actor), json.dumps(state.as_dict()), ex=ttl)

        if state.mode != "agentic":
            return None
        # Once per actor per window. SET NX is the claim: two workers seeing
        # the crossing event at once raise one finding between them.
        claimed = await r.set(self._key("fired", tenant, actor), "1", ex=self._window, nx=True)
        if not claimed:
            return None
        return TempoFinding(state=state, request=request)

    async def _mutations(self, tenant: str, actor: str, request: WebRequest, horizon: float) -> tuple[int, list[dict[str, str]], int, bool]:
        """Count blocked-then-mutated attempts, remembering this one if blocked."""
        r = self._redis
        blocked_key = self._key("blocked", tenant, actor)
        mutations_key = self._key("mutations", tenant, actor)
        at = request.at if request.at is not None else 0.0
        skel = skeleton(request.target)
        raw_blocked = await r.lrange(blocked_key, 0, -1)
        earlier: list[dict[str, Any]] = []
        for item in raw_blocked or []:
            try:
                earlier.append(json.loads(item.decode() if isinstance(item, bytes) else item))
            except ValueError:
                continue

        for prior in earlier:
            age = at - float(prior.get("t", 0))
            if not (0 < age <= MUTATION_WINDOW_SECONDS):
                continue
            if prior.get("path") != request.path or prior.get("skel") != skel or prior.get("raw") == request.target:
                continue
            example = json.dumps({"blocked": str(prior.get("raw"))[:300], "retried_as": request.target[:300]})
            await r.zadd(mutations_key, {hashlib.sha256(example.encode()).hexdigest()[:24] + "|" + example: at})
            break
        await r.zremrangebyscore(mutations_key, "-inf", horizon)
        await r.expire(mutations_key, STATE_TTL_SECONDS)

        if request.blocked and (request.path or request.query):
            await r.lpush(blocked_key, json.dumps({"t": at, "path": request.path, "skel": skel, "raw": request.target}))
            await r.ltrim(blocked_key, 0, _MAX_BLOCKED_REMEMBERED - 1)
            await r.expire(blocked_key, STATE_TTL_SECONDS)

        recorded = await r.zrange(mutations_key, 0, -1)
        examples: list[dict[str, str]] = []
        for item in recorded or []:
            text = item.decode() if isinstance(item, bytes) else str(item)
            try:
                examples.append(json.loads(text.split("|", 1)[1]))
            except (IndexError, ValueError):
                continue
        blocked_in_window = sum(1 for prior in earlier if float(prior.get("t", 0)) >= horizon) + (1 if request.blocked else 0)
        api_fallback = blocked_in_window >= 3 and bool(_API_PATH.search(request.path)) and not request.blocked
        if api_fallback:
            await r.set(self._key("apifallback", tenant, actor), request.path[:200], ex=STATE_TTL_SECONDS)
        else:
            stored = await r.get(self._key("apifallback", tenant, actor))
            api_fallback = bool(stored)
        return len(examples), examples[-5:], blocked_in_window, api_fallback

    async def _state(
        self,
        tenant: str,
        actor: str,
        key_kind: str,
        request: WebRequest,
        timestamps: list[float],
        mutations: int,
        examples: list[dict[str, str]],
        blocked_count: int,
        api_fallback: bool,
        routes: list[str] | None = None,
    ) -> ActorState:
        r = self._redis
        addresses_raw = await r.hkeys(self._key("ips", tenant, actor))
        addresses = sorted(a.decode() if isinstance(a, bytes) else str(a) for a in addresses_raw or [])
        distinct_paths = int(await r.scard(self._key("paths", tenant, actor)) or 0)

        signals: list[TempoSignal] = []
        cycles = think_cycles(timestamps, routes)
        if cycles >= MIN_THINK_CYCLES:
            signals.append(TempoSignal("burst_think_cycles", f"{cycles} burst-then-pause cycles in {len(timestamps)} requests"))
        if mutations:
            signals.append(TempoSignal("blocked_then_mutated", f"{mutations} blocked payload(s) retried in a different form"))
        if key_kind == "fingerprint" and len(addresses) >= MIN_ROTATING_ADDRESSES:
            signals.append(TempoSignal("rotating_addresses", f"{len(addresses)} addresses behind one {request.tls_kind} fingerprint"))
        if api_fallback:
            signals.append(TempoSignal("api_fallback_after_blocks", f"API paths after {blocked_count} blocked requests"))
        if distinct_paths >= MIN_PATH_BREADTH:
            signals.append(TempoSignal("path_breadth", f"{distinct_paths} distinct paths"))
        raw_markers = await r.smembers(self._key("markers", tenant, actor))
        seen_markers = sorted(m.decode() if isinstance(m, bytes) else str(m) for m in raw_markers or [])
        if len(seen_markers) >= MIN_RANDOM_MARKERS:
            styles = sorted({marker_style(m) for m in seen_markers})
            drift = f"; naming drifted across {len(styles)} styles" if len(styles) > 1 else ""
            signals.append(
                TempoSignal(
                    "random_marker_names", f"{len(seen_markers)} machine-generated names, e.g. {', '.join(seen_markers[:3])}{drift}"
                )
            )
        raw_families = await r.smembers(self._key("uafamilies", tenant, actor))
        families = {f.decode() if isinstance(f, bytes) else str(f) for f in raw_families or []}
        automation = families & _AUTOMATION_FAMILIES
        plain = families & _PLAIN_FAMILIES
        if automation and plain:
            signals.append(
                TempoSignal(
                    "client_shift",
                    f"plain client ({', '.join(sorted(plain))}) and automation ({', '.join(sorted(automation))}) from one source",
                )
            )
        if request.ip_class in _ANONYMIZER_CLASSES:
            signals.append(TempoSignal("anonymizer_egress", request.ip_class))
        median = _median_gap(timestamps)
        span = (max(timestamps) - min(timestamps)) if timestamps else 0.0
        mean_gap = span / (len(timestamps) - 1) if len(timestamps) > 1 else None
        if (
            len(timestamps) >= MIN_MACHINE_RATE_REQUESTS
            and median is not None
            and median < 1.0
            and mean_gap is not None
            and mean_gap <= MACHINE_RATE_MAX_MEAN_GAP_SECONDS
        ):
            signals.append(TempoSignal("machine_rate", f"{len(timestamps)} requests at a median gap of {median:.2f}s"))

        mode, score = classify(signals)
        return ActorState(
            actor_key=actor,
            key_kind=key_kind,
            mode=mode,
            score=score,
            signals=signals,
            addresses=addresses[:50],
            requests_in_window=len(timestamps),
            think_cycles=cycles,
            mutations=mutations,
            distinct_paths=distinct_paths,
            user_agent_family=_ua_family(request.user_agent),
            tls_kind=request.tls_kind,
            tls_fingerprint=request.tls_fingerprint,
            host=request.host,
            first_seen=min(timestamps) if timestamps else None,
            last_seen=max(timestamps) if timestamps else None,
            mutation_examples=examples,
        )

    async def actor_for_address(self, tenant: str, ip: str) -> ActorState | None:
        """The actor behind this address, if one has been seen. None otherwise."""
        if not tenant or not ip:
            return None
        try:
            actor = await self._redis.get(self._key("ip2actor", tenant, ip))
            if not actor:
                return None
            actor_text = actor.decode() if isinstance(actor, bytes) else str(actor)
            raw = await self._redis.get(self._key("state", tenant, actor_text))
            if not raw:
                return None
            return ActorState.from_dict(json.loads(raw.decode() if isinstance(raw, bytes) else raw))
        except Exception as exc:  # noqa: BLE001 - advisory
            logger.debug("agentic_tempo.lookup_failed", error=str(exc)[:200])
            return None


_SEVERITY_FOR = {True: AlertSeverity.HIGH, False: AlertSeverity.MEDIUM}


def build_alert(message: dict[str, Any], fields: dict[str, Any], finding: TempoFinding) -> RawAlert | None:
    """One agentic actor as one alert, naming every signal and its evidence.

    High when a blocked payload was retried in a new form, because that is
    an attacker actively working around a control; medium otherwise. The
    alert carries the actor key as a tag so the console and the API can
    gather everything the actor did.
    """
    ocsf = message.get("ocsf_event") or {}
    tenant_raw = message.get("tenant_id") or ocsf.get("tenant_uid")
    try:
        tenant_id = uuid.UUID(str(tenant_raw))
    except (ValueError, TypeError):
        return None
    state = finding.state
    connector_id, connector_type, class_uid = extract_provenance(message, ocsf)
    kinds = {s.kind for s in state.signals}
    evidence = "; ".join(f"{SIGNAL_LABELS.get(s.kind, s.kind)} ({s.detail})" for s in state.signals)
    techniques = sorted({t for kind in kinds for t in SIGNAL_TECHNIQUES.get(kind, [])})
    tactics = ["reconnaissance"]
    if "T1190" in techniques:
        tactics.append("initial-access")
    if any(t.startswith("T1090") for t in techniques):
        tactics.append("command-and-control")
    who = f"{len(state.addresses)} addresses behind one fingerprint" if state.key_kind == "fingerprint" else finding.request.ip
    return RawAlert(
        tenant_id=tenant_id,
        source="detection:agentic-tempo",
        title=f"AI attack agent tempo from {who}",
        description=(
            f"Requests from this actor show the loop an AI attack agent runs: {evidence}. "
            f"Score {state.score:.2f} against a threshold of {SCORE_THRESHOLD}, over {state.requests_in_window} requests "
            f"in a {WINDOW_SECONDS}s window of event time. Actor {state.actor_key} ({state.key_kind})."
        ),
        severity=_SEVERITY_FOR["blocked_then_mutated" in kinds],
        src_ip=finding.request.ip,
        url=finding.request.target[:2000] or None,
        domain=finding.request.host or None,
        mitre_tactics=tactics,
        mitre_techniques=techniques,
        raw_event=ocsf,
        event_time=datetime.fromtimestamp(finding.request.at, tz=UTC) if finding.request.at is not None else None,
        tags=["agentic", f"agentic-actor:{state.actor_key}", *sorted(f"agentic-signal:{k}" for k in kinds)],
        connector_id=connector_id,
        connector_type=connector_type,
        ocsf_class_uid=class_uid,
        rule_id="agentic-tempo",
        rule_name="AI attack agent tempo",
    )
