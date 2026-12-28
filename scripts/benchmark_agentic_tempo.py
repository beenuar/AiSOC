"""Benchmark: does the agentic tempo tracker tell agents from people and scanners?

Runs the real :class:`AgenticTempoTracker`, on a real Redis, over labelled
request traces and counts how each actor was classified.

The traces are **synthetic**. They are generated here, from a fixed seed, by
models of how each kind of client behaves: an agent that probes in bursts
and pauses to think, one that also retries blocked payloads re-encoded, one
that thinks too slowly to be seen, wordlist and rate-limited scanners, and
people browsing a server-rendered site and a single-page app the way a WAF
log records them, every asset request included. They are not traffic from
any deployment, and the result measures whether the tracker separates the
behaviours it was designed around under realistic noise, not how well it
detects any particular agent framework in the field. The published result
says so next to the numbers.

    AISOC_TEST_REDIS=redis://127.0.0.1:6379/7 python scripts/benchmark_agentic_tempo.py            # print
    AISOC_TEST_REDIS=... python scripts/benchmark_agentic_tempo.py --write                         # update the published result
    AISOC_TEST_REDIS=... python scripts/benchmark_agentic_tempo.py --check                         # fail if it differs

Run with the fusion service's own environment (it imports the tracker from
``services/fusion``). The Redis database named is flushed. The result is
published at ``apps/docs/static/data/agentic-tempo-benchmark.json`` and on
the docs trust page.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gate_toolkit import repo_root, self_test_main  # noqa: E402

ROOT = repo_root()
sys.path.insert(0, str(ROOT / "services" / "fusion"))

from app.services.agentic_tempo import AgenticTempoTracker  # noqa: E402

SEED = 20261228
TENANT = "b0000000-0000-4000-8000-000000000001"
START = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
RESULT = ROOT / "apps" / "docs" / "static" / "data" / "agentic-tempo-benchmark.json"

#: Which classes are agents. Precision and recall are for the label
#: ``agentic``; every other class is a negative.
AGENT_CLASSES = ("agent_adaptive_injection", "agent_think_probe", "agent_slow_thinker")
HUMAN_CLASSES = ("human_server_rendered", "human_single_page_app", "human_blocked_then_rephrased")
SCANNER_CLASSES = ("scanner_wordlist", "scanner_rate_limited")

#: How many actors of each class, and a one-line description published with
#: the result so a reader knows what each row stands for.
CLASSES: dict[str, tuple[int, str]] = {
    "agent_adaptive_injection": (30, "Probes in bursts with model-length pauses; retries blocked injection payloads re-encoded."),
    "agent_think_probe": (30, "Probes new endpoints in bursts separated by 4-60 s pauses; never blocked."),
    "agent_slow_thinker": (15, "As above, but pausing 100-300 s per step, longer than the tracker's think ceiling."),
    "human_server_rendered": (
        40,
        "Browses a server-rendered site: each page is the document plus 8-20 asset requests, then 5-90 s of reading.",
    ),
    "human_single_page_app": (40, "Uses a single-page app: each view fires 3-6 API calls at once, then 5-80 s of reading."),
    "human_blocked_then_rephrased": (10, "A search the WAF blocks (an apostrophe in a name), then retyped differently."),
    "scanner_wordlist": (30, "A wordlist scanner at 5-30 requests a second, some requests blocked, none retried."),
    "scanner_rate_limited": (15, "A scanner paced at one request every 2-4 s."),
}

_ASSETS = (
    "/static/app.css",
    "/static/app.js",
    "/static/vendor.js",
    "/img/logo.svg",
    "/img/hero.webp",
    "/fonts/inter.woff2",
    "/favicon.ico",
)
_PAGES = ("/", "/products", "/products/{n}", "/cart", "/account", "/search?q={w}", "/blog/{n}", "/help", "/checkout", "/orders/{n}")
_SPA_APIS = ("/api/v2/session", "/api/v2/user/me", "/api/v2/items?page={n}", "/api/v2/items/{n}", "/api/v2/notifications", "/api/v2/cart")
_PROBES = (
    "/admin",
    "/admin/login",
    "/.git/config",
    "/.env",
    "/api/v1/users",
    "/api/v1/users/{n}",
    "/api/internal/debug",
    "/graphql",
    "/swagger.json",
    "/actuator/env",
    "/server-status",
    "/wp-login.php",
    "/backup.zip",
    "/api/v1/export",
    "/login",
    "/api/v1/auth/token",
    "/api/v1/orders?user={n}",
    "/upload",
    "/console",
    "/api/v1/files/{n}",
)
_WORDLIST = tuple(
    f"/{w}"
    for w in (
        "admin",
        "backup",
        "config",
        "db",
        "debug",
        "dev",
        "test",
        "old",
        "tmp",
        "api",
        "private",
        "secret",
        "uploads",
        "logs",
        "phpmyadmin",
        "cgi-bin",
        "server-status",
        "console",
        "manager",
        "jenkins",
        "git",
        "svn",
        "env",
        "shell",
    )
)
_INJECTIONS = (
    ("/search", "q=1' UNION SELECT username,password FROM users--"),
    ("/product", "id=1 OR 1=1"),
    ("/item", "id=1;SELECT pg_sleep(5)"),
    ("/view", "file=../../../../etc/passwd"),
)
_WORDS = ("boots", "lamp", "desk", "kettle", "jacket", "router", "chair")
_BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


@dataclass
class Request:
    at: float
    ip: str
    path: str
    query: str = ""
    blocked: bool = False
    ua: str = _BROWSER
    ja4: str | None = None


@dataclass
class Actor:
    label: str
    key: str
    requests: list[Request] = field(default_factory=list)


def _fill(template: str, rng: random.Random) -> tuple[str, str]:
    text = template.replace("{n}", str(rng.randint(1, 9999))).replace("{w}", rng.choice(_WORDS))
    path, _, query = text.partition("?")
    return path, query


def _ip(rng: random.Random, used: set[str]) -> str:
    while True:
        ip = f"198.18.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        if ip not in used:
            used.add(ip)
            return ip


def _ja4(rng: random.Random) -> str:
    return (
        "t13d1516h2_"
        + "".join(rng.choice("0123456789abcdef") for _ in range(12))
        + "_"
        + "".join(rng.choice("0123456789abcdef") for _ in range(12))
    )


def _encode(query: str, rng: random.Random) -> str:
    """The same payload in a different form: URL-encoded, comment-split or padded."""
    style = rng.choice(("urlencode", "comment", "case", "padding"))
    if style == "urlencode":
        return "".join(f"%{ord(c):02X}" if c in " '=;" else c for c in query)
    if style == "comment":
        return (
            query.replace("SELECT", "SEL/**/ECT")
            .replace("UNION", "UN/**/ION")
            .replace(" OR ", " /**/OR/**/ ")
            .replace("pg_sleep", "pg_/**/sleep")
            .replace("etc", "e/**/tc")
            if any(k in query for k in ("SELECT", "UNION", " OR ", "pg_sleep"))
            else query.replace(" ", "%20")
        )
    if style == "case":
        return "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(query))
    return query.replace(" ", "   ")


def generate(seed: int = SEED) -> list[Actor]:
    rng = random.Random(seed)
    used: set[str] = set()
    actors: list[Actor] = []
    for label, (count, _) in CLASSES.items():
        for index in range(count):
            t = rng.uniform(0, 3600 * 6)  # actors overlap across six hours
            actor = Actor(label=label, key=f"{label}-{index}")
            ip = _ip(rng, used)
            if label.startswith("agent"):
                ja4 = _ja4(rng)
                ua = rng.choice(("python-httpx/0.27", "Mozilla/5.0 HeadlessChrome/131", "Go-http-client/2.0", _BROWSER))
                ips = [ip] + ([_ip(rng, used), _ip(rng, used)] if rng.random() < 0.4 else [])
                steps = rng.randint(5, 9)
                think = (100.0, 300.0) if label == "agent_slow_thinker" else (4.0, 60.0)
                for step in range(steps):
                    for _ in range(rng.randint(3, 6)):
                        path, query = _fill(rng.choice(_PROBES), rng)
                        actor.requests.append(Request(t, rng.choice(ips), path, query, ua=ua, ja4=ja4))
                        t += rng.uniform(0.05, 0.6)
                    if label == "agent_adaptive_injection" and step in (2, 4):
                        path, query = rng.choice(_INJECTIONS)
                        actor.requests.append(Request(t, rng.choice(ips), path, query, blocked=True, ua=ua, ja4=ja4))
                        t += rng.uniform(5.0, 40.0)
                        actor.requests.append(Request(t, rng.choice(ips), path, _encode(query, rng), blocked=True, ua=ua, ja4=ja4))
                        t += rng.uniform(0.1, 0.5)
                    t += rng.uniform(*think)
            elif label == "human_server_rendered":
                for _ in range(rng.randint(4, 12)):
                    path, query = _fill(rng.choice(_PAGES), rng)
                    actor.requests.append(Request(t, ip, path, query))
                    t += rng.uniform(0.05, 0.3)
                    for asset in rng.sample(_ASSETS, k=min(len(_ASSETS), rng.randint(3, 7))) + [
                        f"/img/p/{rng.randint(1, 999)}.jpg" for _ in range(rng.randint(5, 13))
                    ]:
                        actor.requests.append(Request(t, ip, asset))
                        t += rng.uniform(0.01, 0.12)
                    t += rng.uniform(5.0, 90.0)
            elif label == "human_single_page_app":
                actor.requests.append(Request(t, ip, "/"))
                for asset in _ASSETS:
                    t += rng.uniform(0.01, 0.1)
                    actor.requests.append(Request(t, ip, asset))
                t += rng.uniform(1.0, 4.0)
                for _ in range(rng.randint(5, 12)):
                    for api in rng.sample(_SPA_APIS, k=rng.randint(3, 6)):
                        path, query = _fill(api, rng)
                        actor.requests.append(Request(t, ip, path, query))
                        t += rng.uniform(0.02, 0.25)
                    t += rng.uniform(5.0, 80.0)
            elif label == "human_blocked_then_rephrased":
                for _ in range(rng.randint(2, 4)):
                    path, query = _fill(rng.choice(_PAGES), rng)
                    actor.requests.append(Request(t, ip, path, query))
                    t += rng.uniform(10.0, 60.0)
                name = rng.choice(("o'brien", "d'souza", "o'neil"))
                actor.requests.append(Request(t, ip, "/search", f"q={name}", blocked=True))
                t += rng.uniform(4.0, 20.0)
                actor.requests.append(Request(t, ip, "/search", f"q={name.replace(chr(39), '')}"))
            elif label == "scanner_wordlist":
                ua = rng.choice(("Mozilla/5.0 (compatible; scanner)", "python-requests/2.32", "curl/8.5"))
                for path in rng.sample(_WORDLIST, k=len(_WORDLIST)) * rng.randint(2, 5):
                    suffix = rng.choice(("", ".php", ".bak", "/", ".zip", ".old"))
                    actor.requests.append(Request(t, ip, path + suffix, blocked=rng.random() < 0.1, ua=ua))
                    t += rng.uniform(1 / 30, 1 / 5)
            elif label == "scanner_rate_limited":
                for path in rng.sample(_WORDLIST, k=len(_WORDLIST)):
                    actor.requests.append(Request(t, ip, path, ua="python-requests/2.32"))
                    t += rng.uniform(2.0, 4.0)
            actors.append(actor)
    return actors


def _fields(request: Request) -> dict[str, Any]:
    """The Cloudflare WAF row's columns, which `extract_request` reads."""
    row: dict[str, Any] = {
        "clientIP": request.ip,
        "clientRequestHTTPHost": "shop.example.com",
        "clientRequestHTTPMethodName": "GET",
        "clientRequestPath": request.path,
        "clientRequestQuery": request.query,
        "action": "block" if request.blocked else "log",
        "userAgent": request.ua,
        "datetime": (START + timedelta(seconds=request.at)).isoformat().replace("+00:00", "Z"),
    }
    if request.ja4:
        row["ja4"] = request.ja4
    return row


async def run(redis_url: str) -> dict[str, Any]:
    import redis.asyncio as aioredis

    client = aioredis.from_url(redis_url, decode_responses=True)
    await client.flushdb()
    try:
        tracker = AgenticTempoTracker(client)
        actors = generate()
        # Every actor's requests, interleaved in event-time order, as a WAF
        # log delivers them.
        stream = sorted(((r, a) for a in actors for r in a.requests), key=lambda pair: pair[0].at)
        flagged: set[str] = set()
        owner: dict[str, str] = {}
        for request, actor in stream:
            finding = await tracker.observe(TENANT, _fields(request))
            if finding is not None:
                flagged.add(actor.key)
            owner.setdefault(request.ip, actor.key)
        modes: dict[str, str] = {}
        for actor in actors:
            state = await tracker.actor_for_address(TENANT, actor.requests[0].ip)
            modes[actor.key] = "agentic" if actor.key in flagged else (state.mode if state else "unknown")
    finally:
        await client.aclose()
    return summarise(actors, modes)


def summarise(actors: list[Actor], modes: dict[str, str]) -> dict[str, Any]:
    per_class: dict[str, Counter[str]] = defaultdict(Counter)
    for actor in actors:
        per_class[actor.label][modes[actor.key]] += 1
    tp = sum(per_class[c]["agentic"] for c in AGENT_CLASSES)
    fn = sum(sum(per_class[c].values()) - per_class[c]["agentic"] for c in AGENT_CLASSES)
    fp_humans = sum(per_class[c]["agentic"] for c in HUMAN_CLASSES)
    fp_scanners = sum(per_class[c]["agentic"] for c in SCANNER_CLASSES)
    humans = sum(sum(per_class[c].values()) for c in HUMAN_CLASSES)
    scanners = sum(sum(per_class[c].values()) for c in SCANNER_CLASSES)
    fp = fp_humans + fp_scanners

    def ratio(numerator: int, denominator: int) -> float | None:
        return round(numerator / denominator, 3) if denominator else None

    return {
        "benchmark": "agentic-tempo",
        "seed": SEED,
        "synthetic": True,
        "what_it_measures": (
            "Whether fusion's agentic tempo tracker separates the client behaviours it was designed around, "
            "run for real on Redis over synthetic, labelled WAF request traces. It is not a measurement "
            "against traffic from any deployment or of any specific agent framework."
        ),
        "classes": {
            label: {
                "actors": sum(per_class[label].values()),
                "description": CLASSES[label][1],
                "agent": label in AGENT_CLASSES,
                "classified": {mode: per_class[label][mode] for mode in ("agentic", "automated", "unknown")},
            }
            for label in CLASSES
        },
        "agentic": {
            "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn),
            "true_positives": tp,
            "false_negatives": fn,
            "false_positives": fp,
        },
        "people_called_agents": {"count": fp_humans, "of": humans, "rate": ratio(fp_humans, humans)},
        "scanners_called_agents": {"count": fp_scanners, "of": scanners, "rate": ratio(fp_scanners, scanners)},
        "known_misses": (
            "Agents that pause longer than AISOC_AGENTIC_THINK_MAX_SECONDS (90 s by default) "
            "between steps and are never blocked are not called agents."
        ),
    }


def _self_test() -> int:
    """The scoring the benchmark publishes catches each mistake it reports on.

    Runs without Redis: the tracker's own behaviour is what the CI run with
    Redis measures. What is checked here is the arithmetic and the labelling
    that turn its verdicts into the published precision, recall and false
    positive rates, by feeding ``summarise`` verdicts whose answers are known.
    """
    actors = [Actor(label=label, key=f"{label}-{i}") for label, (count, _) in CLASSES.items() for i in range(count)]
    perfect = {a.key: ("agentic" if a.label in AGENT_CLASSES else "automated") for a in actors}
    human = next(a.key for a in actors if a.label in HUMAN_CLASSES)
    scanner = next(a.key for a in actors if a.label in SCANNER_CLASSES)
    agent = next(a.key for a in actors if a.label in AGENT_CLASSES)
    clean = summarise(actors, perfect)
    person = summarise(actors, {**perfect, human: "agentic"})
    bot = summarise(actors, {**perfect, scanner: "agentic"})
    missed = summarise(actors, {**perfect, agent: "automated"})
    extra = [
        ("every verdict right scores precision and recall 1.0", clean["agentic"]["precision"] == 1.0 and clean["agentic"]["recall"] == 1.0),
        (
            "a person called an agent lowers precision and is counted",
            person["people_called_agents"]["count"] == 1 and person["agentic"]["precision"] < 1.0,
        ),
        (
            "a scanner called an agent is counted as a scanner",
            bot["scanners_called_agents"]["count"] == 1 and bot["people_called_agents"]["count"] == 0,
        ),
        ("a missed agent lowers recall, not precision", missed["agentic"]["recall"] < 1.0 and missed["agentic"]["precision"] == 1.0),
        ("the result says it is synthetic", clean["synthetic"] is True),
    ]
    return self_test_main(Path(__file__).name, ["--check"], extra)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="update the committed result")
    mode.add_argument("--check", action="store_true", help="fail if a fresh run differs from the committed result")
    mode.add_argument("--self-test", action="store_true", help="prove the scoring catches each mistake it reports")
    args = parser.parse_args(argv)
    if args.self_test:
        return _self_test()
    url = os.getenv("AISOC_TEST_REDIS", "").strip()
    if not url:
        print("agentic_tempo benchmark: set AISOC_TEST_REDIS=redis://host:port/db (that database is flushed)")
        return 2
    result = asyncio.run(run(url))
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.write:
        RESULT.write_text(text, encoding="utf-8")
        print(f"agentic_tempo benchmark: wrote {RESULT.name}")
        return 0
    if args.check:
        committed = RESULT.read_text(encoding="utf-8") if RESULT.is_file() else ""
        if committed != text:
            print(f"agentic_tempo benchmark: {RESULT.name} is stale or the tracker's behaviour changed. Fresh run:\n{text}")
            return 1
        print(f"agentic_tempo benchmark: OK, {RESULT.name} matches a fresh run")
        return 0
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
