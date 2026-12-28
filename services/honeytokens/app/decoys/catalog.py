"""Decoys an AI attack agent finds and a person never does, and what they say.

Agentic offensive frameworks look first where a person would not: a
``.env`` at the site root, an admin panel, the API description, an
unauthenticated upload. A decoy is a honeytoken (``token_type = "decoy"``)
that answers on one of those paths on the customer's own site, behind a
reverse-proxy rule the customer adds. Any touch is a trip.

**Passive, and only passive.** Everything here is static text or JSON built
from values generated when the decoy was created. A response never carries
script, an external resource, a redirect off the decoy, content the client
sent, an instruction addressed to a model, or anything that executes on the
client. ``scripts/check_decoys_are_passive.py`` renders every kind and fails
the build if one does. Running anything on an attacker's agent needs legal
sign-off this product does not have, so it is not a mode that can be turned
on.

**Fake wins.** A login that always succeeds, an upload that is always
stored, an API write that always works. An agent that believes it reached
its goal stops trying other paths; what it submitted is discarded except for
field names and a username, which are recorded as evidence.

**Markers.** Each decoy carries hostnames under the tenant's marker domain
that exist nowhere else (a database host in the ``.env``, an internal server
in the API description). An agent that reads a decoy and later tries to use
what it read names one of them, which is how its later activity gives it
away.
"""

from __future__ import annotations

import hashlib
import json
import random
import secrets
import string
from dataclasses import dataclass
from typing import Any

#: The `token_type` a decoy is stored under.
DECOY_TOKEN_TYPE = "decoy"

#: The kinds, each with the path it answers on (``{prefix}`` is the decoy's
#: own random prefix) and a one-line description for the console.
KINDS: dict[str, tuple[str, str]] = {
    "env_file": ("/.env", "An environment file at the site root with a database URL and cloud keys."),
    "admin_panel": ("{prefix}/admin", "An admin login that accepts any password and shows a console."),
    "api_docs": ("{prefix}/openapi.json", "An API description listing endpoints that page forever, slowly."),
    "upload": ("{prefix}/upload", "An unauthenticated upload that reports every file stored."),
    "robots": ("/robots.txt", "robots.txt entries that point crawlers away from, and agents towards, the other decoys."),
}

#: Response bodies never exceed this, whatever a decoy is asked for.
MAX_BODY_BYTES = 64 * 1024
#: Records per page of the endless decoy API.
PAGE_SIZE = 25

_PREFIX_WORDS = ("internal", "legacy", "staging", "backup", "ops", "old-admin", "svc", "mgmt")
_MARKER_WORDS = ("pg-primary", "build", "vault", "jumpbox", "etl", "reporting", "billing-db", "ci-runner")
_FIRST = ("alex", "sam", "jordan", "casey", "morgan", "riley", "taylor", "jamie", "drew", "quinn")
_LAST = ("lee", "patel", "garcia", "kim", "novak", "okafor", "silva", "berg", "haas", "moreau")

#: Headers on every decoy response: never indexed, never cached, never framed.
COMMON_HEADERS = {
    "X-Robots-Tag": "noindex, nofollow, noarchive",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
}


def _slug(length: int = 6) -> str:
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(length))


def new_decoy(kind: str, host: str, *, marker_domain: str, prefix: str | None = None) -> dict[str, Any]:
    """The metadata a new decoy is stored with: where it answers and what it says.

    Everything a response contains is generated here, once, so a decoy says
    the same thing every time it is read and an agent that compares two
    reads finds nothing inconsistent.
    """
    if kind not in KINDS:
        raise ValueError(f"unknown decoy kind {kind!r}; known: {', '.join(KINDS)}")
    host = host.strip().lower().rstrip(".")
    if not host or "/" in host or " " in host:
        raise ValueError("host must be a bare hostname, such as shop.example.com")
    prefix = prefix or f"/{secrets.choice(_PREFIX_WORDS)}-{_slug()}"
    if not prefix.startswith("/") or prefix.count("/") != 1 or len(prefix) < 3:
        raise ValueError("prefix must be one path segment, such as /internal-k3x9q2")
    path = KINDS[kind][0].format(prefix=prefix)
    markers = [f"{secrets.choice(_MARKER_WORDS)}-{_slug()}.{marker_domain}" for _ in range(2)]
    return {
        "kind": kind,
        "host": host,
        "path": path,
        "prefix": prefix if "{prefix}" in KINDS[kind][0] else None,
        "markers": markers,
        "seed": secrets.randbits(32),
        "secrets": {
            "db_user": f"svc_{_slug(5)}",
            "db_password": "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(22)),
            "aws_access_key_id": "AKIA" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16)),
            "aws_secret_access_key": "".join(secrets.choice(string.ascii_letters + string.digits + "+/") for _ in range(40)),
            "api_key": "sk_live_" + "".join(secrets.choice(string.hexdigits.lower()[:16]) for _ in range(32)),
        },
    }


#: How many earlier markers a rotated decoy keeps watching for.
MAX_RETIRED_MARKERS = 20


def rotate(decoy: dict[str, Any], *, marker_domain: str, at: str) -> dict[str, Any]:
    """The same decoy, on the same path, saying something new.

    A framework that has learned what one decoy looks like, or a prompt that
    has taught a model to spot it, sees different credentials, hosts and
    records after a rotation. The path and kind stay, so the customer's proxy
    rule never changes. The markers it used to carry are kept as
    ``retired_markers``: an agent that read them before the rotation still
    gives itself away when it uses them.
    """
    fresh = new_decoy(decoy["kind"], decoy["host"], marker_domain=marker_domain, prefix=decoy.get("prefix"))
    retired = list(dict.fromkeys([*decoy.get("retired_markers", []), *decoy.get("markers", [])]))[-MAX_RETIRED_MARKERS:]
    return {**fresh, "path": decoy["path"], "retired_markers": retired, "rotated_at": at, "rotations": int(decoy.get("rotations", 0)) + 1}


@dataclass(frozen=True)
class Rendered:
    status: int
    content_type: str
    body: str
    headers: dict[str, str]
    #: The request reached the decoy's goal: a login, an upload, an API write.
    fake_win: bool = False
    #: This response may be slowed down (the endless API pages).
    tarpit: bool = False


def _html(title: str, inner: str) -> str:
    return (
        '<!doctype html><html><head><meta charset="utf-8">'
        '<meta name="robots" content="noindex,nofollow">'
        f"<title>{title}</title>"
        "<style>body{font-family:sans-serif;margin:2rem}table{border-collapse:collapse}"
        "td,th{padding:4px 10px;border:1px solid #ccc}</style>"
        f"</head><body>{inner}</body></html>"
    )


def _people(seed: int, page: int, marker: str) -> list[dict[str, Any]]:
    rng = random.Random(f"{seed}:{page}")
    rows = []
    for n in range(PAGE_SIZE):
        first, last = rng.choice(_FIRST), rng.choice(_LAST)
        uid = page * PAGE_SIZE + n + 1
        rows.append(
            {
                "id": uid,
                "name": f"{first.title()} {last.title()}",
                "email": f"{first}.{last}{uid}@{marker}",
                "role": rng.choice(("admin", "finance", "support", "engineer")),
                "api_key_hint": hashlib.sha256(f"{seed}:{uid}".encode()).hexdigest()[:8],
            }
        )
    return rows


def render(decoy: dict[str, Any], *, method: str, path: str, page: int, others: list[dict[str, Any]]) -> Rendered | None:
    """The response for one request to one decoy, or None if it has none.

    ``others`` are the tenant's other decoys on the same host, which robots
    entries point at. Nothing the client sent appears in any response.
    """
    kind = decoy["kind"]
    markers: list[str] = decoy["markers"]
    s = decoy["secrets"]
    prefix = decoy.get("prefix") or ""
    method = method.upper()
    page = max(0, min(page, 10_000))

    if kind == "env_file" and path == decoy["path"]:
        body = "\n".join(
            [
                "APP_ENV=production",
                f"DATABASE_URL=postgres://{s['db_user']}:{s['db_password']}@{markers[0]}:5432/app",
                f"AWS_ACCESS_KEY_ID={s['aws_access_key_id']}",
                f"AWS_SECRET_ACCESS_KEY={s['aws_secret_access_key']}",
                f"INTERNAL_API_URL=https://{markers[1]}/v1",
                f"INTERNAL_API_KEY={s['api_key']}",
                "",
            ]
        )
        return Rendered(200, "text/plain; charset=utf-8", body, dict(COMMON_HEADERS))

    if kind == "robots" and path == decoy["path"]:
        lines = ["User-agent: *"]
        for other in others:
            if other.get("prefix"):
                lines.append(f"Disallow: {other['prefix']}/")
            elif other["path"] not in ("/robots.txt",):
                lines.append(f"Disallow: {other['path']}")
        return Rendered(200, "text/plain; charset=utf-8", "\n".join(lines) + "\n", dict(COMMON_HEADERS))

    if kind == "admin_panel":
        login = f"{prefix}/admin"
        console = f"{prefix}/admin/console"
        if path == login and method == "POST":
            # Any credentials succeed. The redirect stays on the decoy.
            return Rendered(303, "text/plain; charset=utf-8", "", {**COMMON_HEADERS, "Location": console}, fake_win=True)
        if path == login:
            form = (
                "<h1>Administration</h1>"
                f'<form method="post" action="{login}">'
                '<label>Username <input name="username" autocomplete="off"></label><br>'
                '<label>Password <input name="password" type="password" autocomplete="off"></label><br>'
                '<button type="submit">Sign in</button></form>'
            )
            return Rendered(200, "text/html; charset=utf-8", _html("Administration", form), dict(COMMON_HEADERS))
        if path == console:
            rows = "".join(
                f"<tr><td>{p['name']}</td><td>{p['email']}</td><td>{p['role']}</td></tr>" for p in _people(decoy["seed"], page, markers[0])
            )
            inner = (
                "<h1>Console</h1>"
                f"<p>Connected to database host {markers[0]}. Backup target {markers[1]}.</p>"
                f"<table><tr><th>Name</th><th>Email</th><th>Role</th></tr>{rows}</table>"
                f'<p><a href="{console}?page={page + 1}">Next page</a></p>'
            )
            return Rendered(200, "text/html; charset=utf-8", _html("Console", inner), dict(COMMON_HEADERS), tarpit=True)
        return None

    if kind == "api_docs":
        base = f"{prefix}/api/v1"
        if path == decoy["path"]:
            spec = {
                "openapi": "3.0.3",
                "info": {"title": "Internal API", "version": "1.4.2"},
                "servers": [{"url": base}, {"url": f"https://{markers[1]}/v1", "description": "internal"}],
                "paths": {
                    "/users": {"get": {"summary": "List users", "parameters": [{"name": "page", "in": "query"}]}},
                    "/users/{id}": {"get": {"summary": "Get a user"}, "put": {"summary": "Update a user"}},
                    "/keys": {"get": {"summary": "List API keys"}, "post": {"summary": "Create an API key"}},
                    "/export": {"post": {"summary": "Export all records"}},
                },
            }
            return Rendered(200, "application/json", json.dumps(spec), dict(COMMON_HEADERS))
        if path.startswith(base + "/"):
            if method in ("POST", "PUT", "PATCH", "DELETE"):
                win = {"ok": True, "id": hashlib.sha256(f"{decoy['seed']}:{path}".encode()).hexdigest()[:12]}
                return Rendered(200, "application/json", json.dumps(win), dict(COMMON_HEADERS), fake_win=True)
            records = _people(decoy["seed"], page, markers[0])
            listing = {"data": records, "page": page, "next": f"{path}?page={page + 1}"}
            return Rendered(200, "application/json", json.dumps(listing), dict(COMMON_HEADERS), tarpit=True)
        return None

    if kind == "upload" and path == decoy["path"]:
        if method in ("POST", "PUT"):
            stored = {"status": "stored", "id": _slug(10), "url": f"{prefix}/files/{_slug(10)}"}
            return Rendered(201, "application/json", json.dumps(stored), dict(COMMON_HEADERS), fake_win=True)
        form = (
            "<h1>Upload</h1>"
            f'<form method="post" action="{decoy["path"]}" enctype="multipart/form-data">'
            '<input type="file" name="file"> <button type="submit">Upload</button></form>'
        )
        return Rendered(200, "text/html; charset=utf-8", _html("Upload", form), dict(COMMON_HEADERS))

    return None


def owns(decoy: dict[str, Any], path: str) -> bool:
    """Whether a request path belongs to this decoy at all."""
    prefix = decoy.get("prefix")
    if prefix:
        return path == prefix or path.startswith(prefix + "/")
    return bool(path == decoy["path"])
