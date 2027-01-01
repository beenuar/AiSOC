"""The addresses users reach this install at, from one setting.

``AISOC_PUBLIC_URL`` is a comma-separated list of browser origins: the
scheme, host and port people type to open the console, for example
``https://10.20.0.5`` or ``https://aisoc.corp.internal``. The first is the
canonical one used in links; the rest are other names for the same install.

Everything an outside party has to reach is derived from it unless that
setting is configured on its own: the console base for links, the CORS
allow-list, the passkey relying party and its origins, and the OAuth callback
base. Kept free of the settings class so other services can vendor the rules.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

SETTING = "AISOC_PUBLIC_URL"

_LOOPBACK_NAMES = frozenset({"localhost", "ip6-localhost", "ip6-loopback"})


def parse_public_urls(raw: str | list[str] | None) -> list[str]:
    """Normalise and validate the list. Raises ``ValueError`` naming the setting."""
    if raw is None:
        return []
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    origins: list[str] = []
    for item in items:
        value = str(item).strip()
        if not value:
            continue
        origin = _origin(value)
        if origin not in origins:
            origins.append(origin)
    return origins


def _origin(value: str) -> str:
    parts = urlsplit(value)
    problem = ""
    if parts.scheme not in {"http", "https"}:
        problem = "it must start with https:// or http://"
    elif not parts.hostname:
        problem = "it names no host"
    elif parts.username or parts.password:
        problem = "it carries credentials"
    elif parts.path not in {"", "/"} or parts.query or parts.fragment:
        problem = "an origin has no path, query or fragment"
    if problem:
        raise ValueError(
            f"{SETTING} entry {value!r} is not a browser origin ({problem}). "
            "Give the address people open the console at, e.g. https://10.20.0.5 or https://aisoc.corp.internal."
        )
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"{SETTING} entry {value!r} has an invalid port.") from exc
    host = parts.hostname or ""
    shown = f"[{host}]" if ":" in host else host
    default_port = 443 if parts.scheme == "https" else 80
    return f"{parts.scheme}://{shown}" + (f":{port}" if port and port != default_port else "")


def host_of(origin: str) -> str:
    return urlsplit(origin).hostname or ""


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def is_loopback_host(host: str) -> bool:
    host = host.strip().lower().rstrip(".")
    if host in _LOOPBACK_NAMES or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def passkey_origins(origins: list[str]) -> list[str]:
    """WebAuthn binds a credential to a domain; an IP origin cannot use one."""
    return [o for o in origins if not is_ip_literal(host_of(o))]


def passkey_rp_id(origins: list[str]) -> str:
    """The relying-party ID for the first origin that has a domain, else ``""``."""
    named = passkey_origins(origins)
    return host_of(named[0]) if named else ""
