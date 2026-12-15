"""
SSRF guard for playbook outbound HTTP steps.

Playbooks let analysts configure ``http`` and ``notify`` steps that make
outbound HTTP requests to arbitrary URLs. Without validation, a playbook
author can target cloud instance metadata services (e.g. AWS
``169.254.169.254``, GCP ``metadata.google.internal``), loopback / private
RFC1918 addresses, or non-HTTP schemes like ``file://`` — a classic
Server-Side Request Forgery (SSRF) class of bug.

This module provides :func:`validate_outbound_url`, called by playbook step
handlers before they hand a URL to ``httpx``. It rejects:

* Schemes other than ``http`` / ``https`` (overridable via
  ``AISOC_SSRF_ALLOWED_SCHEMES``).
* URLs with userinfo (``http://user:pw@host/...``) — these are a common
  credential-smuggling and host-spoofing vector.
* Hostnames or IP literals that resolve to loopback, link-local, private,
  reserved, unspecified, or multicast ranges.
* A blocklist of well-known cloud metadata endpoints (AWS, GCP, Azure,
  Alibaba, Oracle) even if their hostnames happen to resolve to a public IP.
* Hostnames where *any* of the returned addresses is unsafe (defence in
  depth against DNS records that mix one public and one private answer).

Operators can:

* Set ``AISOC_SSRF_ALLOW_PRIVATE=1`` to relax the **private-range** check
  for on-prem deployments where playbooks must reach internal services.
  It does not relax loopback, and this header used to say it did —
  directly contradicting :func:`_is_disallowed_address`'s own docstring
  two hundred lines below, which has always said loopback is rejected
  either way. The code is the correct half: a playbook that can reach
  ``127.0.0.1`` can reach every unauthenticated service on the host
  running the engine, which is a larger hole than the one the flag
  exists to open. Link-local, multicast, reserved, unspecified and
  cloud-metadata literals are likewise always rejected.
* Set ``AISOC_SSRF_EXTRA_BLOCKED_HOSTS=foo.internal,bar.svc`` to extend
  the metadata host blocklist.
* Set ``AISOC_SSRF_ALLOW_HOSTS=127.0.0.1,splunk.tunnel.local`` to admit
  exact hostnames that would otherwise be refused by IP classification —
  the escape for a vendor appliance reachable only through a local
  tunnel (an SSH port-forward lands the "remote" SIEM on loopback, which
  ``AISOC_SSRF_ALLOW_PRIVATE`` deliberately never admits). Exact,
  case-insensitive hostname matches only, no wildcards — and the
  **blocklist always wins**: listing a metadata literal here changes
  nothing, because the blocklist is consulted first.

Failures raise :class:`SSRFError`, which propagates up to the engine and
marks the step as failed via the normal exception path.
"""

from __future__ import annotations

import ipaddress
import os
import socket
from typing import TypeAlias
from urllib.parse import urlsplit

#: What ``ipaddress.ip_address`` returns. Named rather than spelled as the
#: private ``ipaddress._BaseAddress``, which declares none of the ``is_*``
#: properties this module classifies on, so the type checker could not see
#: that a typo in one of them would disable a check.
IPAddress: TypeAlias = ipaddress.IPv4Address | ipaddress.IPv6Address


class SSRFError(ValueError):
    """Raised when an outbound URL is blocked by the SSRF guard."""


# ---------------------------------------------------------------------------
# Static blocklists
# ---------------------------------------------------------------------------

# Hostnames that must never be reached regardless of DNS resolution, e.g.
# operators sometimes wire ``metadata.google.internal`` to a public proxy.
# Comparison is case-insensitive against the URL's hostname (no port).
_DEFAULT_BLOCKED_HOSTS: frozenset[str] = frozenset(
    {
        # AWS / Alibaba IMDS literal
        "169.254.169.254",
        # GCP IMDS
        "metadata.google.internal",
        "metadata",
        # Azure IMDS — its IP literal is the same as AWS; hostname forms vary.
        "metadata.azure.com",
        # Alibaba Cloud
        "100.100.100.200",
        # Oracle Cloud Infrastructure
        "169.254.169.254.nip.io",
    }
)

_DEFAULT_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})


def _env_set(name: str) -> frozenset[str]:
    """Read a comma-separated env var into a lowercase frozenset."""
    raw = os.getenv(name, "") or ""
    return frozenset(part.strip().lower() for part in raw.split(",") if part.strip())


def _allowed_schemes() -> frozenset[str]:
    extra = _env_set("AISOC_SSRF_ALLOWED_SCHEMES")
    return extra or _DEFAULT_ALLOWED_SCHEMES


def _blocked_hosts() -> frozenset[str]:
    return _DEFAULT_BLOCKED_HOSTS | _env_set("AISOC_SSRF_EXTRA_BLOCKED_HOSTS")


def _allowed_hosts() -> frozenset[str]:
    """Operator-named hosts admitted without IP classification.

    Consulted *after* the blocklist, so a metadata literal placed here is
    still refused. Exact hostname matches only: an allowlist that took
    suffixes or wildcards would quietly admit ``evil-metadata.google.internal``
    shapes, and an operator who means one tunneled appliance can name it.
    """
    return _env_set("AISOC_SSRF_ALLOW_HOSTS")


def _allow_private_by_default() -> bool:
    return os.getenv("AISOC_SSRF_ALLOW_PRIVATE", "").strip().lower() in {"1", "true", "yes"}


# ---------------------------------------------------------------------------
# IP classification
# ---------------------------------------------------------------------------


def _is_disallowed_address(ip: IPAddress, *, allow_private: bool) -> tuple[bool, str]:
    """Return ``(blocked, reason)`` for an IP address.

    When ``allow_private`` is True we still reject loopback, link-local,
    unspecified, multicast, and reserved addresses — only the
    private/RFC1918 + ULA bands are loosened.
    """
    if ip.is_loopback:
        return True, "loopback address"
    if ip.is_link_local:
        return True, "link-local address (cloud metadata range)"
    if ip.is_unspecified:
        return True, "unspecified address"
    if ip.is_multicast:
        return True, "multicast address"
    if ip.is_reserved:
        return True, "reserved address"
    # Block IPv4-mapped/IPv4-compatible IPv6 against private v4 ranges.
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            return _is_disallowed_address(mapped, allow_private=allow_private)
    if not allow_private and ip.is_private:
        return True, "private/RFC1918 address"
    return False, ""


def _remedy(reason: str, *, allow_private: bool) -> str:
    """One actionable sentence for the refusal classes operators actually hit.

    A refusal that names only its mechanism reads as a dead end — the
    home-lab shape of this (discussion #2182) is an operator pointing a
    connector at ``localhost``, setting ``AISOC_SSRF_ALLOW_PRIVATE=1``
    because the name of the flag sounds like it should help, and restarting
    in a loop while the guard keeps saying "loopback address". Loopback and
    private-range refusals therefore carry their remedies. The always-blocked
    classes (link-local / metadata / reserved / multicast / unspecified) stay
    remedy-free on purpose: they are the attack surface this guard exists
    for, and there is deliberately no knob to suggest.
    """
    if reason.startswith("loopback"):
        return (
            " Inside an AiSOC container, 'localhost' is the container itself — not the "
            "machine the service runs on. Reach a host-side service by the host's LAN IP "
            "(admitted when AISOC_SSRF_ALLOW_PRIVATE=1), by its compose service name on a "
            "shared Docker network, or by host.docker.internal. AISOC_SSRF_ALLOW_PRIVATE "
            "never admits loopback; a deliberate loopback tunnel needs "
            "AISOC_SSRF_ALLOW_HOSTS=<hostname>."
        )
    if reason.startswith("private") and not allow_private:
        return (
            " Private ranges are refused by default. For an on-prem or home-lab deployment "
            "whose destination genuinely lives on this network, set "
            "AISOC_SSRF_ALLOW_PRIVATE=1 (admits all private ranges) or "
            "AISOC_SSRF_ALLOW_HOSTS=<hostname> (admits just this host), then restart "
            "so every service re-reads it."
        )
    return ""


def _coerce_ip(value: str) -> IPAddress | None:
    """Try to parse ``value`` as an IP address (v4 or v6), return None if not."""
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _resolve_host_addresses(host: str) -> list[IPAddress]:
    """Resolve ``host`` via ``getaddrinfo`` and return all unique IP objects.

    Raises :class:`SSRFError` if the host cannot be resolved.
    """
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFError(f"could not resolve hostname {host!r}: {exc}") from exc

    addrs: list[IPAddress] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        # getaddrinfo types the host as ``str | int`` across families; it is a
        # string for AF_INET/AF_INET6, which are the only families resolved.
        addr_str = str(sockaddr[0]) if sockaddr else ""
        # IPv6 sockaddrs can include zone IDs ("fe80::1%eth0"); strip them.
        addr_str = addr_str.split("%", 1)[0]
        if not addr_str or addr_str in seen:
            continue
        seen.add(addr_str)
        ip = _coerce_ip(addr_str)
        if ip is not None:
            addrs.append(ip)
    if not addrs:
        raise SSRFError(f"hostname {host!r} resolved to no usable addresses")
    return addrs


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def validate_outbound_url(url: str, *, allow_private: bool | None = None) -> str:
    """Validate ``url`` for outbound HTTP calls from playbook steps.

    Parameters
    ----------
    url:
        The candidate URL string.
    allow_private:
        Override the env-driven default. ``True`` permits private/RFC1918
        addresses (still blocks loopback, link-local, metadata literals,
        and explicit blocklist entries). ``None`` falls back to
        ``AISOC_SSRF_ALLOW_PRIVATE``.

    Returns
    -------
    str
        The original URL on success.

    Raises
    ------
    SSRFError
        If the URL is blocked for any reason.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFError("URL is empty")

    try:
        parts = urlsplit(url.strip())
    except ValueError as exc:
        raise SSRFError(f"could not parse URL: {exc}") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in _allowed_schemes():
        raise SSRFError(f"scheme {scheme!r} is not allowed (must be one of {sorted(_allowed_schemes())})")

    # Reject userinfo to avoid credential smuggling and host-confusion attacks.
    if parts.username or parts.password:
        raise SSRFError("URL must not include userinfo (user:password@host)")

    host = (parts.hostname or "").strip().lower()
    if not host:
        raise SSRFError("URL has no hostname")

    # Explicit blocklist takes precedence over IP / DNS checks — and over the
    # operator allowlist below, so a metadata literal cannot be re-admitted.
    blocked = _blocked_hosts()
    if host in blocked:
        raise SSRFError(f"hostname {host!r} is on the SSRF blocklist (cloud metadata or operator-blocked)")

    # An operator-named exact host (AISOC_SSRF_ALLOW_HOSTS) skips IP
    # classification: the escape for a vendor appliance that is only
    # reachable through a local tunnel, where the destination genuinely is
    # loopback and AISOC_SSRF_ALLOW_PRIVATE deliberately does not help.
    if host in _allowed_hosts():
        return url

    if allow_private is None:
        allow_private = _allow_private_by_default()

    # If host is an IP literal, validate it directly.
    literal_ip = _coerce_ip(host)
    if literal_ip is not None:
        blocked_flag, reason = _is_disallowed_address(literal_ip, allow_private=allow_private)
        if blocked_flag:
            raise SSRFError(f"host {host!r} is blocked: {reason}.{_remedy(reason, allow_private=allow_private)}")
        return url

    # Otherwise, resolve the hostname and validate every returned address.
    addresses = _resolve_host_addresses(host)
    for ip in addresses:
        blocked_flag, reason = _is_disallowed_address(ip, allow_private=allow_private)
        if blocked_flag:
            raise SSRFError(
                f"hostname {host!r} resolves to a blocked address {ip} ({reason}).{_remedy(reason, allow_private=allow_private)}"
            )

    return url


__all__ = ["SSRFError", "validate_outbound_url"]
