"""Dual-stack uvicorn entrypoint for the agents service.

See ``services/api/app/scripts/serve.py`` for the full rationale. Short
version: Python's asyncio sets ``IPV6_V6ONLY=1`` on IPv6 sockets, which
breaks Fly.io health checks (IPv4) when we bind to ``::``. Pre-binding a
dual-stack socket and handing the fd to uvicorn fixes both 6PN (IPv6)
and the fly-proxy edge (IPv4) at once.
"""

from __future__ import annotations

import os
import socket
import sys


def bind_listener(port: int) -> socket.socket:
    """A listening socket for uvicorn: dual-stack where the host allows it.

    The dual-stack socket is the reason this file exists, but it is only
    possible where the kernel has IPv6. A host booted with ``ipv6.disable=1``
    (a common hardening baseline) or a sandboxed container runtime refuses
    ``socket(AF_INET6, ...)`` with ``EAFNOSUPPORT``, and the service then
    crashed before uvicorn started, taking the whole stack's health checks
    with it. On those hosts there is no IPv6 traffic to accept, so an IPv4
    listener on every interface is the same service rather than a degraded one.
    """
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    except OSError as exc:
        print(f"serve: IPv6 is unavailable on this host ({exc}); listening on IPv4 only", file=sys.stderr)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))  # noqa: S104  # nosemgrep -- container listener; compose/Helm governs exposure
    else:
        # Allow IPv4-mapped IPv6 connections (dual-stack).
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("::", port))  # nosemgrep -- container listener; compose/Helm governs exposure
    sock.listen(128)
    return sock


def main() -> None:
    port = int(os.environ.get("PORT", "8084"))

    sock = bind_listener(port)
    os.set_inheritable(sock.fileno(), True)

    os.execvp(
        sys.executable,
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--fd",
            str(sock.fileno()),
        ],
    )


if __name__ == "__main__":
    main()
