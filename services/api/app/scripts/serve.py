"""Dual-stack uvicorn entrypoint.

Why this exists:
    uvicorn's ``--host`` accepts a single string. If we pass ``::`` Python's
    asyncio explicitly sets ``IPV6_V6ONLY=1`` on the socket
    (see ``Lib/asyncio/base_events.py``), so the listener only accepts IPv6
    connections. On Fly.io we need both:

    * IPv6 — for 6PN private traffic (``aisoc-demo-api.internal:8000`` from
      sibling apps like the web Next.js rewriter), which routes via IPv6.
    * IPv4 — for ``fly-proxy``'s public health checks against
      ``api.tryaisoc.com/health``, which speak IPv4 to ``127.0.0.1:8000``.

    If we ``--host 0.0.0.0`` we lose 6PN reachability; if we ``--host ::``
    we lose the public health check (returns 503). The clean fix is to
    pre-bind a dual-stack socket with ``IPV6_V6ONLY=0`` and hand the file
    descriptor to uvicorn via ``--fd``.

This wrapper is the production CMD for the API container.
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
    port = int(os.environ.get("PORT", "8000"))

    sock = bind_listener(port)
    # Sockets created via socket.socket() in Python 3.4+ are non-inheritable
    # (close-on-exec). uvicorn re-opens the fd after exec, so we must mark
    # the descriptor as inheritable before handing off.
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
            # Access logs are opt-in here; without them a post-login bounce
            # is undiagnosable (no per-request trace reaches docker logs).
            "--access-log",
        ],
    )


if __name__ == "__main__":
    main()
