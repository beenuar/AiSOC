"""The container entrypoint starts on a host without IPv6.

``app/scripts/serve.py`` opened ``socket(AF_INET6, ...)`` unconditionally to
get a dual-stack listener. A kernel booted with ``ipv6.disable=1``, a common
hardening baseline, refuses that call with ``EAFNOSUPPORT``, so the service
crashed before uvicorn started and the stack never became healthy.

These replace only the IPv6 socket constructor with one that fails the way
such a kernel does; every socket that is created is real, and the tests
connect to it.
"""

from __future__ import annotations

import errno
import os
import socket

import pytest
from app.scripts import serve

_REAL_SOCKET = socket.socket


def _kernel_without_ipv6(family: int = socket.AF_INET, *args: object, **kwargs: object) -> socket.socket:
    if family == socket.AF_INET6:
        raise OSError(errno.EAFNOSUPPORT, os.strerror(errno.EAFNOSUPPORT))
    return _REAL_SOCKET(family, *args, **kwargs)  # type: ignore[arg-type]


def _ipv6_available() -> bool:
    try:
        _REAL_SOCKET(socket.AF_INET6, socket.SOCK_STREAM).close()
    except OSError:
        return False
    return True


def test_without_ipv6_it_listens_on_ipv4(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(serve.socket, "socket", _kernel_without_ipv6)

    sock = serve.bind_listener(0)
    try:
        assert sock.family == socket.AF_INET
        host, port = sock.getsockname()
        assert host == "0.0.0.0"
        with _REAL_SOCKET(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(("127.0.0.1", port))
    finally:
        sock.close()


def test_without_ipv6_main_hands_the_listener_to_uvicorn(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(serve.socket, "socket", _kernel_without_ipv6)
    monkeypatch.setenv("PORT", "0")
    launched: list[list[str]] = []
    bound: list[socket.socket] = []
    real_bind = serve.bind_listener

    def keep(port: int) -> socket.socket:
        # execvp is replaced, so main() returns; keep its socket alive past
        # that the way the exec'd uvicorn process would.
        bound.append(real_bind(port))
        return bound[-1]

    monkeypatch.setattr(serve, "bind_listener", keep)
    monkeypatch.setattr(serve.os, "execvp", lambda _file, argv: launched.append(list(argv)))

    serve.main()

    assert len(launched) == 1 and len(bound) == 1
    argv = launched[0]
    try:
        assert int(argv[argv.index("--fd") + 1]) == bound[0].fileno()
        assert os.get_inheritable(bound[0].fileno())
        assert bound[0].family == socket.AF_INET
    finally:
        bound[0].close()


@pytest.mark.skipif(not _ipv6_available(), reason="this host has no IPv6, which the tests above cover")
def test_with_ipv6_it_stays_dual_stack() -> None:
    sock = serve.bind_listener(0)
    try:
        assert sock.family == socket.AF_INET6
        assert sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 0
        port = sock.getsockname()[1]
        with _REAL_SOCKET(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(("127.0.0.1", port))
    finally:
        sock.close()
