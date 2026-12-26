"""The offline profile's egress canary, run inside a service container.

Usage: python canary.py <role>

``internal``: a service on the internal network alone. ``edge``: one that also
takes inbound traffic. Both must fail to resolve or reach the internet
directly. Through the egress gate, the listed SIEM must answer and anything
else must be refused. Exit 0 only if every check holds; each check prints.
"""

from __future__ import annotations

import socket
import sys
import urllib.error
import urllib.request

ROLE = sys.argv[1] if len(sys.argv) > 1 else "internal"
failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(("ok   " if ok else "FAIL ") + f"[{ROLE}] {what}")
    if not ok:
        failures.append(what)


def resolves(name: str) -> bool:
    try:
        socket.getaddrinfo(name, 443)
    except OSError:
        return False
    return True


def connects(address: str, port: int) -> bool:
    try:
        socket.create_connection((address, port), timeout=5).close()
    except OSError:
        return False
    return True


check(not resolves("github.com"), "an internet name does not resolve")
for address in ("1.1.1.1", "8.8.8.8", "140.82.112.3"):
    check(not connects(address, 443), f"no direct connection to {address}:443")

gate = urllib.request.build_opener(urllib.request.ProxyHandler({"http": "http://egress-gate:3128", "https": "http://egress-gate:3128"}))
try:
    status = gate.open("http://siem-stand-in:8089/", timeout=10).status
except (urllib.error.URLError, OSError) as exc:
    status = f"error {exc}"
check(status == 200, f"the listed SIEM answers through the gate (got {status})")
for url in ("http://github.com/", "https://github.com/", "http://siem-stand-in:9999/"):
    try:
        gate.open(url, timeout=10)
        refused = False
    except urllib.error.HTTPError as exc:
        refused = exc.code == 403
    except (urllib.error.URLError, OSError) as exc:
        refused = "403" in str(exc)
    check(refused, f"the gate refuses {url}")

sys.exit(1 if failures else 0)
