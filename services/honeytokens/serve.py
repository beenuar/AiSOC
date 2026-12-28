"""Start one of the honeytokens service's two listeners.

    python serve.py decoys     # the decoy responder, on HONEYTOKEN_DECOY_PORT

The token API (``app.main:app``) is started by the image's default command,
which applies the migration chain first. The decoy responder is a separate
process because it faces attackers and the token API does not: two listeners
in one process would put both behind whatever port the reverse proxy is
pointed at. It applies no migrations; the token API's process owns them, and
the responder only reads decoys and records trips in tables that exist once
that process has started.
"""

from __future__ import annotations

import sys

import uvicorn
from app.core.config import settings


def main(argv: list[str]) -> int:
    if argv[1:] != ["decoys"]:
        print("usage: python serve.py decoys", file=sys.stderr)
        return 2
    from app.decoys.responder import create_app

    uvicorn.run(
        create_app(),
        host=settings.decoy_host,
        port=settings.decoy_port,
        # The proxy headers are interpreted by the responder itself, against
        # its own trusted list, not by uvicorn's.
        proxy_headers=False,
        server_header=False,
        log_level="info",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
