"""Entry point: the container runs `python -m app`, which serves on the configured port.

The image used to start uvicorn with `--port 8089` written into its command,
so `AISOC_SLACK_BOT_PORT`, which the README and the compose file both set,
was declared, documented and read by nothing. It is now the port the
process listens on.
"""

from __future__ import annotations

import uvicorn

from app.core.config import get_settings


def main() -> None:
    uvicorn.run("app.main:app", host="0.0.0.0", port=get_settings().AISOC_SLACK_BOT_PORT)  # noqa: S104 - a container listens on every interface


if __name__ == "__main__":
    main()
