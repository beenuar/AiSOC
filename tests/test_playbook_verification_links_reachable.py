"""A manager's verification link reaches the agents route that answers it.

Agents builds the links on the console origin (``AISOC_CONSOLE_URL``) unless
``AISOC_AGENTS_PUBLIC_URL`` is set. That only works if compose hands agents
the console origin and the console forwards the verification prefix to
agents ahead of its ``/api/v1/:path*`` catch-all, which sends everything else
to the API (which does not serve it).
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PREFIX = "/api/v1/playbook-verifications"


def _service_block(compose: str, name: str) -> str:
    start = compose.index(f"\n  {name}:\n")
    following = [m.start() for m in re.finditer(r"\n  [a-z][a-z0-9-]*:\n", compose[start + 1 :])]
    return compose[start : start + 1 + following[0]] if following else compose[start:]


def test_agents_serves_the_prefix_the_links_use() -> None:
    source = (REPO / "services/agents/app/api/playbooks.py").read_text()
    assert f'APIRouter(prefix="{PREFIX}"' in source


def test_compose_hands_agents_the_console_origin() -> None:
    agents = _service_block((REPO / "docker-compose.yml").read_text(), "agents")
    assert "AISOC_CONSOLE_URL: ${AISOC_CONSOLE_URL:-" in agents
    assert "AISOC_AGENTS_PUBLIC_URL: ${AISOC_AGENTS_PUBLIC_URL:-}" in agents


def test_the_console_forwards_the_prefix_to_agents_before_its_api_catch_all() -> None:
    config = (REPO / "apps/web/next.config.js").read_text()
    forward = re.search(
        r"source:\s*'" + re.escape(PREFIX) + r"/:path\*',\s*destination:\s*`\$\{AGENTS_HOST\}" + re.escape(PREFIX) + r"/:path\*`",
        config,
    )
    assert forward, "the console has no rewrite sending verification links to agents"
    catch_all = config.index("source: '/api/v1/:path*'")
    assert forward.start() < catch_all, "the API catch-all would answer first"
