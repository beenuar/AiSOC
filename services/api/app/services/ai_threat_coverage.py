"""AiSOC's coverage of MITRE ATLAS and the OWASP Top 10 for LLM Applications.

The artefact is built from the rule tags and the engine's loaded rules by
`scripts/build_ai_threat_coverage.py` and gated in CI, so what this serves is
what the engine runs. See that script for what counts as covered and why
coverage through an ATT&CK reference is reported apart from direct coverage.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

__all__ = ["FRAMEWORKS", "coverage"]

_ARTEFACT = Path(__file__).resolve().parents[1] / "data" / "ai_threat_coverage.json"

#: The frameworks this serves, by the key used in the API.
FRAMEWORKS: tuple[str, ...] = ("atlas", "owasp_llm")


@lru_cache(maxsize=1)
def _load() -> dict[str, Any]:
    return json.loads(_ARTEFACT.read_text(encoding="utf-8"))


def coverage(framework: str | None = None, *, status: str | None = None) -> dict[str, Any]:
    """One framework, or both, optionally filtered to `covered`, `indirect` or `gap`."""
    data = _load()
    keys = (framework,) if framework else FRAMEWORKS
    out: dict[str, Any] = {}
    for key in keys:
        block = dict(data[key])
        items_key = "techniques" if key == "atlas" else "risks"
        if status:
            block[items_key] = [i for i in block[items_key] if i["status"] == status]
        out[key] = block
    return out
