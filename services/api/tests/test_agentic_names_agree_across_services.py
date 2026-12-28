"""The agentic names one service writes are the names another reads.

Four services share a vocabulary and import none of each other's code: the
API tags indicators and maps frameworks, the agents' hunt scheduler selects
on that tag and those framework names, fusion watches a list of callback and
model-API hosts, and two corpus hunts match the same hosts. A rename in one
place would leave the others reading a name nothing writes, which fails
silently: no hunt selected, no hunt finding. Each pair is read from source
here, without importing the other service.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import yaml
from app.services.agentic_actors import AGENTIC_TAG

ROOT = Path(__file__).resolve().parents[3]
SCHEDULER = ROOT / "services" / "agents" / "app" / "hunt" / "hypothesis_scheduler.py"
FRAMEWORKS = ROOT / "services" / "api" / "app" / "data" / "agentic_frameworks.json"
BEHAVIOURS = ROOT / "services" / "fusion" / "app" / "services" / "agentic_behaviours.py"
HUNTS = ROOT / "hunts"


def _literal(path: Path, name: str):  # noqa: ANN202 - a parsed literal of any shape
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target: ast.expr = node.targets[0]
            value: ast.expr | None = node.value
        elif isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        else:
            continue
        if isinstance(target, ast.Name) and target.id == name and value is not None:
            return ast.literal_eval(value)
    raise AssertionError(f"{name} is not assigned a literal in {path}")


def _hunt_regex(slug: str, field: str) -> re.Pattern[str]:
    hunt = yaml.safe_load((HUNTS / f"{slug}.yaml").read_text(encoding="utf-8"))
    for indicator in hunt["hypothesis"]["indicators"]:
        if indicator["field"] == field:
            return re.compile(indicator["regex"])
    raise AssertionError(f"{slug} has no regex on {field}")


def test_the_scheduler_selects_on_the_tag_the_api_writes() -> None:
    assert _literal(SCHEDULER, "AGENTIC_TAG") == AGENTIC_TAG


def test_the_scheduler_knows_every_framework_the_api_maps() -> None:
    mapped = {str(f["name"]).lower() for f in json.loads(FRAMEWORKS.read_text(encoding="utf-8"))["frameworks"]}
    assert set(_literal(SCHEDULER, "AGENTIC_FRAMEWORK_FAMILIES")) == mapped


def test_the_callback_hunt_matches_every_host_fusion_watches() -> None:
    pattern = _hunt_regex("agentic-oast-callback", "dst_hostname")
    for host in _literal(BEHAVIOURS, "CALLBACK_SUFFIXES"):
        assert pattern.search(host), host
        assert pattern.search(f"x1y2z3.{host}"), host
    assert not pattern.search("hooks.slack.com")
    assert not pattern.search("notwebhook.site.example")


def test_the_model_api_hunt_matches_every_provider_fusion_watches() -> None:
    pattern = _hunt_regex("agentic-model-api-from-script", "dst_hostname")
    for host in _literal(BEHAVIOURS, "LLM_API_SUFFIXES"):
        assert pattern.search(host), host
    assert not pattern.search("chat.example.com")
