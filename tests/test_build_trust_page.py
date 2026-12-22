"""The trust page's figures come from the tree, and a stale page is caught."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _module():
    spec = importlib.util.spec_from_file_location("build_trust_page", ROOT / "scripts" / "build_trust_page.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["build_trust_page"] = module
    spec.loader.exec_module(module)
    return module


def test_figures_are_the_trees_own() -> None:
    payload = _module().build()
    required = json.loads((ROOT / ".github" / "required-checks.json").read_text())
    corpus = json.loads((ROOT / "apps" / "web" / "src" / "data" / "corpus-stats.json").read_text())
    assert payload["requiredChecks"]["count"] == len(required["contexts"])
    assert payload["gateScripts"] == len(list((ROOT / "scripts").glob("check_*.py")))
    assert payload["detections"] == {"executable": corpus["executable"], "onDisk": corpus["onDisk"]}
    claims = payload["claims"]
    assert claims["gated"] + claims["partial"] + claims["noGate"] <= claims["total"]
    rows = json.loads((ROOT / "apps" / "docs" / "static" / "data" / "scoreboard.json").read_text())["rows"]
    assert payload["benchmark"]["date"] == max(r["date"] for r in rows)


def test_code_scanning_is_not_measured_unless_counted() -> None:
    module = _module()
    assert module.build()["codeScanning"] == {
        "openAlerts": None,
        "measured": False,
        "note": "Counted from the GitHub code-scanning API when the docs are deployed; null in the repository.",
    }
    assert module.build(0)["codeScanning"]["measured"] is True, "a counted zero is a measurement"


def test_a_stale_committed_page_fails_the_check(tmp_path, monkeypatch) -> None:
    module = _module()
    stale = tmp_path / "trust.json"
    payload = module.build()
    payload["requiredChecks"]["count"] += 1
    stale.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    monkeypatch.setattr(module, "OUT", stale)
    assert module.main(["--check"]) == 1
    stale.write_text(json.dumps(module.build(), indent=2, sort_keys=True) + "\n")
    assert module.main(["--check"]) == 0
