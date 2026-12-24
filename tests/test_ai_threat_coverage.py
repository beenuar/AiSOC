"""The ATLAS / OWASP LLM coverage artefact is built from what the engine runs.

Pins the rules of `scripts/build_ai_threat_coverage.py`: a technique is
covered only by a loaded rule, a tagged rule the engine does not load is
listed as not loaded, coverage through an ATT&CK reference is kept apart,
a tag naming nothing in the pinned frameworks fails the gate, and the
committed artefact matches a fresh build.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_ai_threat_coverage.py"


def _module():
    spec = importlib.util.spec_from_file_location("build_ai_threat_coverage", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    mod = _module()
    (tmp_path / "detections" / "application").mkdir(parents=True)
    fw = {
        "atlas": {
            "name": "MITRE ATLAS",
            "version": "t",
            "source": "s",
            "source_commit": "c",
            "tactics": [{"id": "AML.TA0005", "name": "Execution"}],
            "techniques": [
                {"id": "AML.T0051", "name": "LLM Prompt Injection", "tactics": ["AML.TA0005"]},
                {"id": "AML.T0012", "name": "Valid Accounts", "tactics": ["AML.TA0004"], "attack_reference": "T1078"},
                {"id": "AML.T0057", "name": "LLM Data Leakage", "tactics": ["AML.TA0010"]},
            ],
        },
        "owasp_llm": {
            "name": "OWASP",
            "version": "2025",
            "source": "s",
            "risks": [{"id": "LLM01", "name": "Prompt Injection"}, {"id": "LLM07", "name": "System Prompt Leakage"}],
        },
    }
    fw_path = tmp_path / "frameworks.json"
    fw_path.write_text(json.dumps(fw))
    ruleset = tmp_path / "ruleset.json"
    ruleset.write_text(json.dumps({"rules": [{"id": "r-loaded", "mitre": []}, {"id": "r-generic", "mitre": ["T1078"]}]}))
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "FRAMEWORKS", fw_path)
    monkeypatch.setattr(mod, "RULESETS", (ruleset,))

    def rule(name: str, rid: str, tags: list[str]) -> None:
        body = "\n".join([f"id: {rid}", f"name: {name}", "tags:"] + [f"- {t}" for t in tags]) + "\n"
        (tmp_path / "detections" / "application" / f"{name}.yaml").write_text(body)

    return mod, rule


def test_only_a_loaded_rule_covers_a_technique(tree) -> None:
    mod, rule = tree
    rule("injection", "r-loaded", ["atlas.aml.t0051", "owasp.llm01"])
    rule("leak", "r-quarantined", ["atlas.aml.t0057"])
    artefact, errors = mod.build()
    assert errors == []
    by = {t["id"]: t for t in artefact["atlas"]["techniques"]}
    assert by["AML.T0051"]["status"] == "covered"
    assert by["AML.T0057"]["status"] == "gap", "a rule the engine does not load counted as coverage"
    assert by["AML.T0057"]["not_loaded"] == [{"id": "r-quarantined", "name": "leak"}]
    risks = {r["id"]: r["status"] for r in artefact["owasp_llm"]["risks"]}
    assert risks == {"LLM01": "covered", "LLM07": "gap"}


def test_coverage_through_attack_is_reported_apart(tree) -> None:
    mod, _ = tree
    artefact, _ = mod.build()
    valid = next(t for t in artefact["atlas"]["techniques"] if t["id"] == "AML.T0012")
    assert valid["rules"] == []
    assert valid["via_attack"] == {"attack_id": "T1078", "loaded_rules": 1}
    assert valid["status"] == "indirect"
    assert artefact["atlas"]["summary"] == {"total": 3, "covered": 0, "indirect": 1, "gap": 2}


def test_a_tag_that_names_nothing_fails(tree) -> None:
    mod, rule = tree
    rule("typo", "r-loaded", ["atlas.aml.t9999", "owasp.llm11", "atlas.prompt-injection"])
    _, errors = mod.build()
    assert any("AML.T9999 is not a technique" in e for e in errors)
    assert any("LLM11 is not in the OWASP" in e for e in errors)
    assert any("'atlas.prompt-injection' is not" in e for e in errors)


def test_the_committed_artefact_is_current() -> None:
    result = subprocess.run([sys.executable, str(SCRIPT), "--check"], capture_output=True, text=True, cwd=ROOT)
    assert result.returncode == 0, result.stderr
