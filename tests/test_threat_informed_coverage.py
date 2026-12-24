"""The threat-informed coverage artefacts: pinned, current, and honest."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_threat_informed_coverage.py"


def _module():
    spec = importlib.util.spec_from_file_location("build_tic", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def test_sources_are_pinned_to_commits() -> None:
    data = json.loads((ROOT / "services/api/app/data/threat_actor_profiles.json").read_text())
    for source in data["sources"].values():
        assert re.fullmatch(r"[0-9a-f]{40}", source["commit"]), source


def test_every_actor_technique_and_country_is_well_formed() -> None:
    data = json.loads((ROOT / "services/api/app/data/threat_actor_profiles.json").read_text())
    vocab = set(data["sector_vocabulary"])
    for actor in data["actors"]:
        assert re.fullmatch(r"G\d{4}", actor["id"])
        assert set(actor["sectors"]) <= vocab
        assert set(actor["countries"]) <= set(data["countries"])
        assert set(actor["techniques"]) <= set(data["techniques"])


def test_check_passes_on_the_tree_and_fails_when_a_rule_mapping_changes(tmp_path, monkeypatch) -> None:
    mod = _module()
    assert mod.main(["--check"]) == 0

    # Negative control: copy the ruleset, drop one rule's ATT&CK mapping, and
    # point the generator at the copy. The committed artefact is now stale.
    ruleset = ROOT / "services/fusion/app/data/detection_ruleset.json"
    copy = tmp_path / "detection_ruleset.json"
    shutil.copy(ruleset, copy)
    data = json.loads(copy.read_text())
    rules = data["rules"]
    profiled = set(json.loads((ROOT / "services/api/app/data/threat_actor_profiles.json").read_text())["techniques"])
    victim = next(r for r in rules if set(r.get("mitre") or []) & profiled)
    victim["mitre"] = []
    copy.write_text(json.dumps(data))
    monkeypatch.setattr(mod, "RULESETS", (copy, mod.RULESETS[1]))
    assert mod.main(["--check"]) == 1
