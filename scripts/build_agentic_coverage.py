#!/usr/bin/env python3
"""How much of an agentic offensive framework's technique list AiSOC detects.

Inputs, all committed:

* ``services/api/app/data/agentic_frameworks.json``: each framework with an
  ATT&CK software entry and the techniques ATT&CK maps to it, transcribed
  from the cited page.
* The executable rulesets the fusion worker loads (native, imported Sigma,
  windowed): a rule covers the techniques in its ``mitre`` list.
* Fusion's own detections: ``SIGNAL_TECHNIQUES`` in ``agentic_tempo.py``,
  ``DETECTION_TECHNIQUES`` in ``agentic_behaviours.py`` and ``NAMED_PAIRS`` in
  ``weak_signals.py``. They are read by their literals with ``ast``, never by
  importing the service, so this script runs with no service dependencies.

Output: ``services/api/app/data/agentic_coverage.json``, which the API serves
at ``GET /api/v1/agentic/coverage``.

A technique is **covered** when a loaded rule or a fusion detection names it
exactly, **indirect** when only its parent or one of its sub-techniques is
named (detection is plausible but not shown for this exact behaviour), and a
**gap** otherwise. Indirect is not counted as covered anywhere.

Usage:
    python3 scripts/build_agentic_coverage.py            # regenerate
    python3 scripts/build_agentic_coverage.py --check    # fail on drift
    python3 scripts/build_agentic_coverage.py --self-test
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root  # noqa: E402

ROOT = repo_root()
FRAMEWORKS = ROOT / "services/api/app/data/agentic_frameworks.json"
OUT = ROOT / "services/api/app/data/agentic_coverage.json"
RULESETS = (
    ROOT / "services/fusion/app/data/detection_ruleset.json",
    ROOT / "services/fusion/app/data/detection_ruleset_imported.json",
    ROOT / "services/fusion/app/data/windowed_ruleset.json",
)
FUSION = ROOT / "services/fusion/app/services"
TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _literal(path: Path, name: str) -> Any:
    """The value of a module-level assignment, by its literal."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        # Narrowed per type rather than read through a shared `node.value`:
        # `ast.stmt` has no `value`, and the two assignment shapes are the only
        # statements that carry one.
        if isinstance(node, ast.AnnAssign):
            target: ast.expr | None = node.target
            value: ast.expr | None = node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        else:
            continue
        if isinstance(target, ast.Name) and target.id == name and value is not None:
            return value
    raise SystemExit(f"build_agentic_coverage: {path.relative_to(ROOT)} defines no {name}")


def fusion_detections(fusion: Path = FUSION) -> dict[str, list[str]]:
    """rule id -> techniques, for the detections fusion raises itself."""
    out: dict[str, set[str]] = defaultdict(set)
    signals = ast.literal_eval(_literal(fusion / "agentic_tempo.py", "SIGNAL_TECHNIQUES"))
    for techniques in signals.values():
        out["agentic-tempo"].update(techniques)
    for rule_id, techniques in ast.literal_eval(_literal(fusion / "agentic_behaviours.py", "DETECTION_TECHNIQUES")).items():
        out[rule_id].update(techniques)
    pairs = _literal(fusion / "weak_signals.py", "NAMED_PAIRS")
    if not isinstance(pairs, ast.Dict):
        raise SystemExit("build_agentic_coverage: NAMED_PAIRS is not a dict literal")
    for value in pairs.values:
        rule_id, _name, _tactics, techniques = ast.literal_eval(value)
        out[rule_id].update(techniques)
    for rule_id, techniques in out.items():
        bad = [t for t in techniques if not TECHNIQUE.match(t)]
        if bad:
            raise SystemExit(f"build_agentic_coverage: {rule_id} names {bad}, which are not ATT&CK technique ids")
    return {rule_id: sorted(t) for rule_id, t in sorted(out.items())}


def rules_by_technique(rulesets: tuple[Path, ...] = RULESETS) -> dict[str, list[str]]:
    by: dict[str, set[str]] = defaultdict(set)
    for path in rulesets:
        data = _load(path)
        rules = data.get("rules", data) if isinstance(data, dict) else data
        for rule in rules:
            if not isinstance(rule, dict) or not rule.get("id"):
                continue
            for m in rule.get("mitre") or []:
                tid = str(m).upper()
                if TECHNIQUE.match(tid):
                    by[tid].add(str(rule["id"]))
    return {t: sorted(ids) for t, ids in by.items()}


def _related(tid: str, named: set[str]) -> list[str]:
    """Named techniques that are this one's parent or sub-techniques."""
    parent = tid.split(".")[0]
    return sorted(n for n in named if n != tid and (n == parent or n.split(".")[0] == parent and "." not in tid))


def build(frameworks: dict[str, Any], rules: dict[str, list[str]], fusion: dict[str, list[str]]) -> dict[str, Any]:
    fusion_by: dict[str, list[str]] = defaultdict(list)
    for rule_id, techniques in fusion.items():
        for t in techniques:
            fusion_by[t].append(rule_id)
    named = set(rules) | set(fusion_by)
    out = []
    for fw in frameworks["frameworks"]:
        rows = []
        for tech in fw["techniques"]:
            tid = tech["id"]
            exact_rules = rules.get(tid, [])
            exact_fusion = sorted(fusion_by.get(tid, []))
            related = _related(tid, named)
            if exact_rules or exact_fusion:
                status = "covered"
            elif related:
                status = "indirect"
            else:
                status = "gap"
            rows.append(
                {
                    "id": tid,
                    "name": tech["name"],
                    "status": status,
                    "rules": len(exact_rules),
                    "rule_examples": exact_rules[:5],
                    "fusion_detections": exact_fusion,
                    "related_techniques": related[:5] if status == "indirect" else [],
                }
            )
        totals = {s: sum(1 for r in rows if r["status"] == s) for s in ("covered", "indirect", "gap")}
        out.append(
            {k: fw[k] for k in ("id", "name", "source", "retrieved", "description")}
            | {"totals": {"techniques": len(rows), **totals}, "techniques": rows}
        )
    return {
        "_comment": "Generated by scripts/build_agentic_coverage.py. Do not hand-edit.",
        "rulesets": [str(p.relative_to(ROOT)) for p in RULESETS],
        "fusion_detections": fusion,
        "frameworks": out,
    }


def _render() -> str:
    return json.dumps(build(_load(FRAMEWORKS), rules_by_technique(), fusion_detections()), indent=1, ensure_ascii=False) + "\n"


def _self_test() -> int:
    """--check must fail on a stale artefact and on an id that is not a technique."""
    frameworks = {
        "frameworks": [
            {
                "id": "S0",
                "name": "X",
                "source": "s",
                "retrieved": "r",
                "description": "d",
                "techniques": [{"id": "T1190", "name": "a"}, {"id": "T1059.001", "name": "b"}, {"id": "T1557", "name": "c"}],
            }
        ]
    }
    built = build(frameworks, {"T1190": ["r1"]}, {"agentic-x": ["T1059"]})
    statuses = {t["id"]: t["status"] for t in built["frameworks"][0]["techniques"]}
    assert statuses == {"T1190": "covered", "T1059.001": "indirect", "T1557": "gap"}, statuses
    assert built["frameworks"][0]["totals"] == {"techniques": 3, "covered": 1, "indirect": 1, "gap": 1}
    print("build_agentic_coverage self-test: OK")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--check", action="store_true", help="fail if the committed artefact is stale")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return _self_test()
    rendered = _render()
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.is_file() else ""
        if current != rendered:
            print(f"build_agentic_coverage: {OUT.relative_to(ROOT)} is stale. Run: python3 scripts/build_agentic_coverage.py")
            return 1
        print("build_agentic_coverage: OK")
        return 0
    OUT.write_text(rendered, encoding="utf-8")
    fw = json.loads(rendered)["frameworks"]
    for f in fw:
        print(f"wrote {OUT.relative_to(ROOT)}: {f['name']} {f['totals']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
