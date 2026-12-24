#!/usr/bin/env python3
"""Build AiSOC's coverage of MITRE ATLAS and the OWASP Top 10 for LLM Applications.

Buyers ask for AI-threat coverage the way they ask for ATT&CK coverage, and
the honest answer has to come from the rules the engine runs, not from a
slide. This joins three things the tree already holds:

* the frameworks, pinned in ``services/api/app/data/ai_threat_frameworks.json``
  (ATLAS at a named release and commit, the OWASP list at its 2025 edition);
* the tags on each rule under ``detections/``: ``atlas.aml.t0051`` names an
  ATLAS technique, ``owasp.llm01`` an OWASP risk;
* which rules the engine actually loads: ``detection_ruleset.json``,
  ``detection_ruleset_imported.json`` and ``windowed_ruleset.json`` beside
  the fusion service.

A technique counts as covered only by a rule that is loaded. A tagged rule
that is disabled or quarantined is listed under the technique as
``not_loaded`` so the gap is visible rather than hidden.

Indirect coverage is kept apart. Thirty-odd ATLAS techniques are adaptations
of an ATT&CK technique and say which (``AML.T0012 Valid Accounts`` is
``T1078``). Rules for that ATT&CK technique are reported under
``via_attack`` with the reference, never folded into ``rules``: a generic
T1078 rule watches accounts, not AI systems, and a reader deciding whether AI
is covered must be able to tell the difference.

``--check`` fails when the committed artefact differs from a fresh build, and
when a rule carries an ATLAS or OWASP tag that names nothing in the pinned
frameworks (a typo there would silently drop coverage).

    python3 scripts/build_ai_threat_coverage.py          # write
    python3 scripts/build_ai_threat_coverage.py --check  # gate
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root, self_test_main  # noqa: E402

ROOT = repo_root()
FRAMEWORKS = ROOT / "services/api/app/data/ai_threat_frameworks.json"
OUT = ROOT / "services/api/app/data/ai_threat_coverage.json"
RULESETS = (
    ROOT / "services/fusion/app/data/detection_ruleset.json",
    ROOT / "services/fusion/app/data/detection_ruleset_imported.json",
    ROOT / "services/fusion/app/data/windowed_ruleset.json",
)

ATLAS_TAG = re.compile(r"^atlas\.(aml\.t\d{4}(?:\.\d{3})?)$")
OWASP_TAG = re.compile(r"^owasp\.(llm\d{2})$")


def _loaded() -> dict[str, list[str]]:
    """Rule id -> ATT&CK ids, for every rule the engine loads."""
    out: dict[str, list[str]] = {}
    for path in RULESETS:
        if not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        rules = data.get("rules", data) if isinstance(data, dict) else data
        for rule in rules:
            if isinstance(rule, dict) and rule.get("id"):
                out[str(rule["id"])] = [str(m).upper() for m in rule.get("mitre") or []]
    return out


def _tagged_rules() -> list[dict[str, Any]]:
    out = []
    for path in sorted(ROOT.glob("detections/**/*.yaml")):
        if path.name == "rule-ids.lock.json":
            continue
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict):
            continue
        tags = [str(t).lower() for t in doc.get("tags") or [] if isinstance(t, str)]
        atlas = [m.group(1).upper() for m in map(ATLAS_TAG.match, tags) if m]
        owasp = [m.group(1).upper() for m in map(OWASP_TAG.match, tags) if m]
        bad = [
            t for t in tags if (t.startswith("atlas.") and not ATLAS_TAG.match(t)) or (t.startswith("owasp.") and not OWASP_TAG.match(t))
        ]
        if atlas or owasp or bad:
            out.append(
                {
                    "id": str(doc.get("id") or ""),
                    "name": str(doc.get("name") or path.stem),
                    "path": str(path.relative_to(ROOT)),
                    "atlas": atlas,
                    "owasp": owasp,
                    "malformed": bad,
                }
            )
    return out


def build() -> tuple[dict[str, Any], list[str]]:
    fw = json.loads(FRAMEWORKS.read_text(encoding="utf-8"))
    loaded = _loaded()
    tagged = _tagged_rules()
    errors: list[str] = []

    atlas_ids = {t["id"] for t in fw["atlas"]["techniques"]}
    owasp_ids = {r["id"] for r in fw["owasp_llm"]["risks"]}
    by_atlas: dict[str, list[dict[str, Any]]] = {}
    by_owasp: dict[str, list[dict[str, Any]]] = {}
    for rule in tagged:
        for bad in rule["malformed"]:
            errors.append(f"{rule['path']}: tag {bad!r} is not atlas.aml.tNNNN[.NNN] or owasp.llmNN")
        entry = {"id": rule["id"], "name": rule["name"], "loaded": rule["id"] in loaded}
        for tid in rule["atlas"]:
            if tid not in atlas_ids:
                errors.append(f"{rule['path']}: {tid} is not a technique in ATLAS {fw['atlas']['version']}")
            by_atlas.setdefault(tid, []).append(entry)
        for rid in rule["owasp"]:
            if rid not in owasp_ids:
                errors.append(f"{rule['path']}: {rid} is not in the OWASP LLM Top 10 {fw['owasp_llm']['version']}")
            by_owasp.setdefault(rid, []).append(entry)

    attack_rules: dict[str, int] = {}
    for mitre in loaded.values():
        for t in set(mitre):
            attack_rules[t] = attack_rules.get(t, 0) + 1

    def split(entries: list[dict[str, Any]]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
        on = sorted(({"id": e["id"], "name": e["name"]} for e in entries if e["loaded"]), key=lambda e: e["id"])
        off = sorted(({"id": e["id"], "name": e["name"]} for e in entries if not e["loaded"]), key=lambda e: e["id"])
        return on, off

    techniques = []
    for t in fw["atlas"]["techniques"]:
        rules, not_loaded = split(by_atlas.get(t["id"], []))
        ref = t.get("attack_reference")
        via = {"attack_id": ref, "loaded_rules": attack_rules.get(ref, 0)} if ref else None
        techniques.append(
            {
                "id": t["id"],
                "name": t["name"],
                "tactics": t.get("tactics", []),
                "parent": t.get("parent"),
                "rules": rules,
                "not_loaded": not_loaded,
                "via_attack": via,
                "status": "covered" if rules else ("indirect" if via and via["loaded_rules"] else "gap"),
            }
        )
    risks = []
    for r in fw["owasp_llm"]["risks"]:
        rules, not_loaded = split(by_owasp.get(r["id"], []))
        risks.append({"id": r["id"], "name": r["name"], "rules": rules, "not_loaded": not_loaded, "status": "covered" if rules else "gap"})

    def tally(items: list[dict[str, Any]]) -> dict[str, int]:
        out = {"total": len(items), "covered": 0, "indirect": 0, "gap": 0}
        for i in items:
            out[i["status"]] += 1
        return out

    artefact = {
        "generated_by": "scripts/build_ai_threat_coverage.py",
        "atlas": {
            "name": fw["atlas"]["name"],
            "version": fw["atlas"]["version"],
            "source": fw["atlas"]["source"],
            "source_commit": fw["atlas"]["source_commit"],
            "tactics": fw["atlas"]["tactics"],
            "summary": tally(techniques),
            "techniques": techniques,
        },
        "owasp_llm": {
            "name": fw["owasp_llm"]["name"],
            "version": fw["owasp_llm"]["version"],
            "source": fw["owasp_llm"]["source"],
            "summary": tally(risks),
            "risks": risks,
        },
    }
    return artefact, errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="prove --check still catches a stale or unbuildable artefact")
    args = parser.parse_args()
    if args.self_test:
        return _self_test()
    missing = [str(p.relative_to(ROOT)) for p in (FRAMEWORKS, *RULESETS[:1]) if not p.is_file()]
    if missing:
        print(f"ai-threat-coverage: refusing to build from a tree without {', '.join(missing)}", file=sys.stderr)
        return 2
    artefact, errors = build()
    rendered = json.dumps(artefact, indent=1, sort_keys=False) + "\n"
    for e in errors:
        print(f"ai-threat-coverage: {e}", file=sys.stderr)
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != rendered:
            print(
                "ai-threat-coverage: services/api/app/data/ai_threat_coverage.json is stale; run scripts/build_ai_threat_coverage.py",
                file=sys.stderr,
            )
            return 1
        if errors:
            return 1
        a, o = artefact["atlas"]["summary"], artefact["owasp_llm"]["summary"]
        summary = f"ATLAS {a['covered']}/{a['total']} covered, {a['indirect']} indirect; OWASP LLM {o['covered']}/{o['total']} covered"
        print(f"ai-threat-coverage: OK. {summary}")
        return 0
    if errors:
        return 1
    OUT.write_text(rendered, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


def _self_test() -> int:
    artefact, errors = build()
    rendered = json.dumps(artefact, indent=1, sort_keys=False) + "\n"
    stale = json.loads(rendered)
    stale["atlas"]["summary"]["covered"] += 1
    extra = [
        ("the tree builds the artefact with no mapping errors", not errors),
        ("a hand-edited coverage count reads as stale", json.dumps(stale, indent=1, sort_keys=False) + "\n" != rendered),
        ("both frameworks are present in the artefact", {"atlas", "owasp_llm"} <= set(artefact)),
    ]
    return self_test_main(Path(__file__).name, ["--check"], extra)


if __name__ == "__main__":
    sys.exit(main())
