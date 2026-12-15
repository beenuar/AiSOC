#!/usr/bin/env python3
"""Generate the ATT&CK technique -> tactic map fusion stamps onto detections.

Detection rules carry ATT&CK technique ids only. Fusion's correlation key and
the attack-chain grouper both read *tactics*, so without this map every
rule-based alert reached them tactic-less: the correlation key narrowed to
entity + rule (different rules on one host never formed one incident) and the
chain grouper had no kill-chain stage to order.

The map is generated from the MITRE ATT&CK Enterprise STIX bundle and
committed, so fusion needs no network at runtime (an air-gapped install gets
the same tactics as a connected one).

Usage:
    python3 scripts/generate_attack_tactic_map.py --release "ATT&CK-v18.1" \
        --bundle enterprise-attack.json --bundle mobile-attack.json
    python3 scripts/generate_attack_tactic_map.py --check
    python3 scripts/generate_attack_tactic_map.py --self-test

``--check`` needs no network. It fails when the committed map is malformed, or
when a technique a shipped rule names resolves to no tactic (neither the id nor
its parent technique is in the map).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def _repo_root() -> Path:
    out = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=Path(__file__).resolve().parent,
        capture_output=True,
        text=True,
        check=True,
    )
    return Path(out.stdout.strip())


MAP_REL = Path("services/fusion/app/data/attack_technique_tactics.json")
RULESETS_REL = (
    Path("services/fusion/app/data/detection_ruleset.json"),
    Path("services/fusion/app/data/windowed_ruleset.json"),
)
#: Enterprise and Mobile name their ids and kill chains differently.
_SOURCES = frozenset({"mitre-attack", "mitre-mobile-attack"})
_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def build_map(bundle: dict) -> dict:
    """Return the committed map's shape from a STIX bundle."""
    objects = bundle.get("objects") or []
    tactic_names: dict[str, str] = {}
    for obj in objects:
        if obj.get("type") != "x-mitre-tactic" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        short = obj.get("x_mitre_shortname")
        name = obj.get("name")
        if isinstance(short, str) and isinstance(name, str):
            tactic_names[short] = name
    techniques: dict[str, list[str]] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        tid = None
        for ref in obj.get("external_references") or []:
            if ref.get("source_name") in _SOURCES and isinstance(ref.get("external_id"), str):
                tid = ref["external_id"]
                break
        if not tid or not _TECHNIQUE_RE.match(tid):
            continue
        names: list[str] = []
        for phase in obj.get("kill_chain_phases") or []:
            if phase.get("kill_chain_name") not in _SOURCES:
                continue
            name = tactic_names.get(phase.get("phase_name", ""))
            if name and name not in names:
                names.append(name)
        if names:
            techniques[tid] = names
    matrix_modified = ""
    for obj in objects:
        if obj.get("type") == "x-mitre-matrix":
            matrix_modified = str(obj.get("modified", ""))
            break
    return {
        "source": "MITRE ATT&CK Enterprise STIX bundle (mitre/cti)",
        "matrix_modified": matrix_modified,
        "techniques": dict(sorted(techniques.items())),
    }


def resolve(mapping: dict[str, list[str]], technique: str) -> list[str]:
    """Tactics for a technique id, falling back to its parent technique."""
    tid = technique.strip().upper()
    if tid in mapping:
        return list(mapping[tid])
    parent = tid.split(".", 1)[0]
    return list(mapping.get(parent, []))


def _rule_techniques(root: Path) -> set[str]:
    found: set[str] = set()
    for rel in RULESETS_REL:
        path = root / rel
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        found.update(m.group(0) for m in re.finditer(r"\bT\d{4}(?:\.\d{3})?\b", text))
    return found


def check(root: Path) -> int:
    path = root / MAP_REL
    if not path.exists():
        print(f"attack tactic map: {MAP_REL} is missing; run --bundle to generate it")
        return 1
    data = json.loads(path.read_text(encoding="utf-8"))
    mapping = data.get("techniques")
    if not isinstance(mapping, dict) or not mapping:
        print("attack tactic map: 'techniques' is empty or not an object")
        return 1
    bad = [k for k, v in mapping.items() if not _TECHNIQUE_RE.match(k) or not isinstance(v, list) or not v]
    if bad:
        print(f"attack tactic map: {len(bad)} malformed entries, e.g. {bad[:5]}")
        return 1
    rule_ids = _rule_techniques(root)
    unmapped = sorted(t for t in rule_ids if not resolve(mapping, t))
    if unmapped:
        print(
            f"attack tactic map: {len(unmapped)} technique ids named by shipped rules resolve to no tactic: "
            f"{unmapped[:20]}. Regenerate the map from a current bundle, or fix the rule's technique id."
        )
        return 1
    print(f"attack tactic map: ok ({len(mapping)} techniques; all {len(rule_ids)} rule technique ids resolve)")
    return 0


def self_test() -> int:
    bundle = {
        "objects": [
            {"type": "x-mitre-tactic", "x_mitre_shortname": "initial-access", "name": "Initial Access"},
            {"type": "x-mitre-tactic", "x_mitre_shortname": "execution", "name": "Execution"},
            {
                "type": "attack-pattern",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1078"}],
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "initial-access"},
                    {"kill_chain_name": "mitre-attack", "phase_name": "execution"},
                ],
            },
            {
                "type": "attack-pattern",
                "revoked": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
            },
        ]
    }
    built = build_map(bundle)["techniques"]
    assert built == {"T1078": ["Initial Access", "Execution"]}, built
    assert resolve(built, "t1078.004") == ["Initial Access", "Execution"], "sub-technique must fall back to parent"
    assert resolve(built, "T9999") == [], "revoked techniques must not resolve"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / MAP_REL).parent.mkdir(parents=True)
        (root / RULESETS_REL[0]).write_text('{"rules":[{"mitre":["T1078.004"]}]}', encoding="utf-8")
        (root / MAP_REL).write_text(json.dumps({"techniques": built}), encoding="utf-8")
        assert check(root) == 0, "a resolvable rule technique must pass"
        (root / RULESETS_REL[0]).write_text('{"rules":[{"mitre":["T1234"]}]}', encoding="utf-8")
        assert check(root) == 1, "an unresolvable rule technique must fail"
        (root / MAP_REL).write_text(json.dumps({"techniques": {}}), encoding="utf-8")
        assert check(root) == 1, "an empty map must fail, never pass vacuously"
    print("generate_attack_tactic_map self-test: ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--bundle", type=Path, action="append", help="A STIX bundle to generate from (enterprise, and mobile for MDM rules); repeatable"
    )
    parser.add_argument("--release", default="", help="The mitre/cti tag the bundle came from, e.g. ATT&CK-v18.1")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    root = _repo_root()
    if args.check:
        return check(root)
    if not args.bundle:
        parser.error("--bundle is required to generate")
    techniques: dict[str, list[str]] = {}
    digests: dict[str, str] = {}
    matrices: list[str] = []
    for bundle_path in args.bundle:
        raw = bundle_path.read_bytes()
        built = build_map(json.loads(raw))
        matrices.append(built["matrix_modified"])
        digests[bundle_path.name] = hashlib.sha256(raw).hexdigest()
        for tid, names in built["techniques"].items():
            # Enterprise first, so a shared id keeps the enterprise tactics.
            techniques.setdefault(tid, names)
    data = {
        "source": "MITRE ATT&CK STIX bundles (mitre/cti)",
        "matrix_modified": sorted(matrices),
        "techniques": dict(sorted(techniques.items())),
        "bundle_sha256": digests,
    }
    data["release"] = args.release
    out = root / MAP_REL
    out.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {MAP_REL} ({len(data['techniques'])} techniques)")
    return check(root)


if __name__ == "__main__":
    sys.exit(main())
