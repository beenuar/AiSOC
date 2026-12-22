#!/usr/bin/env python3
"""Threat actors by sector and country, and how much of their tradecraft fires.

Two artefacts under ``services/api/app/data``:

``threat_actor_profiles.json``
    Every MITRE ATT&CK group (intrusion set, not revoked or deprecated) with
    the techniques ATT&CK records it using, joined to the MISP galaxy's
    threat-actor cluster for the sectors and countries it has targeted. The
    join is by ATT&CK group id where the MISP entry names it (a synonym like
    ``G0007``), otherwise by name or alias, case-insensitively. Sectors are
    folded onto a small fixed vocabulary (the galaxy spells Finance six
    ways); countries are resolved to ISO codes through MISP's country
    cluster, and victims that are organisations ("NATO", "OSCE") are dropped
    rather than guessed. Both sources are pinned by commit. Rebuilt only
    with ``--refresh-sources DIR`` (the three downloaded files), because it
    needs the network.

``threat_informed_coverage.json``
    For every technique any profiled group uses, the executable detection
    rules mapped to it, from the two rulesets the engine loads
    (``detection_ruleset.json`` and ``detection_ruleset_imported.json``,
    the same pair ``generate_corpus_stats.py`` counts as executable). A
    sub-technique's rules are its own; the parent's count is the parent's
    own rules, not a roll-up, so a covered ``T1059.001`` does not make
    ``T1059.005`` look covered. Rebuilt from the tree; ``--check`` fails when
    the committed file is stale.

The ranking by a tenant's sector and countries happens at request time in
``app/services/threat_informed_coverage.py``.

    python3 scripts/build_threat_informed_coverage.py                 # coverage
    python3 scripts/build_threat_informed_coverage.py --check         # gate
    python3 scripts/build_threat_informed_coverage.py --refresh-sources /tmp/src \\
        --attack-commit SHA --misp-commit SHA                          # profiles
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root, self_test_main  # noqa: E402

ROOT = repo_root()
DATA = ROOT / "services/api/app/data"
PROFILES = DATA / "threat_actor_profiles.json"
COVERAGE = DATA / "threat_informed_coverage.json"
RULESETS = (
    ROOT / "services/fusion/app/data/detection_ruleset.json",
    ROOT / "services/fusion/app/data/detection_ruleset_imported.json",
)
TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
GROUP_ID = re.compile(r"^G\d{4}$")

#: The galaxy's sector spellings folded onto one vocabulary. A spelling not
#: listed is dropped, not invented into a sector.
SECTORS: dict[str, tuple[str, ...]] = {
    "government": ("government", "intergovernmental", "embassies", "diplomatic"),
    "defense": ("military", "defense", "defence", "defense industrial base", "aerospace"),
    "finance": ("finance", "financial", "banking", "banks", "cryptocurrency", "insurance", "financial services"),
    "healthcare": ("healthcare", "health", "medical", "pharmaceuticals", "pharmaceutical", "hospitals"),
    "energy": ("energy", "oil and gas", "utilities", "nuclear", "electricity", "mining"),
    "telecommunications": ("telecommunications", "telecoms", "telecomms", "telecom", "isp"),
    "technology": ("high-tech", "information technology", "technology", "it", "software", "electronics manufacturers"),
    "education": ("education", "universities", "academic", "research"),
    "media": ("media", "media and entertainment", "entertainment", "gaming", "gambling companies", "journalists"),
    "civil_society": ("civil society", "ngos", "ngo", "religious organization", "think tanks", "activists", "dissidents"),
    "manufacturing": ("manufacturing", "critical manufacturing", "automotive", "industrial", "chemical"),
    "transportation": ("transportation", "transportation systems", "rail", "logistics", "aviation", "maritime", "shipping"),
    "retail": ("retail", "hospitality", "e-commerce"),
    "legal": ("legal", "law firms"),
    "private_sector": ("private sector", "business"),
}
_SECTOR_OF = {alias: key for key, aliases in SECTORS.items() for alias in aliases}

#: Victim spellings the country cluster does not carry by those names.
_COUNTRY_ALIASES = {
    "united states": "US",
    "usa": "US",
    "us": "US",
    "united kingdom": "GB",
    "uk": "GB",
    "south korea": "KR",
    "korea": "KR",
    "north korea": "KP",
    "russia": "RU",
    "iran": "IR",
    "syria": "SY",
    "vietnam": "VN",
    "taiwan": "TW",
    "czech republic": "CZ",
    "laos": "LA",
}


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _countries(cluster: dict[str, Any]) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    """name -> ISO2, and ISO2 -> {name, continent}."""
    by_name: dict[str, str] = dict(_COUNTRY_ALIASES)
    meta: dict[str, dict[str, str]] = {}
    for value in cluster["values"]:
        m = value.get("meta") or {}
        iso = str(m.get("ISO") or "").upper()
        if not iso:
            continue
        name = str(value.get("description") or value.get("value") or "")
        meta[iso] = {"name": name, "continent": str(m.get("Continent") or "")}
        for spelling in (name, value.get("value") or ""):
            if spelling:
                by_name.setdefault(str(spelling).strip().lower(), iso)
    return by_name, meta


def build_profiles(src: Path, attack_commit: str, misp_commit: str) -> dict[str, Any]:
    attack = _load_json(src / "enterprise-attack.json")
    misp = _load_json(src / "threat-actor.json")
    country_cluster = _load_json(src / "country.json")
    by_name, country_meta = _countries(country_cluster)

    objects = attack["objects"]
    version = next((o.get("x_mitre_version") for o in objects if o["type"] == "x-mitre-collection"), "")
    techniques: dict[str, dict[str, str]] = {}
    for o in objects:
        if o["type"] != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if ext and TECHNIQUE.match(str(ext.get("external_id", ""))):
            tactics = [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
            techniques[o["id"]] = {"id": ext["external_id"], "name": o["name"], "tactics": ",".join(tactics)}

    groups: dict[str, dict[str, Any]] = {}
    for o in objects:
        if o["type"] != "intrusion-set" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        groups[o["id"]] = {
            "id": ext["external_id"],
            "name": o["name"],
            "aliases": sorted({a for a in o.get("aliases", []) if a != o["name"]}),
            "techniques": set(),
        }
    for o in objects:
        if o["type"] == "relationship" and o.get("relationship_type") == "uses" and not o.get("revoked"):
            g, t = groups.get(o["source_ref"]), techniques.get(o["target_ref"])
            if g is not None and t is not None:
                g["techniques"].add(t["id"])

    # MISP entries keyed every way they can be found.
    misp_by_key: dict[str, dict[str, Any]] = {}
    for value in misp["values"]:
        meta = value.get("meta") or {}
        keys = [value["value"], *meta.get("synonyms", [])]
        for k in keys:
            misp_by_key.setdefault(str(k).strip().lower(), value)

    actors = []
    for g in sorted(groups.values(), key=lambda x: x["id"]):
        entry = misp_by_key.get(g["id"].lower())
        if entry is None:
            entry = next((misp_by_key[k.strip().lower()] for k in [g["name"], *g["aliases"]] if k.strip().lower() in misp_by_key), None)
        meta = (entry or {}).get("meta") or {}
        sectors = sorted({_SECTOR_OF[s.strip().lower()] for s in meta.get("cfr-target-category", []) if s.strip().lower() in _SECTOR_OF})
        victims = sorted({by_name[v.strip().lower()] for v in meta.get("cfr-suspected-victims", []) if v.strip().lower() in by_name})
        origin = by_name.get(str(meta.get("country") or meta.get("cfr-suspected-state-sponsor") or "").strip().lower(), "")
        actors.append(
            {
                "id": g["id"],
                "name": g["name"],
                "aliases": g["aliases"],
                "sectors": sectors,
                "countries": victims,
                "origin": origin,
                "techniques": sorted(g["techniques"]),
                "misp_match": (entry or {}).get("value", ""),
            }
        )

    used = {t for a in actors for t in a["techniques"]}
    return {
        "sources": {
            "attack": {
                "repository": "https://github.com/mitre-attack/attack-stix-data",
                "commit": attack_commit,
                "version": version,
            },
            "misp_galaxy": {
                "repository": "https://github.com/MISP/misp-galaxy",
                "commit": misp_commit,
                "clusters": ["threat-actor.json", "country.json"],
            },
        },
        "sector_vocabulary": sorted(SECTORS),
        "countries": {iso: country_meta[iso] for iso in sorted({c for a in actors for c in a["countries"]}) if iso in country_meta},
        "techniques": {
            t["id"]: {"name": t["name"], "tactics": t["tactics"].split(",") if t["tactics"] else []}
            for t in techniques.values()
            if t["id"] in used
        },
        "actors": actors,
    }


def build_coverage(profiles: dict[str, Any]) -> dict[str, Any]:
    by_technique: dict[str, list[str]] = defaultdict(list)
    for path in RULESETS:
        data = _load_json(path)
        rules = data.get("rules", data) if isinstance(data, dict) else data
        for rule in rules:
            if not isinstance(rule, dict) or not rule.get("id"):
                continue
            for m in rule.get("mitre") or []:
                tid = str(m).upper()
                if TECHNIQUE.match(tid):
                    by_technique[tid].append(str(rule["id"]))
    wanted = sorted(profiles["techniques"])
    return {
        "rulesets": [f"services/fusion/app/data/{p.name}" for p in RULESETS],
        "executable_rules": {t: sorted(set(by_technique.get(t, []))) for t in wanted},
    }


def _dump(obj: Any) -> str:
    return json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--check", action="store_true", help="fail if the committed coverage artefact is stale")
    parser.add_argument("--refresh-sources", type=Path, help="directory holding enterprise-attack.json, threat-actor.json, country.json")
    parser.add_argument("--attack-commit", default="")
    parser.add_argument("--misp-commit", default="")
    parser.add_argument("--self-test", action="store_true", help="prove --check still catches a stale or unbuildable artefact")
    args = parser.parse_args(argv)
    if args.self_test:
        return _self_test()
    if not args.refresh_sources:
        missing = [str(p.relative_to(ROOT)) for p in (PROFILES, RULESETS[0]) if not p.is_file()]
        if missing:
            print(f"threat-informed coverage: refusing to build from a tree without {', '.join(missing)}", file=sys.stderr)
            return 2

    if args.refresh_sources:
        if not (args.attack_commit and args.misp_commit):
            print("--refresh-sources needs --attack-commit and --misp-commit: the profiles are pinned", file=sys.stderr)
            return 2
        PROFILES.write_text(_dump(build_profiles(args.refresh_sources, args.attack_commit, args.misp_commit)), encoding="utf-8")
        print(f"wrote {PROFILES.relative_to(ROOT)}")

    profiles = _load_json(PROFILES)
    rendered = _dump(build_coverage(profiles))
    if args.check:
        if not COVERAGE.exists() or COVERAGE.read_text(encoding="utf-8") != rendered:
            print(
                f"FAIL: {COVERAGE.relative_to(ROOT)} is stale: detection rules changed since it was built.\n"
                "Re-run: python3 scripts/build_threat_informed_coverage.py",
                file=sys.stderr,
            )
            return 1
        cov = json.loads(rendered)["executable_rules"]
        covered = sum(1 for v in cov.values() if v)
        print(f"threat-informed coverage: OK. {len(profiles['actors'])} groups, {covered}/{len(cov)} techniques with an executable rule")
        return 0
    COVERAGE.write_text(rendered, encoding="utf-8")
    print(f"wrote {COVERAGE.relative_to(ROOT)}")
    return 0


def _self_test() -> int:
    rendered = _dump(build_coverage(_load_json(PROFILES)))
    stale = json.loads(rendered)
    first = next(iter(stale["executable_rules"]), None)
    if first is not None:
        stale["executable_rules"][first] = not stale["executable_rules"][first]
    extra = [
        ("the tree builds coverage for every profiled technique", bool(json.loads(rendered)["executable_rules"])),
        ("a flipped technique reads as stale", first is not None and _dump(stale) != rendered),
    ]
    return self_test_main(Path(__file__).name, ["--check"], extra)


if __name__ == "__main__":
    sys.exit(main())
