#!/usr/bin/env python3
"""Build the figures on the public trust page from the tree that ships.

The trust page (``apps/docs/docs/trust.mdx``) reads
``apps/docs/static/data/trust.json``. Every figure in it is computed here from
a file in the repository that a gate already keeps true, so the page cannot
say more than CI enforces:

* required status checks on ``main``: ``.github/required-checks.json``
  (``check_required_check_substance.py`` holds each to doing real work);
* gate scripts: ``scripts/check_*.py``, the gates anyone can run alone;
* claims with a gate: the claim-to-gate matrix, parsed by the same function
  ``check_claim_gate_matrix.py`` uses;
* executable detections: ``apps/web/src/data/corpus-stats.json``
  (``generate_corpus_stats.py --check``);
* the newest benchmark run: ``apps/docs/static/data/scoreboard.json``
  (``check_scoreboard.py``), with whether it is a deterministic substrate run
  or a live one;
* the agentic tempo benchmark: ``apps/docs/static/data/agentic-tempo-benchmark.json``,
  which the fusion live job regenerates on a real Redis and compares
  (``scripts/benchmark_agentic_tempo.py --check``). It is synthetic, and the
  page says so with the figures.

Open code-scanning alerts are not in the repository, so they are not written
here: the committed file says ``null`` ("not measured"), and the docs deploy
workflow fills in the live count from the GitHub API at build time with
``--code-scanning-open N``. The page shows "not measured" for a null rather
than a zero.

    python3 scripts/build_trust_page.py           # write
    python3 scripts/build_trust_page.py --check   # fail if the committed file is stale
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root, self_test_main  # noqa: E402

ROOT = repo_root()
OUT = ROOT / "apps" / "docs" / "static" / "data" / "trust.json"
REQUIRED = ROOT / ".github" / "required-checks.json"
MATRIX = ROOT / "docs" / "audit" / "CLAIM_TO_GATE_MATRIX.md"
CORPUS = ROOT / "apps" / "web" / "src" / "data" / "corpus-stats.json"
SCOREBOARD = ROOT / "apps" / "docs" / "static" / "data" / "scoreboard.json"
AGENTIC_TEMPO = ROOT / "apps" / "docs" / "static" / "data" / "agentic-tempo-benchmark.json"


def _claim_statuses() -> list[str]:
    spec = importlib.util.spec_from_file_location("check_claim_gate_matrix", ROOT / "scripts" / "check_claim_gate_matrix.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_claim_gate_matrix"] = module
    spec.loader.exec_module(module)
    statuses: list[str] = module._parse_status_rows(MATRIX.read_text())
    return statuses


def _newest_benchmark() -> dict[str, Any] | None:
    data = json.loads(SCOREBOARD.read_text())
    rows = data["rows"] if isinstance(data, dict) else data
    if not rows:
        return None
    row = max(rows, key=lambda r: (str(r.get("date") or ""), str(r.get("commit_sha") or "")))
    return {
        "date": row.get("date"),
        "agentVersion": row.get("agent_version"),
        "commit": row.get("commit_sha"),
        "kind": "substrate" if row.get("substrate") else "live",
        "mitreAccuracy": row.get("mitre_accuracy"),
    }


def _agentic_tempo() -> dict[str, Any]:
    data = json.loads(AGENTIC_TEMPO.read_text())
    return {
        "synthetic": bool(data["synthetic"]),
        "seed": data["seed"],
        "precision": data["agentic"]["precision"],
        "recall": data["agentic"]["recall"],
        "agents": data["agentic"]["true_positives"] + data["agentic"]["false_negatives"],
        "agentsCaught": data["agentic"]["true_positives"],
        "peopleCalledAgents": data["people_called_agents"]["count"],
        "people": data["people_called_agents"]["of"],
        "scannersCalledAgents": data["scanners_called_agents"]["count"],
        "scanners": data["scanners_called_agents"]["of"],
        "knownMisses": data["known_misses"],
    }


def _missing_inputs() -> list[str]:
    return [str(p.relative_to(ROOT)) for p in (REQUIRED, MATRIX, CORPUS, SCOREBOARD, AGENTIC_TEMPO) if not p.is_file()]


def build(code_scanning_open: int | None = None) -> dict[str, Any]:
    required = json.loads(REQUIRED.read_text())
    statuses = _claim_statuses()
    corpus = json.loads(CORPUS.read_text())
    gates = sorted(p.name for p in (ROOT / "scripts").glob("check_*.py"))
    return {
        "regenerateWith": "python3 scripts/build_trust_page.py",
        "requiredChecks": {
            "count": len(required["contexts"]),
            "branch": required.get("branch"),
            "enforcedFrom": required.get("enforced_from"),
        },
        "gateScripts": len(gates),
        "claims": {
            "total": len(statuses),
            "gated": sum(1 for s in statuses if s.upper().startswith("GATED")),
            "partial": sum(1 for s in statuses if s.upper().startswith("PARTIAL")),
            "noGate": sum(1 for s in statuses if s.upper().startswith("NO GATE")),
        },
        "detections": {"executable": corpus["executable"], "onDisk": corpus["onDisk"]},
        "benchmark": _newest_benchmark(),
        "agenticTempo": _agentic_tempo(),
        "codeScanning": {
            "openAlerts": code_scanning_open,
            "measured": code_scanning_open is not None,
            "note": "Counted from the GitHub code-scanning API when the docs are deployed; null in the repository.",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail if the committed trust.json is stale")
    parser.add_argument("--code-scanning-open", type=int, default=None, help="live open-alert count, at docs build time only")
    parser.add_argument("--self-test", action="store_true", help="prove the --check verdict still catches a stale file")
    args = parser.parse_args(argv)
    if args.self_test:
        return _self_test()
    missing = _missing_inputs()
    if missing:
        print(f"build_trust_page: refusing to build from a tree without {', '.join(missing)}", file=sys.stderr)
        return 2
    if args.check and args.code_scanning_open is not None:
        parser.error("--check compares the committed file, which never carries a live count")
    payload = build(args.code_scanning_open)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if args.check:
        current = OUT.read_text() if OUT.exists() else ""
        if current != text:
            print(f"build_trust_page: {OUT.name} is stale; run python3 scripts/build_trust_page.py", file=sys.stderr)
            return 1
        print(f"build_trust_page: OK, {OUT.name} matches the tree")
        return 0
    OUT.write_text(text)
    print(f"build_trust_page: wrote {OUT}")
    return 0


def _self_test() -> int:
    payload = build()
    current = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    stale = json.loads(current)
    stale["gateScripts"] += 1
    extra = [
        ("the tree builds a payload with every section", all(k in payload for k in ("requiredChecks", "claims", "detections"))),
        ("a stale gate count reads as different from the tree", json.dumps(stale, indent=2, sort_keys=True) + "\n" != current),
        ("the committed file never carries a live code-scanning count", payload["codeScanning"]["openAlerts"] is None),
        ("the agentic tempo benchmark is published as synthetic", payload["agenticTempo"]["synthetic"] is True),
    ]
    return self_test_main(Path(__file__).name, ["--check"], extra)


if __name__ == "__main__":
    raise SystemExit(main())
