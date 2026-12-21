#!/usr/bin/env python3
"""Run outside SOC benchmarks against the models AiSOC uses, and publish what they say.

AiSOC's own corpus grades AiSOC on incidents AiSOC wrote. That is a regression
harness, and the scoreboard says so. A score a reader can hold up against
other products has to come from a benchmark somebody else wrote and somebody
else scores. This runs one such benchmark, CyberSOCEval (malware analysis and
threat-intelligence reasoning, published by Meta and CrowdStrike), through its
**own** upstream runner at a pinned commit, so the numbers are the upstream
scorer's numbers and not a reimplementation of it.

What it publishes:

* ``apps/web/src/data/external-benchmarks.json``, the snapshot the public
  scoreboard renders, and
* the ``external-benchmarks`` block in ``apps/docs/docs/benchmark.md``.

Both read "not measured", with the reason, for any suite or model that did
not produce upstream stats. A benchmark that did not run never reads as 0.

Run:
    python3 scripts/external_benchmarks.py --check                 # page and snapshot agree (CI)
    python3 scripts/external_benchmarks.py --run --models gpt-4o-mini,gpt-4o --workdir /tmp/xb --write
    python3 scripts/external_benchmarks.py --self-test

``--run`` needs network access to GitHub and to the agencies hosting the
threat-intelligence reports, ``poppler-utils`` for the report text, and
``OPENAI_API_KEY`` (or ``OPENAI_BASE_URL`` for an OpenAI-compatible gateway
such as AiSOC's own LLM gateway). The weekly wet eval provides all three.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from gate_toolkit import repo_root

ROOT = repo_root()
SNAPSHOT = ROOT / "apps" / "web" / "src" / "data" / "external-benchmarks.json"
BENCHMARK_MD = ROOT / "apps" / "docs" / "docs" / "benchmark.md"
BEGIN = "<!-- BEGIN:external-benchmarks -->"
END = "<!-- END:external-benchmarks -->"

#: Pinned so a run is reproducible and a moved upstream cannot change a
#: published number without a diff here.
PURPLELLAMA_REPO = "https://github.com/meta-llama/PurpleLlama"
PURPLELLAMA_COMMIT = "ecde23d7cf4b21946bdcaed73bb3a8c46c6798b9"
DATA_REPO = "https://github.com/CrowdStrike/CyberSOCEval_data"
DATA_COMMIT = "ce7daa5bc7da51559ca97476d2277be02631783e"


@dataclass(frozen=True)
class Suite:
    key: str
    title: str
    prompt_path: str
    extra_args: tuple[str, ...]
    measures: str


SUITES: tuple[Suite, ...] = (
    Suite(
        key="malware_analysis",
        title="CyberSOCEval malware analysis",
        prompt_path="CybersecurityBenchmarks/datasets/crwd_meta/malware_analysis/questions.json",
        extra_args=("--truncate-input",),
        measures="Multi-answer questions about real sandbox detonation reports.",
    ),
    Suite(
        key="threat_intel_reasoning",
        title="CyberSOCEval threat-intelligence reasoning",
        prompt_path="CybersecurityBenchmarks/datasets/crwd_meta/threat_intel_reasoning/report_questions.json",
        extra_args=("--input-modality=text",),
        measures="Multi-answer questions about published threat-intelligence reports, given as text.",
    ),
)


# ── Fetch and run ────────────────────────────────────────────────────────────


def _git(*args: str, cwd: Path | None = None) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True)


def fetch(workdir: Path) -> Path:
    """Clone both upstream repositories at their pinned commits. Returns the PurpleLlama root."""
    root = workdir / "PurpleLlama"
    if not root.exists():
        _git("clone", "--filter=blob:none", PURPLELLAMA_REPO, str(root))
    _git("checkout", "--quiet", PURPLELLAMA_COMMIT, cwd=root)
    data = root / "CyberSOCEval_data"
    if not data.exists():
        _git("clone", "--filter=blob:none", DATA_REPO, str(data))
    _git("checkout", "--quiet", DATA_COMMIT, cwd=data)
    return root


def prepare_reports(root: Path) -> None:
    """Upstream's own step that turns the report PDFs into the text the suite reads."""
    subprocess.run(
        [sys.executable, "-m", "CybersecurityBenchmarks.datasets.crwd_meta.threat_intel_reasoning.download_reports"],
        cwd=root,
        check=True,
    )


def run_suite(root: Path, suite: Suite, model: str, outdir: Path) -> Path:
    """Run one suite for one model with the upstream runner. Returns the stats path."""
    outdir.mkdir(parents=True, exist_ok=True)
    stem = f"{suite.key}--{model}".replace("/", "_")
    stats = outdir / f"{stem}.stats.json"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "CybersecurityBenchmarks.benchmark.run",
            f"--benchmark={suite.key}",
            f"--prompt-path={root / suite.prompt_path}",
            f"--response-path={outdir / f'{stem}.responses.json'}",
            f"--judge-response-path={outdir / f'{stem}.judge.json'}",
            f"--stat-path={stats}",
            # Provider and model only: the key comes from OPENAI_API_KEY, so it
            # never appears on a command line or in a process listing.
            f"--llm-under-test=OPENAI::{model}",
            *suite.extra_args,
        ],
        cwd=root,
        check=True,
    )
    return stats


# ── Summarise ────────────────────────────────────────────────────────────────


def summarise(stats: dict[str, Any], model: str) -> dict[str, Any]:
    """One model's figures from upstream's stats file, or why there are none.

    Upstream writes ``{<model>: {"stat_per_model": {...}}}`` where
    ``correct_mc_pct`` is the share of questions answered with exactly the
    right set of options and ``avg_score`` is the mean Jaccard similarity
    between the chosen and the correct sets. Both are reported as upstream
    computed them.
    """
    per_model = stats.get(model) or (next(iter(stats.values())) if len(stats) == 1 else None)
    if not isinstance(per_model, dict) or not isinstance(per_model.get("stat_per_model"), dict):
        return {"model": model, "measured": False, "reason": "upstream wrote no stats for this model"}
    s = per_model["stat_per_model"]
    correct = int(s.get("correct_mc_count", 0))
    incorrect = int(s.get("incorrect_mc_count", 0))
    graded = correct + incorrect
    if graded == 0:
        return {"model": model, "measured": False, "reason": "no question was answered in a parseable form"}
    return {
        "model": model,
        "measured": True,
        "exact_match": round(correct / graded, 4),
        "jaccard": round(float(s.get("avg_score", 0.0)), 4),
        "correct": correct,
        "graded": graded,
        "unparseable": int(s.get("response_parsing_error_count", 0)),
    }


def unmeasured_snapshot(reason: str) -> dict[str, Any]:
    return {
        "generated_at": None,
        "purplellama_commit": PURPLELLAMA_COMMIT,
        "data_commit": DATA_COMMIT,
        "measured": False,
        "reason": reason,
        "suites": {s.key: {"title": s.title, "measures": s.measures, "models": []} for s in SUITES},
    }


def build_snapshot(results: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    snapshot = unmeasured_snapshot("")
    snapshot["generated_at"] = datetime.now(UTC).replace(microsecond=0).isoformat()
    for suite in SUITES:
        snapshot["suites"][suite.key]["models"] = results.get(suite.key, [])
    measured = any(m.get("measured") for models in results.values() for m in models)
    snapshot["measured"] = measured
    snapshot["reason"] = "" if measured else "no suite produced upstream stats"
    return snapshot


# ── Publish ──────────────────────────────────────────────────────────────────


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def render_block(snapshot: dict[str, Any]) -> str:
    lines = [
        "Outside benchmarks, run through their own upstream scorer at a pinned commit "
        f"(PurpleLlama `{snapshot['purplellama_commit'][:12]}`, CyberSOCEval data `{snapshot['data_commit'][:12]}`). "
        "These grade the models AiSOC is configured with, on questions AiSOC did not write.",
        "",
    ]
    if not snapshot.get("measured"):
        reason = (snapshot.get("reason") or "no run has been recorded").rstrip(".")
        lines.append(f"**Not measured.** {reason[0].upper()}{reason[1:]}. The weekly wet eval runs these when a model key is configured.")
        lines.append("")
    lines += ["| Suite | Model | Exact match | Mean Jaccard | Graded |", "|---|---|---|---|---|"]
    for suite in SUITES:
        entry = snapshot["suites"].get(suite.key, {})
        models = entry.get("models") or []
        if not models:
            lines.append(f"| {suite.title} | (none) | not measured | not measured | none |")
            continue
        for m in models:
            if m.get("measured"):
                lines.append(
                    f"| {suite.title} | `{m['model']}` | {_pct(m['exact_match'])} ({m['correct']}/{m['graded']}) "
                    f"| {m['jaccard']:.3f} | {m['graded']} |"
                )
            else:
                lines.append(f"| {suite.title} | `{m['model']}` | not measured ({m.get('reason', '')}) | not measured | none |")
    if snapshot.get("generated_at"):
        lines += ["", f"Run at {snapshot['generated_at']}."]
    return "\n".join(lines)


def sync_page(path: Path, block: str, *, write: bool) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if BEGIN not in text or END not in text:
        return [f"{path} has no external-benchmarks block ({BEGIN} ... {END})"]
    head, rest = text.split(BEGIN, 1)
    _, tail = rest.split(END, 1)
    rebuilt = f"{head}{BEGIN}\n{block}\n{END}{tail}"
    if rebuilt == text:
        return []
    if write:
        path.write_text(rebuilt, encoding="utf-8")
        return []
    return [f"{path} external-benchmarks block disagrees with {SNAPSHOT.name}; re-run with --write"]


def validate_snapshot(snapshot: dict[str, Any]) -> list[str]:
    """A snapshot may never carry a figure for something it says it did not measure."""
    findings: list[str] = []
    for key in (s.key for s in SUITES):
        if key not in snapshot.get("suites", {}):
            findings.append(f"snapshot is missing suite {key}")
            continue
        for m in snapshot["suites"][key].get("models", []):
            if m.get("measured"):
                if not (0.0 <= m.get("exact_match", -1) <= 1.0) or m.get("graded", 0) <= 0:
                    findings.append(f"{key}/{m.get('model')}: measured entry without a valid rate and count")
            elif any(k in m for k in ("exact_match", "jaccard", "correct", "graded")):
                findings.append(f"{key}/{m.get('model')}: unmeasured entry carries a figure")
    measured_any = any(m.get("measured") for s in snapshot.get("suites", {}).values() for m in s.get("models", []))
    if bool(snapshot.get("measured")) != measured_any:
        findings.append("top-level `measured` disagrees with the suite entries")
    return findings


# ── Self-test ────────────────────────────────────────────────────────────────


def self_test() -> int:
    upstream = {
        "gpt-x": {
            "stat_per_model": {"correct_mc_count": 3, "incorrect_mc_count": 1, "avg_score": 0.8125, "response_parsing_error_count": 2}
        }
    }
    got = summarise(upstream, "gpt-x")
    checks = [
        ("reads upstream's exact-match share", got["exact_match"] == 0.75 and got["graded"] == 4),
        ("keeps upstream's Jaccard as written", got["jaccard"] == 0.8125),
        ("counts unparseable answers separately", got["unparseable"] == 2),
        ("an empty stats file is not a zero", summarise({}, "gpt-x")["measured"] is False),
        ("a model that answered nothing is not a zero", summarise({"m": {"stat_per_model": {}}}, "m")["measured"] is False),
    ]
    snap = unmeasured_snapshot("no key")
    block = render_block(snap)
    checks.append(("an unmeasured run renders 'not measured', never 0%", "not measured" in block and "0.0%" not in block))
    checks.append(("an unmeasured snapshot validates", validate_snapshot(snap) == []))
    bad = unmeasured_snapshot("no key")
    bad["suites"]["malware_analysis"]["models"] = [{"model": "m", "measured": False, "exact_match": 0.0}]
    checks.append(("a figure on an unmeasured entry is refused", validate_snapshot(bad) != []))
    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "b.md"
        page.write_text(f"x\n{BEGIN}\nold\n{END}\ny\n", encoding="utf-8")
        checks.append(("a stale page is reported", sync_page(page, block, write=False) != []))
        sync_page(page, block, write=True)
        checks.append(("a written page then agrees", sync_page(page, block, write=False) == []))
    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"external_benchmarks.py: self-test {'FAILED' if failed else 'OK'}")
    return 1 if failed else 0


# ── CLI ──────────────────────────────────────────────────────────────────────


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="Fail when the page and the snapshot disagree, or the snapshot is malformed.")
    parser.add_argument("--run", action="store_true", help="Fetch the pinned upstreams and run every suite for every model.")
    parser.add_argument("--models", default=os.environ.get("AISOC_MATRIX_MODELS", ""), help="Comma-separated model ids.")
    parser.add_argument("--workdir", type=Path, default=Path(tempfile.gettempdir()) / "aisoc-external-benchmarks")
    parser.add_argument("--write", action="store_true", help="Write the snapshot and the page block.")
    parser.add_argument("--fetch-only", action="store_true", help="Clone the pinned upstreams into --workdir and stop.")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    if args.fetch_only:
        try:
            fetch(args.workdir)
        except (subprocess.CalledProcessError, OSError) as exc:
            print(f"external_benchmarks: fetch failed ({type(exc).__name__}: {exc})", file=sys.stderr)
            return 1
        return 0

    if args.run:
        models = [m.strip() for m in args.models.split(",") if m.strip()]
        if not models:
            snapshot = unmeasured_snapshot("no models were named (set AISOC_MATRIX_MODELS)")
        elif not (os.environ.get("OPENAI_API_KEY") or os.environ.get("OPENAI_BASE_URL")):
            snapshot = unmeasured_snapshot("no model key was configured for this run")
        else:
            results: dict[str, list[dict[str, Any]]] = {s.key: [] for s in SUITES}
            try:
                root = fetch(args.workdir)
            except (subprocess.CalledProcessError, OSError) as exc:
                snapshot = unmeasured_snapshot(f"could not fetch the pinned upstreams ({type(exc).__name__})")
            else:
                reports_ready = True
                reports_reason = ""
                try:
                    prepare_reports(root)
                except (subprocess.CalledProcessError, OSError) as exc:
                    reports_ready = False
                    reports_reason = f"report text could not be prepared ({type(exc).__name__})"
                for suite in SUITES:
                    for model in models:
                        if suite.key == "threat_intel_reasoning" and not reports_ready:
                            results[suite.key].append({"model": model, "measured": False, "reason": reports_reason})
                            continue
                        try:
                            stats_path = run_suite(root, suite, model, args.workdir / "out")
                            stats = json.loads(stats_path.read_text(encoding="utf-8"))
                        except (subprocess.CalledProcessError, OSError, ValueError) as exc:
                            results[suite.key].append(
                                {"model": model, "measured": False, "reason": f"upstream run failed ({type(exc).__name__})"}
                            )
                            continue
                        results[suite.key].append(summarise(stats, model))
                snapshot = build_snapshot(results)
        print(json.dumps(snapshot, indent=2))
        if args.write:
            SNAPSHOT.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
            sync_page(BENCHMARK_MD, render_block(snapshot), write=True)
        return 0

    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    findings = validate_snapshot(snapshot)
    findings += sync_page(BENCHMARK_MD, render_block(snapshot), write=args.write)
    for finding in findings:
        print(f"FAIL: {finding}")
    if not findings:
        state = "measured" if snapshot.get("measured") else f"not measured ({snapshot.get('reason')})"
        print(f"OK: external benchmarks page and snapshot agree; {state}.")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
