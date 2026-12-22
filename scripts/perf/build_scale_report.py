#!/usr/bin/env python3
"""Build the scale report from the committed performance results.

What the report is
------------------
One dated document that answers "how far does this deployment scale, on what
machine, and what does it cost", built only from what is committed:

* every load-harness result under ``docs/perf/results/``, each with its own
  date, hardware and not-an-SLO label carried through unchanged;
* per deployment, the highest ingest and pipeline rates any run reached, and
  which run reached them, so a headline never loses the conditions behind it;
* pipeline events per second per container CPU, where the run recorded how
  many CPUs the container runtime had;
* the storage cost per raw TB from the committed storage cost model, labelled
  as **modeled from reference list prices**, not measured;
* the compute cost per GB, which is **not measured**: no run records the bytes
  it ingested and no run took place on hardware with a known price;
* the reference-hardware run, which is **not measured** until a result taken
  on the reference profile is committed.

The rule about zero
-------------------
A figure the results do not hold is written as ``{"measured": false,
"reason": ...}`` with no ``value`` key, never as ``0``. A measured zero (zero
dead letters) is kept, because it is information.

Where it goes
-------------
``services/api/app/data/scale_report.json``, which the API serves at
``GET /api/v1/performance/scale-report``. ``--check`` fails when that file is
not what the committed results generate, so the served report cannot drift
from the results it claims to summarise.

Usage::

    python3 scripts/perf/build_scale_report.py            # write
    python3 scripts/perf/build_scale_report.py --check    # drift gate
    python3 scripts/perf/build_scale_report.py --self-test
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR = Path("docs/perf/results")
COST_MODEL = Path("docs/decisions/storage-cost-model.json")
OUTPUT = Path("services/api/app/data/scale_report.json")
SCHEMA = "aisoc.scale_report/v1"

#: The machine a reference run is taken on. A result counts as a reference run
#: only when its filename's deployment segment is ``reference``, which the
#: reference workflow writes and nothing else does.
REFERENCE_PROFILE: dict[str, Any] = {
    "name": "aisoc-reference-v1",
    "vcpus": 8,
    "memory_gib": 32,
    "arch": "x86_64",
    "storage": "local SSD or provisioned SSD block storage, at least 500 GiB",
    "deployment": "docker-compose spine on one host",
    "workflow": ".github/workflows/scale-reference.yml",
    "runner_label": "aisoc-reference",
}

_NAME = re.compile(r"^(\d{4}-\d{2}-\d{2})-([a-z0-9]+)-([a-z0-9-]+)\.json$")
_HEADLINE_METRICS = ("ingest_accepted_eps", "pipeline_eps")
_DEPLOYMENT_LABEL = {"compose": "docker-compose", "kind": "kubernetes (kind)", "reference": "reference hardware"}


def _not_measured(reason: str) -> dict[str, Any]:
    return {"measured": False, "reason": reason}


def _metric_value(metric: Any) -> float | None:
    if isinstance(metric, dict) and metric.get("measured") is True and isinstance(metric.get("value"), int | float):
        return float(metric["value"])
    return None


def _hardware(blob: dict[str, Any]) -> dict[str, Any]:
    hw = blob.get("hardware") or {}
    out: dict[str, Any] = {}
    for key in ("cpu", "arch", "os", "cpu_count", "container_runtime", "ci_runner"):
        if hw.get(key) not in (None, ""):
            out[key] = hw[key]
    cpus = hw.get("runtime_cpus")
    if cpus not in (None, ""):
        out["runtime_cpus"] = float(cpus)
    mem = hw.get("runtime_memory_bytes")
    if mem not in (None, ""):
        out["runtime_memory_gib"] = round(int(mem) / 2**30, 1)
    return out


def _run(path: Path, blob: dict[str, Any]) -> dict[str, Any] | None:
    match = _NAME.match(path.name)
    if not match or not str(blob.get("schema", "")).startswith("aisoc.load_harness"):
        return None
    date, deployment, scenario = match.groups()
    metrics: dict[str, Any] = {}
    for name, body in sorted((blob.get("metrics") or {}).items()):
        if not isinstance(body, dict):
            continue
        if body.get("measured") is True and "value" in body:
            metrics[name] = {"measured": True, "value": body["value"], "unit": body.get("unit")}
        else:
            metrics[name] = _not_measured(str(body.get("reason") or "the harness recorded no value"))
    hardware = _hardware(blob)
    pipeline = _metric_value(blob.get("metrics", {}).get("pipeline_eps"))
    cpus = hardware.get("runtime_cpus")
    per_cpu = (
        {"measured": True, "value": round(pipeline / cpus, 2), "unit": "events/s per container CPU"}
        if pipeline is not None and cpus
        else _not_measured("the run did not record both a pipeline rate and the container CPU count")
    )
    return {
        "file": str(RESULTS_DIR / path.name),
        "measured_at": blob.get("measured_at"),
        "date": date,
        "deployment": deployment,
        "scenario": scenario,
        "hardware": hardware,
        "shape": (blob.get("run") or {}).get("shape") or {},
        "metrics": metrics,
        "pipeline_eps_per_cpu": per_cpu,
    }


def _headlines(runs: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for deployment in sorted({r["deployment"] for r in runs}):
        mine = [r for r in runs if r["deployment"] == deployment]
        entry: dict[str, Any] = {"label": _DEPLOYMENT_LABEL.get(deployment, deployment)}
        for metric in _HEADLINE_METRICS:
            best: tuple[float, dict[str, Any]] | None = None
            for run in mine:
                value = _metric_value(run["metrics"].get(metric))
                if value is not None and (best is None or value > best[0]):
                    best = (value, run)
            entry[f"highest_{metric}"] = (
                {"measured": True, "value": round(best[0], 2), "run": best[1]["file"], "measured_at": best[1]["measured_at"]}
                if best
                else _not_measured(f"no {deployment} run measured {metric}")
            )
        steady = [r for r in mine if r["scenario"] == "steady"]
        p95 = _metric_value(steady[-1]["metrics"].get("latency_p95_ms")) if steady else None
        entry["steady_latency_p95_ms"] = (
            {"measured": True, "value": round(p95, 1), "run": steady[-1]["file"]}
            if p95 is not None
            else _not_measured(f"no {deployment} steady-state run measured p95 latency")
        )
        out[deployment] = entry
    return out


def _cost(root: Path) -> dict[str, Any]:
    model_path = root / COST_MODEL
    storage: dict[str, Any]
    if model_path.is_file():
        model = json.loads(model_path.read_text())
        storage = {
            "modeled": True,
            "measured": False,
            "value": model.get("usd_per_raw_tb_ingested"),
            "unit": "USD per raw TB ingested, storage only",
            "basis": model.get("disclaimer") or "reference list prices",
            "source": str(COST_MODEL),
        }
    else:
        storage = _not_measured(f"{COST_MODEL} is not committed")
    return {
        "storage_usd_per_raw_tb": storage,
        "compute_usd_per_gb_ingested": _not_measured(
            "no run records the bytes it ingested, and no run was taken on hardware with a known price"
        ),
        "total_usd_per_gb_ingested": _not_measured("needs the compute cost, which is not measured"),
    }


def build(root: Path = ROOT) -> dict[str, Any]:
    results = root / RESULTS_DIR
    files = sorted(results.glob("*.json")) if results.is_dir() else []
    if not files:
        raise SystemExit(f"build_scale_report: no results under {results}; refusing to publish an empty report")
    runs = [r for r in (_run(p, json.loads(p.read_text())) for p in files) if r]
    if not runs:
        raise SystemExit("build_scale_report: no load-harness result to report on")
    disclaimers = {json.loads(p.read_text()).get("slo_disclaimer") for p in files} - {None, ""}
    reference_runs = [r for r in runs if r["deployment"] == "reference"]
    reference: dict[str, Any] = {"profile": REFERENCE_PROFILE}
    if reference_runs:
        reference.update(measured=True, runs=[r["file"] for r in reference_runs])
    else:
        reference.update(
            _not_measured(
                "no result taken on the reference profile is committed yet; run the reference workflow "
                "on a runner labelled aisoc-reference and commit its results"
            )
        )
    return {
        "schema": SCHEMA,
        "latest_measured_at": max(str(r["measured_at"]) for r in runs),
        "not_a_production_slo": True,
        "slo_disclaimer": sorted(disclaimers)[0] if disclaimers else "These figures are not a service-level objective.",
        "sources": [r["file"] for r in runs],
        "headlines": _headlines(runs),
        "cost": _cost(root),
        "reference_hardware": reference,
        "runs": runs,
    }


def render(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def _zero_leaks(report: dict[str, Any]) -> list[str]:
    """Every unmeasured figure must carry no value, anywhere in the report."""
    found: list[str] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            if node.get("measured") is False and not node.get("modeled") and "value" in node:
                found.append(path)
            for k, v in node.items():
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")

    walk(report, "$")
    return found


def _self_test() -> int:
    ok = True
    report = build()

    def check(description: str, passed: bool) -> None:
        nonlocal ok
        ok &= passed
        print(f"  {'PASS' if passed else 'FAIL'}  {description}")

    check("the committed results build a report with no unmeasured figure carrying a value", not _zero_leaks(report))
    leaked = copy.deepcopy(report)
    leaked["cost"]["compute_usd_per_gb_ingested"]["value"] = 0
    check("an unmeasured cost written as 0 is caught", bool(_zero_leaks(leaked)))
    check(
        "the reference run reads as not measured while no reference result is committed",
        report["reference_hardware"].get("measured") is bool([r for r in report["runs"] if r["deployment"] == "reference"]),
    )
    check(
        "every headline names the run it came from",
        all(h.get("run") for d in report["headlines"].values() for k, h in d.items() if isinstance(h, dict) and h.get("measured")),
    )
    try:
        build(ROOT / "does-not-exist")
        check("refuses a tree with no results rather than reporting an empty one", False)
    except SystemExit:
        check("refuses a tree with no results rather than reporting an empty one", True)
    print()
    print("build_scale_report: self-test " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail when the committed report is stale")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return _self_test()
    report = build()
    leaks = _zero_leaks(report)
    if leaks:
        print("build_scale_report: unmeasured figures carry a value at " + ", ".join(leaks))
        return 1
    text = render(report)
    out = ROOT / OUTPUT
    if args.check:
        current = out.read_text() if out.is_file() else ""
        if current != text:
            print(f"build_scale_report: {OUTPUT} is not what the committed results generate; run the builder and commit it")
            return 1
        print(f"build_scale_report: OK, {len(report['runs'])} runs, latest {report['latest_measured_at']}")
        return 0
    out.write_text(text)
    print(f"wrote {OUTPUT} ({len(report['runs'])} runs, latest {report['latest_measured_at']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
