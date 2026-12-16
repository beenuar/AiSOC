#!/usr/bin/env python3
"""Gate: every alert rule queries a metric a scraped service actually emits.

An alert over a series nothing exports evaluates to an empty vector, and an
empty vector never fires. Nothing about that looks wrong: Prometheus loads
the rule, the rules page lists it, and the runbook it links to is real. The
alert simply cannot page, which is worse than having no alert, because it
reads as coverage.

This tree shipped several such rules at once: a pipeline-stalled alert over
`aisoc_detections_emitted_total`, an action-executor alert over
`aisoc_action_executor_*_total`, HTTP alerts over the unprefixed
`http_request_duration_seconds` and `http_requests_total`, a Kafka lag alert
over `kafka_consumer_lag_records`, and twelve SLO burn-rate alerts that
selected `job="aisoc-fusion"` (and agents, ingest, threatintel) for a metric
only the API declared. None of those series existed.

For each metric a rule references the gate checks:

* the name, or the name a histogram or counter suffix derives from, is
  declared as a string literal in the source of a service Prometheus scrapes;
* when the selector pins `job="aisoc-<x>"`, it is declared in *that*
  service's source, not merely somewhere in the tree;
* a `rate()` or `increase()` reads a counter or histogram series name.
  prometheus_client exposes a counter declared as `foo` as `foo_total`, so a
  rate over plain `foo` is the same empty vector by another route;
* a pinned job is one `prometheus.yml` actually scrapes.

Run:  python3 scripts/check_alert_rule_metrics.py --check
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# `scripts/` is on sys.path when this file is run as a program, but not when a
# test loads it by path with importlib. gate_toolkit sits beside it either way.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root, self_test_if_requested

self_test_if_requested(__file__)

REPO_ROOT = repo_root()
RULES_DIR = REPO_ROOT / "infra" / "docker" / "alerts"
PROMETHEUS = REPO_ROOT / "infra" / "docker" / "prometheus.yml"
SERVICES = REPO_ROOT / "services"

#: Scrape hostname to the directory under services/ holding its source.
HOST_TO_SERVICE = {
    "ingest-worker": "ingest",
}

#: Series that come from Prometheus itself or a bundled third-party image.
#: Listed rather than matched by a loose pattern so the exemption is
#: reviewable.
EXTERNAL_PREFIXES = ("alertmanager_", "litellm_", "prometheus_")
EXTERNAL_NAMES = frozenset({"up", "scrape_duration_seconds", "scrape_samples_scraped", "ALERTS"})

#: Families whose names are assembled at runtime from a fixed prefix and a
#: key held in a dict, so no single literal spells the full name. Each entry
#: names the prefix and the file whose quoted keys complete it.
DYNAMIC_FAMILIES: dict[str, tuple[str, Path]] = {
    "fusion": ("aisoc_fusion_consumer_", SERVICES / "fusion" / "app" / "workers" / "consumer.py"),
}

_COUNTER_OR_HISTOGRAM = ("_total", "_bucket", "_sum", "_count")
_DERIVED = ("_total", "_bucket", "_sum", "_count", "_created")
_KEYWORDS = frozenset(
    {"and", "or", "unless", "bool", "offset", "by", "without", "on", "ignoring", "group_left", "group_right", "inf", "nan"}
)
_COMMENT_MARKERS = ("#", "//", "/*", "*")
_LITERAL_RE = re.compile(r"""["'`]([a-zA-Z_][a-zA-Z0-9_]*)["'`]""")
_IDENT_RE = re.compile(r"[a-zA-Z_:][a-zA-Z0-9_:]*")


def scraped_services() -> dict[str, str]:
    """`{job: service directory}` for every job Prometheus scrapes."""
    jobs: dict[str, str] = {}
    job: str | None = None
    for raw in PROMETHEUS.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("- job_name:"):
            job = line.split(":", 1)[1].strip().strip("'\"")
            continue
        if job and line.startswith("- targets:"):
            inner = line.split("[", 1)[-1].split("]", 1)[0].strip().strip("'\"")
            host = inner.rpartition(":")[0]
            jobs[job] = HOST_TO_SERVICE.get(host, host)
            job = None
        elif job and line.startswith("- names:"):
            # DNS service discovery: the name is the compose hostname.
            host = line.split("[", 1)[-1].split("]", 1)[0].strip().strip("'\"")
            jobs[job] = HOST_TO_SERVICE.get(host, host)
            job = None
    return jobs


def declared_in(service: str) -> set[str]:
    """Quoted metric-shaped literals anywhere in one service's source."""
    root = SERVICES / service
    names: set[str] = set()
    if not root.is_dir():
        return names
    for path in root.rglob("*"):
        if path.suffix not in {".py", ".go", ".ts"} or not path.is_file():
            continue
        parts = set(path.parts)
        if parts & {"tests", "test", "node_modules"} or path.name.endswith(("_test.go", ".test.ts")):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        # A name in a comment or docstring line declares nothing.
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(_COMMENT_MARKERS))
        names |= set(_LITERAL_RE.findall(code))
    prefix_and_keys = DYNAMIC_FAMILIES.get(service)
    if prefix_and_keys and prefix_and_keys[1].is_file():
        prefix, keys_file = prefix_and_keys
        keys = _LITERAL_RE.findall(keys_file.read_text(encoding="utf-8", errors="ignore"))
        names |= {prefix + key for key in keys}
    return names


def _strip(expr: str) -> str:
    """Drop the parts of a PromQL expression that hold names but not metrics."""
    expr = re.sub(r"#[^\n]*", " ", expr)
    expr = re.sub(r"\{[^}]*\}", " ", expr)
    expr = re.sub(r"\[[^\]]*\]", " ", expr)
    expr = re.sub(r"\b(by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)", " ", expr)
    return expr


def references(expr: str) -> list[tuple[str, str | None, bool]]:
    """`(metric, pinned job or None, read by rate/increase)` for each series."""
    found: list[tuple[str, str | None, bool]] = []
    for match in re.finditer(r"([a-zA-Z_:][a-zA-Z0-9_:]*)\s*(\{[^}]*\})?", expr):
        name, selector = match.group(1), match.group(2) or ""
        tail = expr[match.end() :].lstrip()
        if tail.startswith("(") or name.lower() in _KEYWORDS:
            continue
        if re.fullmatch(r"\d.*", name):
            continue
        # Label names and values inside a selector are skipped by the
        # stripped-expression check below.
        if name not in _IDENT_RE.findall(_strip(expr)):
            continue
        job_match = re.search(r'\bjob\s*=\s*"([^"]+)"', selector)
        head = expr[: match.start()].rstrip()
        under_rate = bool(re.search(r"\b(rate|irate|increase)\s*\(\s*$", head))
        found.append((name, job_match.group(1) if job_match else None, under_rate))
    return found


def candidates(metric: str) -> set[str]:
    names = {metric}
    for suffix in _DERIVED:
        if metric.endswith(suffix):
            names.add(metric.removesuffix(suffix))
    return names


def rule_expressions(text: str) -> list[tuple[str, str]]:
    """`(alert name, expression)` pairs, read without a YAML dependency."""
    out: list[tuple[str, str]] = []
    lines = text.splitlines()
    alert = "?"
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped.startswith("- alert:") or stripped.startswith("alert:"):
            alert = stripped.split(":", 1)[1].strip()
        if stripped.startswith("expr:"):
            value = stripped.split(":", 1)[1].strip()
            if value in {"|", "|-", ">", ">-"}:
                indent = len(lines[i]) - len(lines[i].lstrip())
                block: list[str] = []
                i += 1
                while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > indent):
                    block.append(lines[i])
                    i += 1
                out.append((alert, "\n".join(block)))
                continue
            out.append((alert, value.strip("'\"")))
        i += 1
    return out


def check() -> tuple[list[str], int]:
    jobs = scraped_services()
    per_service = {service: declared_in(service) for service in set(jobs.values())}
    anywhere = set().union(*per_service.values()) if per_service else set()
    errors: list[str] = []
    seen = 0
    for path in sorted(RULES_DIR.glob("*.yml")):
        for alert, expr in rule_expressions(path.read_text(encoding="utf-8")):
            for metric, job, under_rate in references(expr):
                seen += 1
                where = f"{path.name}: {alert}"
                if metric in EXTERNAL_NAMES or metric.startswith(EXTERNAL_PREFIXES):
                    continue
                if under_rate and not metric.endswith(_COUNTER_OR_HISTOGRAM):
                    errors.append(
                        f"{where}: rate()/increase() over {metric!r}, which is not a counter or histogram series "
                        f"name. A counter declared as {metric!r} is exposed as {metric + '_total'!r}."
                    )
                    continue
                if job is not None:
                    service = jobs.get(job)
                    if service is None:
                        errors.append(f"{where}: selects job={job!r}, which prometheus.yml does not scrape")
                        continue
                    if not candidates(metric) & per_service[service]:
                        errors.append(f"{where}: {metric!r} for job={job!r}, but services/{service} declares no such metric")
                    continue
                if not candidates(metric) & anywhere:
                    errors.append(f"{where}: {metric!r} is declared by no scraped service, so the rule can never fire")
    return list(dict.fromkeys(errors)), seen


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="exit non-zero on any rule over a missing metric")
    parser.parse_args(argv)

    rule_files = sorted(RULES_DIR.glob("*.yml")) if RULES_DIR.is_dir() else []
    if not rule_files or not PROMETHEUS.is_file():
        print(
            f"alert-rule-metrics: no rule files under {RULES_DIR} or no {PROMETHEUS}. "
            "Nothing checked is not the same as nothing wrong, so this fails.",
            file=sys.stderr,
        )
        return 1

    errors, seen = check()
    if seen == 0:
        print("alert-rule-metrics: rule files hold no metric references; the parser is broken", file=sys.stderr)
        return 1
    if errors:
        print("ALERT RULE METRIC GATE FAILED:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"alert-rule-metrics: OK. {seen} series reference(s) across {len(rule_files)} rule file(s), each emitted by a scraped service")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
