#!/usr/bin/env python3
"""Every detection rule's status, one row each, for contributors.

`docs/detections/truth-table.md` says how many rules fire. It does not say
which, so someone who wants to help has no list to start from. This writes
one row per rule to `apps/docs/static/data/rule-status.csv`, published with
the docs site, and the docs page "Make a rule fire" reads it.

Statuses, decided the same way the truth table and the field gate decide them
so the three can never disagree:

``executable``
    The engine loads the rule, and every field it matches on is emitted by
    some source. ``needs_vendor`` names a vendor field it relies on, when it
    fires only with that vendor's connector attached.
``cannot_fire``
    The engine loads the rule, but it matches on a computed field nothing
    emits (`scripts/check_detection_fields.py`), so it never fires.
``not_executable``
    The engine does not load the rule. ``reason`` says why: quarantined,
    disabled, no compiled spec, or an upstream language the engine does not
    run.

``sample`` says whether a positive fixture exists at
`detections/fixtures/positive/<slug>.json`, which is what replay needs.

    python3 scripts/detection_rule_status.py            # write the CSV
    python3 scripts/detection_rule_status.py --check    # fail if it is stale
    python3 scripts/detection_rule_status.py --pr-report BASE  # markdown for a PR
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import io
import subprocess
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root, self_test_if_requested  # noqa: E402

self_test_if_requested(__file__)

ROOT = repo_root()
OUT = ROOT / "apps" / "docs" / "static" / "data" / "rule-status.csv"
FIXTURES = ROOT / "detections" / "fixtures"
COLUMNS = ("id", "status", "reason", "needs_vendor", "tier", "category", "name", "techniques", "sample", "path")


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def rows() -> list[dict[str, str]]:
    truth = _load("detection_truth_table")
    fields = _load("check_detection_fields")
    engine_ids = truth._engine_rule_ids()
    derived, vendor, _namespace, _total = fields.scan()
    cannot = dict(derived)
    vendor_only = dict(vendor)

    out: list[dict[str, str]] = []
    for path in truth._iter_rule_files():
        rel = path.relative_to(ROOT).as_posix()
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (yaml.YAMLError, OSError):
            data = None
        if not isinstance(data, dict):
            out.append(dict.fromkeys(COLUMNS, "") | {"status": "not_executable", "reason": "unparseable", "path": rel})
            continue
        rule_id = str(data.get("id") or "")
        tags = [str(t) for t in data.get("tags") or [] if str(t).startswith("mitre.attack.t")]
        techniques = " ".join(sorted(t.removeprefix("mitre.attack.").upper() for t in tags))
        row = {
            "id": rule_id,
            "tier": truth._tier_for(path),
            "category": path.parent.name,
            "name": str(data.get("name") or data.get("title") or ""),
            "techniques": techniques,
            "sample": "yes" if (FIXTURES / "positive" / f"{path.stem}.json").exists() else "no",
            "path": rel,
            "reason": "",
            "needs_vendor": "",
        }
        if rule_id and rule_id in engine_ids:
            if rule_id in cannot:
                row["status"] = "cannot_fire"
                row["reason"] = "computed field never emitted: " + ", ".join(sorted(cannot[rule_id]))
            else:
                row["status"] = "executable"
                if rule_id in vendor_only:
                    row["needs_vendor"] = ", ".join(sorted(vendor_only[rule_id]))
        else:
            row["status"] = "not_executable"
            quarantined, reason = truth._is_quarantined(path, data)
            if quarantined:
                row["reason"] = reason
            elif truth._has_executable_body(data):
                row["reason"] = "no_compiled_spec"
            else:
                row["reason"] = "untranslated_upstream_language"
        out.append(row)
    out.sort(key=lambda r: (r["status"], r["path"]))
    return out


def render(table: list[dict[str, str]]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(table)
    return buf.getvalue()


def _changed_rule_paths(base: str) -> list[str]:
    diff = subprocess.run(
        ["git", "diff", "--name-only", f"{base}...HEAD", "--", "detections/"],
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    ).stdout.split()
    return [p for p in diff if p.endswith(".yaml") and "/fixtures/" not in p]


def pr_report(base: str, table: list[dict[str, str]]) -> str:
    """Markdown naming each rule this change touched and what it does now."""
    changed = set(_changed_rule_paths(base))
    by_path = {r["path"]: r for r in table}
    lines = ["### Detection rules in this change", ""]
    if not changed:
        lines.append("No rule files changed.")
        return "\n".join(lines) + "\n"
    validator = _load("validate_detections")
    lines += ["| Rule | Status | Sample replay | Why |", "| --- | --- | --- | --- |"]
    for rel in sorted(changed):
        row = by_path.get(rel)
        if row is None:
            lines.append(f"| `{rel}` | removed | | |")
            continue
        replay = "no sample"
        if row["sample"] == "yes" and row["status"] != "not_executable":
            path = ROOT / rel
            errors = list(validator.replay_fixture(path, yaml.safe_load(path.read_text()), strict=True))
            hard = [e for e in errors if not e.startswith("WARN:")]
            if hard:
                replay = "fails: " + "; ".join(hard)
            elif errors:
                replay = "not replayed: " + errors[0].removeprefix("WARN: ")
            else:
                replay = "fires on its positive sample, silent on its negative"
        why = row["reason"] or (f"needs vendor field {row['needs_vendor']}" if row["needs_vendor"] else "")
        lines.append(f"| `{row['id'] or rel}` {row['name']} | {row['status']} | {replay} | {why} |")
    lines += [
        "",
        (
            "Statuses: `executable` the engine loads it and can fire it; `cannot_fire` loaded but matches a field "
            "nothing emits; `not_executable` the engine does not load it. Replay uses fixtures synthesized from the "
            "rule, so it proves the matcher, not real-world coverage."
        ),
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the committed CSV is stale")
    parser.add_argument("--pr-report", metavar="BASE", help="print markdown for the rules changed since BASE")
    args = parser.parse_args(argv)

    table = rows()
    if args.pr_report:
        sys.stdout.write(pr_report(args.pr_report, table))
        return 0
    rendered = render(table)
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.is_file() else ""
        if current != rendered:
            print(f"{OUT} is stale: run python3 scripts/detection_rule_status.py", file=sys.stderr)
            return 1
        print(f"detection_rule_status: OK ({len(table)} rules)")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(rendered, encoding="utf-8")
    counts: dict[str, int] = {}
    for r in table:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print(f"wrote {OUT.relative_to(ROOT)}: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
