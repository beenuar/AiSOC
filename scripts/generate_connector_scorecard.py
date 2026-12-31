#!/usr/bin/env python3
"""A scorecard for every connector: tests, paging test, sample, docs page, owner.

Before trusting a connector with production telemetry, or picking one to
improve, people ask the same four questions: is it tested, is its paging
tested, is there a real event to look at, and who looks after it. The answers
are in the tree, spread over a hundred files. This collects them into
`apps/docs/docs/connectors/scorecard.md`.

Every column is derived, never typed in:

* **Tests**: test functions in `services/connectors/tests/` in files that
  import the connector's module or name its class.
* **Paging test**: whether one of those test functions is named for paging
  (`page`, `paginat`, `cursor`, `next_link`, `continuation`). A name is
  evidence of intent, not proof the test is good; read it before relying on it.
* **Sample event**: a file under `services/connectors/tests/fixtures/<module>/`.
* **Docs page**: `apps/docs/docs/connectors/<module>.md` or its hyphenated name.
* **Owner**: the most specific `.github/CODEOWNERS` entry covering the module.

    python3 scripts/generate_connector_scorecard.py           # write the page
    python3 scripts/generate_connector_scorecard.py --check   # fail if it is stale
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import importlib.util
import re
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root, self_test_if_requested  # noqa: E402

self_test_if_requested(__file__)

ROOT = repo_root()
CONNECTORS = ROOT / "services" / "connectors" / "app" / "connectors"
TESTS = ROOT / "services" / "connectors" / "tests"
DOCS = ROOT / "apps" / "docs" / "docs" / "connectors"
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"
OUT = DOCS / "scorecard.md"
_PAGING = re.compile(r"page|paginat|cursor|next_link|continuation", re.IGNORECASE)
_CLASS = re.compile(r"^class (\w+)\(", re.MULTILINE)


def _sample_index():
    spec = importlib.util.spec_from_file_location("generate_sample_index", ROOT / "scripts" / "generate_sample_index.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["generate_sample_index"] = module
    spec.loader.exec_module(module)
    return module


@dataclass
class Row:
    module: str
    name: str
    tests: int
    paging: bool
    sample: bool
    docs: bool
    owner: str


def _tests_by_file() -> dict[Path, tuple[str, list[tuple[str, str]]]]:
    """Each test file's text and its test functions, as (name, source)."""
    out: dict[Path, tuple[str, list[tuple[str, str]]]] = {}
    for path in sorted(TESTS.rglob("test_*.py")):
        text = path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        lines = text.splitlines()
        functions = []
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith("test_"):
                # Decorators included: a parametrize list names the connectors.
                start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
                functions.append((node.name, "\n".join(lines[start - 1 : node.end_lineno])))
        out[path] = (text, functions)
    return out


def _owner(rel: str, rules: list[tuple[str, str]]) -> str:
    """The last matching CODEOWNERS rule wins, as GitHub applies them."""
    owner = ""
    for pattern, owners in rules:
        anchored = pattern.lstrip("/")
        if pattern == "*" or fnmatch.fnmatch(rel, anchored) or (anchored.endswith("/") and rel.startswith(anchored)):
            owner = owners
    return owner


def _codeowners() -> list[tuple[str, str]]:
    rules: list[tuple[str, str]] = []
    if CODEOWNERS.is_file():
        for line in CODEOWNERS.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                pattern, *owners = line.split()
                rules.append((pattern, " ".join(owners)))
    return rules


def rows() -> list[Row]:
    index = _sample_index()
    modules = index.connectors()
    samples = index.samples()
    sample_owners = {index._owner(d, modules) for d in samples}
    tests = _tests_by_file()
    rules = _codeowners()
    patterns: dict[str, re.Pattern[str]] = {}
    mentions: dict[str, re.Pattern[str]] = {}
    for module in modules:
        source = (CONNECTORS / f"{module}.py").read_text(encoding="utf-8")
        classes = [rf"\b{re.escape(c)}\b" for c in _CLASS.findall(source)]
        imports = [re.escape(f"app.connectors.{module}") + r"\b", rf"import\b[^\n]*(?<![\w.]){re.escape(module)}\b"]
        patterns[module] = re.compile("|".join(imports + classes))
        # Inside one test, the module name counts too, with `_` as a separator
        # (`_okta(...)`, `test_okta_reads...`).
        mentions[module] = re.compile("|".join([rf"(?<![a-z0-9]){re.escape(module)}(?![a-z0-9])", *classes]))
    # Which connectors each file touches. A file about one connector credits
    # all its tests to it; a file covering several credits each test to the
    # connectors it names (decorators included), and a test that names none,
    # usually one parametrized over a list built higher up, to all of them.
    touched = {path: {m for m, pat in patterns.items() if pat.search(text)} for path, (text, _) in tests.items()}
    out: list[Row] = []
    for module, name in modules.items():
        count = 0
        paging = False
        for path, (_, functions) in tests.items():
            if module not in touched[path]:
                continue
            shared = len(touched[path]) > 1
            for fn_name, fn_source in functions:
                if shared:
                    named = {m for m in touched[path] if mentions[m].search(fn_source)}
                    if named and module not in named:
                        continue
                count += 1
                paging = paging or bool(_PAGING.search(fn_name))
        docs = any((DOCS / f"{stem}.md").is_file() for stem in (module, module.replace("_", "-")))
        rel = f"services/connectors/app/connectors/{module}.py"
        out.append(Row(module, name, count, paging, module in sample_owners, docs, _owner(rel, rules)))
    return sorted(out, key=lambda r: r.name.lower())


def render(table: list[Row]) -> str:
    def yes(flag: bool) -> str:
        return "yes" if flag else "**no**"

    tested = sum(1 for r in table if r.tests)
    lines = [
        "---",
        "title: Connector scorecard",
        "description: For every connector, its tests, paging test, sample event, setup page and owner.",
        "---",
        "",
        "<!-- Generated by scripts/generate_connector_scorecard.py. Do not edit by hand; CI fails if it is stale. -->",
        "",
        "# Connector scorecard",
        "",
        f"{len(table)} connectors. {tested} have tests, {sum(1 for r in table if r.paging)} have a test named for paging, "
        f"{sum(1 for r in table if r.sample)} ship a [sample event](../detections/sample-events.md), and "
        f"{sum(1 for r in table if r.docs)} have a setup page.",
        "",
        (
            "Every column is read from the repository, not typed in. **Tests** counts test functions in files that import "
            "the connector. **Paging test** means one of them is named for paging; a name is evidence of intent, so read "
            "the test before relying on it. **Owner** is the `.github/CODEOWNERS` entry covering the connector; where it "
            "is the repository default, the connector has no maintainer of its own yet."
        ),
        "",
        (
            "A **no** is an invitation: a sample event, a paging test or a setup page is a self-contained first "
            "contribution. To look after a connector, add yourself to `CODEOWNERS` for its file in a pull request."
        ),
        "",
        "| Connector | Module | Tests | Paging test | Sample event | Setup page | Owner |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in table:
        lines.append(
            f"| {r.name} | `{r.module}` | {r.tests if r.tests else '**0**'} | {yes(r.paging)} | {yes(r.sample)} | "
            f"{yes(r.docs)} | {r.owner or '**none**'} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the committed page is stale")
    args = parser.parse_args(argv)
    rendered = render(rows())
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.is_file() else ""
        if current != rendered:
            print(f"{OUT} is stale: run python3 scripts/generate_connector_scorecard.py", file=sys.stderr)
            return 1
        print("connector scorecard: OK")
        return 0
    OUT.write_text(rendered, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
