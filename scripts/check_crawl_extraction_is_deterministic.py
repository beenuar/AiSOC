#!/usr/bin/env python3
"""CI gate: nothing in the crawl path may hand a fetched page to a model.

The capability this guards fetches hosts nobody approved, including exploit
write-ups and proof-of-concept repositories, which are adversary-authored by
definition. The product's own published figure for its prompt-injection guard
is **7.1% detection on held-out payloads** against 98.1% on the corpus it was
tuned against, and scraped content is held-out data by construction. So the
design is that extraction is deterministic code and a model only ever sees
fields that code already produced.

A design is not a control. This gate is the control.

What it enforces
----------------
1. No module under ``services/threatintel/app/crawl/`` imports an LLM client,
   a chat model factory, a prompt registry, or anything else that could send
   a fetched document to a provider.
2. No such module calls a function whose name says it is doing so.
3. ``services/threatintel/app/crawl/extract/`` additionally may not import
   ``httpx`` or any network client: extraction operates on bytes somebody
   else fetched, so a parser that can fetch is a parser that can be told
   where to go by the document it is parsing.

Why AST rather than grep
------------------------
A grep for ``import`` misses ``importlib``, aliased imports and
``from x import y as z``. The tree is walked instead, which is the same
approach ``check_llm_contract.py`` and the tool-result channel gate take.

Run modes
---------
* ``python scripts/check_crawl_extraction_is_deterministic.py``  — enforce.
* ``... --self-test``  — prove the gate fails on a tree that violates it.
"""

from __future__ import annotations

import argparse
import ast
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gate_toolkit import repo_root  # noqa: E402

REPO_ROOT = repo_root()
CRAWL = Path("services/threatintel/app/crawl")
EXTRACT = CRAWL / "extract"

#: Module prefixes that mean "this can talk to a model".
MODEL_MODULES: tuple[str, ...] = (
    "langchain",
    "langchain_core",
    "langchain_openai",
    "langchain_anthropic",
    "openai",
    "anthropic",
    "litellm",
    "ollama",
    "app.llm",
    "app.prompting",
    "app.agents",
)

#: Call names that mean the same thing, for a module that obtained a client
#: some other way.
MODEL_CALLS: frozenset[str] = frozenset(
    {
        "make_chat_model",
        "safe_ainvoke",
        "safe_astream",
        "safe_chat_completions_request",
        "ainvoke",
        "acompletion",
        "chat_completion",
        "run_with_tools",
    }
)

#: Network clients. Allowed in the crawl package (the fetcher lives there),
#: refused inside `extract/`.
NETWORK_MODULES: tuple[str, ...] = ("httpx", "requests", "aiohttp", "urllib.request", "socket")


class Finding(str):
    """One violation, rendered for an operator."""


def _module_names(tree: ast.AST) -> list[str]:
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.append(node.module)
    return names


def _called_names(tree: ast.AST) -> list[str]:
    out: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            out.append(func.id)
        elif isinstance(func, ast.Attribute):
            out.append(func.attr)
    return out


def _matches(name: str, prefixes: tuple[str, ...]) -> bool:
    return any(name == prefix or name.startswith(prefix + ".") for prefix in prefixes)


def scan(root: Path) -> list[Finding]:
    """Every violation under ``root``, which is a repository root."""
    findings: list[Finding] = []
    crawl_dir = root / CRAWL
    if not crawl_dir.is_dir():
        return [Finding(f"the crawl package is missing at {CRAWL}; this gate is scanning the wrong tree")]

    files = sorted(crawl_dir.rglob("*.py"))
    if not files:
        return [Finding(f"no Python files under {CRAWL}; this gate would pass vacuously")]

    for path in files:
        relative = path.relative_to(root)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(relative))
        except SyntaxError as exc:  # pragma: no cover - a broken file fails elsewhere too
            findings.append(Finding(f"{relative}: could not be parsed ({exc})"))
            continue

        for module in _module_names(tree):
            if _matches(module, MODEL_MODULES):
                findings.append(
                    Finding(
                        f"{relative}: imports {module!r}. Extraction from fetched pages is deterministic by "
                        "design because scraped content is adversary-authored; a model in this path makes the "
                        "page itself an instruction channel."
                    )
                )

        for call in _called_names(tree):
            if call in MODEL_CALLS:
                findings.append(Finding(f"{relative}: calls {call!r}, which sends text to a model. Nothing in the crawl path may do that."))

        if EXTRACT.as_posix() in relative.as_posix():
            for module in _module_names(tree):
                if _matches(module, NETWORK_MODULES):
                    findings.append(
                        Finding(
                            f"{relative}: imports {module!r}. Extraction operates on bytes somebody else "
                            "fetched; a parser that can fetch can be told where to go by the document it is "
                            "parsing."
                        )
                    )

    return findings


def _self_test() -> int:
    """Prove the gate fails on a tree that violates it."""
    checks: list[tuple[str, bool]] = []

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        package = root / CRAWL / "extract"
        package.mkdir(parents=True)
        (root / CRAWL / "fetcher.py").write_text("import httpx\n", encoding="utf-8")
        (package / "clean.py").write_text("import re\n", encoding="utf-8")
        checks.append(("a clean tree passes", scan(root) == []))

        (package / "fetches.py").write_text("import httpx\n", encoding="utf-8")
        checks.append(("a parser that can fetch is refused", any("fetches.py" in f for f in scan(root))))
        (package / "fetches.py").unlink()

        (root / CRAWL / "summarise.py").write_text("from app.llm.factory import make_chat_model\n", encoding="utf-8")
        found = scan(root)
        checks.append(("a model import in the crawl path is refused", any("summarise.py" in f for f in found)))
        (root / CRAWL / "summarise.py").unlink()

        (root / CRAWL / "sneaky.py").write_text("def go(client, text):\n    return client.ainvoke(text)\n", encoding="utf-8")
        checks.append(("a model call is refused even with no import", any("sneaky.py" in f for f in scan(root))))
        (root / CRAWL / "sneaky.py").unlink()

        checks.append(("the tree is clean again afterwards", scan(root) == []))

    with tempfile.TemporaryDirectory() as tmp:
        checks.append(("a tree with no crawl package is refused, not passed", scan(Path(tmp)) != []))

    failed = False
    for name, ok in checks:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
        failed = failed or not ok

    print()
    print(f"{Path(__file__).name}: self-test {'FAILED' if failed else 'OK'}")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="prove the gate works")
    args = parser.parse_args()

    if args.self_test:
        return _self_test()

    findings = scan(REPO_ROOT)
    if findings:
        print("crawl extraction is not deterministic:\n", file=sys.stderr)
        for finding in findings:
            print(f"  {finding}", file=sys.stderr)
        print(
            "\nThe injection guard detects 7.1% of held-out payloads. Scraped pages are held-out data, "
            "so the structural rule -- code extracts, the model only sees extracted fields -- is what holds.",
            file=sys.stderr,
        )
        return 1

    scanned = len(list((REPO_ROOT / CRAWL).rglob("*.py")))
    print(f"OK: {scanned} crawl module(s); none reaches a model, and nothing under extract/ can fetch.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
