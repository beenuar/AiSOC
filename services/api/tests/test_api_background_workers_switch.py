"""The API can serve HTTP without running its background workers.

``app.main.lifespan`` starts 18 background workers inside the web process, so
sweeps compete with request latency and every web replica carries them. With
``AISOC_API_BACKGROUND_WORKERS=0`` a replica serves HTTP only, which lets a
deployment run web replicas and worker replicas of the same image.

The lifespan needs a database, Redis and Kafka to run, so the start of every
worker is pinned structurally: each ``asyncio.create_task`` in the lifespan, except demo
mode's own bootstrap, must sit under a branch that reads the switch.
"""

from __future__ import annotations

import ast
import inspect

import pytest
from app import main


def _guarded(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    cur = parents.get(node)
    while cur is not None:
        if isinstance(cur, ast.If) and "background_workers" in ast.unparse(cur.test):
            return True
        cur = parents.get(cur)
    return False


def test_every_worker_start_reads_the_switch() -> None:
    tree = ast.parse(inspect.getsource(main.lifespan).lstrip())
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    starts = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and ast.unparse(node.func).endswith("create_task")
        and not any(kw.arg == "name" and "demo_bootstrap" in ast.unparse(kw.value) for kw in node.keywords)
    ]
    # Demo bootstrap is the one task excluded: it belongs to demo mode, not
    # to the sweeps, and a demo replica must still seed itself.
    assert len(starts) >= 17, f"expected the API's background workers, found {len(starts)}"
    unguarded = [ast.unparse(n)[:80] for n in starts if not _guarded(n, parents)]
    assert unguarded == []


@pytest.mark.parametrize(("value", "expected"), [(None, True), ("1", True), ("0", False), ("false", False), ("off", False)])
def test_the_switch(monkeypatch: pytest.MonkeyPatch, value: str | None, expected: bool) -> None:
    if value is None:
        monkeypatch.delenv("AISOC_API_BACKGROUND_WORKERS", raising=False)
    else:
        monkeypatch.setenv("AISOC_API_BACKGROUND_WORKERS", value)
    assert main.api_background_workers_enabled() is expected
