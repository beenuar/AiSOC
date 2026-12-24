"""The cloud containment matrix names only verbs the platform can perform,
and the published page carries the same table."""

from __future__ import annotations

import re
from pathlib import Path

from app.live_actions.builtins import register_builtin_executors
from app.live_actions.capability_contracts import CAPABILITY_CONTRACTS
from app.live_actions.cloud_matrix import CLOUDS, MATRIX, render_markdown, resolve_matrix
from app.live_actions.registry import get_executor, list_descriptors

DOC = Path(__file__).resolve().parents[3] / "apps" / "docs" / "docs" / "features" / "cloud-containment.md"


def setup_module() -> None:
    register_builtin_executors(overwrite=True)


def cloud_matrix() -> dict:
    return resolve_matrix((d.vendor_id, d.capability) for d in list_descriptors())


def test_every_cell_names_a_registered_executor_with_a_contract() -> None:
    for outcome in MATRIX:
        assert set(outcome.cells) == set(CLOUDS), outcome.key
        for cloud, cell in outcome.cells.items():
            assert cell.capability and cell.vendor_id, f"{outcome.key}/{cloud} names no verb"
            assert get_executor(cell.vendor_id, cell.capability), (
                f"{outcome.key}/{cloud}: no executor for {cell.vendor_id}.{cell.capability}"
            )
            assert cell.capability in CAPABILITY_CONTRACTS, f"{cell.capability} has no contract"


def test_the_served_matrix_marks_every_cell_available_and_carries_the_contract() -> None:
    served = cloud_matrix()
    assert served["clouds"] == ["aws", "azure", "gcp"]
    for row in served["outcomes"]:
        for cloud, cell in row["cells"].items():
            assert cell["available"], f"{row['key']}/{cloud}"
            assert cell["approval"] in ("analyst", "mandatory_human"), f"{row['key']}/{cloud} would run without a person approving"
    isolate = next(r for r in served["outcomes"] if r["key"] == "isolate_workload")
    assert {c["reverse_capability"] for c in isolate["cells"].values()} == {"release_instance"}


def test_an_unregistered_verb_is_shown_unavailable() -> None:
    from app.live_actions.registry import unregister_executor

    unregister_executor("azure", "snapshot_disks")
    try:
        row = next(r for r in cloud_matrix()["outcomes"] if r["key"] == "snapshot_disks")
        assert row["cells"]["azure"]["available"] is False
    finally:
        register_builtin_executors(overwrite=True)


def test_the_published_page_carries_the_same_table() -> None:
    text = DOC.read_text(encoding="utf-8")
    block = re.search(r"<!-- cloud-matrix:start -->\n(.*?)\n<!-- cloud-matrix:end -->", text, re.S)
    assert block, "the page lost its matrix markers"
    assert block.group(1).strip() == render_markdown(), "docs/features/cloud-containment.md is stale; paste render_markdown()"


def test_startup_names_a_promised_cell_that_did_not_register(monkeypatch) -> None:
    """The production caller: registration logs what the matrix promises and the registry lacks."""
    from app.live_actions import builtins
    from app.live_actions.cloud_matrix import matrix_gaps

    assert matrix_gaps((d.vendor_id, d.capability) for d in list_descriptors()) == []

    warnings: list[dict] = []
    monkeypatch.setattr(builtins.logger, "warning", lambda event, **kw: warnings.append({"event": event, **kw}))
    monkeypatch.setattr(builtins, "_BUILTIN_ADAPTERS", tuple(a for a in builtins._BUILTIN_ADAPTERS if a.__name__ != "GcpSnapshotDisks"))
    from app.live_actions.registry import unregister_executor

    unregister_executor("gcp", "snapshot_disks")
    try:
        builtins.register_builtin_executors(overwrite=True)
        assert warnings and warnings[-1]["event"] == "live_action.cloud_matrix_incomplete"
        assert warnings[-1]["missing"] == ["snapshot_disks/gcp: gcp.snapshot_disks"]
    finally:
        monkeypatch.undo()
        register_builtin_executors(overwrite=True)
