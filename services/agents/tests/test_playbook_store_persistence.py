"""A failed playbook edit must not change what a later request sees or saves."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from app.playbook.models import Playbook
from app.playbook.store import PlaybookStore


@pytest.mark.parametrize("operation", ["create", "update", "delete"])
def test_failed_write_does_not_reappear_on_the_next_save(tmp_path: Path, operation: str) -> None:
    tenant = "fixture"
    store = PlaybookStore(tmp_path, pack_root=tmp_path / "empty", shipped_root=tmp_path / "empty")
    first = store.create(Playbook(name="First"), tenant_id=tenant)
    index = tmp_path / "index.json"
    # A directory at the destination makes publication fail even as root.
    previous = index.rename(tmp_path / "previous")
    index.mkdir()
    with pytest.raises(OSError):
        if operation == "create":
            store.create(Playbook(name="Uncommitted"), tenant_id=tenant)
        elif operation == "update":
            store.update(first.id, {"name": "Uncommitted"}, tenant_id=tenant)
        else:
            store.delete(first.id, tenant_id=tenant)
    index.rmdir()
    previous.rename(index)

    assert store.list(tenant_id=tenant) == [first]
    second = store.create(Playbook(name="Second"), tenant_id=tenant)
    reopened = PlaybookStore(tmp_path, pack_root=tmp_path / "empty", shipped_root=tmp_path / "empty")
    assert {p.id: p.name for p in reopened.list(tenant_id=tenant)} == {first.id: "First", second.id: "Second"}


def test_failed_replacement_preserves_the_manifest_and_cleans_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = PlaybookStore(tmp_path, pack_root=tmp_path / "empty", shipped_root=tmp_path / "empty")
    first = store.create(Playbook(name="Original"), tenant_id="fixture")
    index = tmp_path / "index.json"
    before = index.read_bytes()

    real_replace = os.replace

    def interrupt(source: str, destination: Path) -> None:
        # The change journal beside the index is written with the same atomic
        # replacement; only the index's own publication is interrupted here.
        if Path(destination) != index:
            real_replace(source, destination)
            return
        assert Path(source).parent == index.parent
        assert index.read_bytes() == before
        raise OSError("interrupted publication")

    monkeypatch.setattr(os, "replace", interrupt)
    with pytest.raises(OSError, match="interrupted publication"):
        store.update(first.id, {"name": "Pending"}, tenant_id="fixture")
    assert sorted(tmp_path.iterdir()) == sorted([index, tmp_path / "changes.json"])
    assert index.read_bytes() == before
    assert store.get(first.id, tenant_id="fixture") == first
    assert [change["operation"] for change in store.pending_changes()] == ["create"]


def test_failed_seed_can_be_retried(tmp_path: Path) -> None:
    store = PlaybookStore(tmp_path, pack_root=tmp_path / "empty", shipped_root=tmp_path / "empty")
    index = tmp_path / "index.json"
    index.mkdir()
    with pytest.raises(OSError):
        store.seed_defaults()
    index.rmdir()
    assert store.seed_defaults() > 0
    assert store.seed_defaults() == 0
