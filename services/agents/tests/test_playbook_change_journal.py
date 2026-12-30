"""Every confirmed playbook change leaves one entry for the tenant's history (#2705).

The store records a change in a journal beside its index, as part of the same
save, and a relay hands committed entries to the API, which writes the
tenant's audit event. These tests hold the store side of that contract:

* a confirmed create, edit and delete each leave exactly one entry;
* a save that fails leaves no entry, and nothing in memory;
* an entry prepared by a save that never reached disk is not delivered;
* delivery that fails keeps the entry, and a later delivery sends it once;
* an entry carries identifiers only, never the definition.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from app.playbook import store as store_module
from app.playbook.change_journal import ChangeJournal, digest
from app.playbook.models import Playbook
from app.playbook.store import PlaybookStore

TENANT = "11111111-1111-4111-8111-111111111111"
OPERATOR = "22222222-2222-4222-8222-222222222222"


def _store(tmp_path: Path) -> PlaybookStore:
    empty = tmp_path / "empty"
    return PlaybookStore(tmp_path, pack_root=empty, shipped_root=empty)


def _playbook(**overrides: object) -> Playbook:
    fields: dict[str, object] = {
        "id": "pb-history",
        "name": "Contain phishing",
        "description": "Quarantine the message and reset the session.",
        "trigger": {"on": "alert.created"},
        "steps": [],
    }
    fields.update(overrides)
    return Playbook.model_validate(fields)


def _journal(tmp_path: Path) -> list[dict]:
    path = tmp_path / "changes.json"
    return json.loads(path.read_text()) if path.exists() else []


def test_create_edit_and_delete_each_leave_one_entry(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create(_playbook(), tenant_id=TENANT, actor=OPERATOR, request_id="req-1")
    store.update("pb-history", {"name": "Contain phishing v2"}, tenant_id=TENANT, actor=OPERATOR, request_id="req-2")
    deleted = store.delete("pb-history", tenant_id=TENANT, actor=OPERATOR, request_id="req-3")
    assert deleted

    entries = store.pending_changes()
    assert [e["operation"] for e in entries] == ["create", "update", "delete"]
    assert [e["revision"] for e in entries] == [1, 2, 3]
    assert {e["tenant_id"] for e in entries} == {TENANT}
    assert {e["actor_id"] for e in entries} == {OPERATOR}
    assert [e["request_id"] for e in entries] == ["req-1", "req-2", "req-3"]
    assert len({e["entry_id"] for e in entries}) == 3


def test_an_entry_carries_no_definition(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create(_playbook(), tenant_id=TENANT, actor=OPERATOR, request_id=None)

    (entry,) = store.pending_changes()
    assert set(entry) == {
        "entry_id",
        "tenant_id",
        "actor_id",
        "playbook_id",
        "operation",
        "revision",
        "request_id",
        "occurred_at",
    }
    raw = (tmp_path / "changes.json").read_text()
    assert "Quarantine the message" not in raw
    assert "Contain phishing" not in raw


def test_a_service_caller_is_recorded_without_a_user_reference(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create(_playbook(), tenant_id=TENANT, actor=None, request_id=None)
    (entry,) = store.pending_changes()
    assert entry["actor_id"] is None


def test_a_failed_save_leaves_no_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = _store(tmp_path)
    store.create(_playbook(), tenant_id=TENANT, actor=OPERATOR, request_id=None)

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(store_module.os, "replace", refuse)
    with pytest.raises(OSError):
        store.update("pb-history", {"name": "never saved"}, tenant_id=TENANT, actor=OPERATOR, request_id=None)
    monkeypatch.undo()

    assert [e["operation"] for e in store.pending_changes()] == ["create"]
    kept = store.get("pb-history", tenant_id=TENANT)
    assert kept is not None and kept.name == "Contain phishing"


def test_an_entry_whose_save_never_reached_disk_is_not_delivered(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create(_playbook(), tenant_id=TENANT, actor=OPERATOR, request_id=None)

    # A process that stopped between preparing the entry and replacing the
    # index leaves a prepared entry whose index never changed.
    journal = ChangeJournal(tmp_path / "changes.json")
    journal.prepare(
        {
            "entry_id": "e-orphan",
            "tenant_id": TENANT,
            "actor_id": OPERATOR,
            "playbook_id": "pb-history",
            "operation": "update",
            "revision": 2,
            "request_id": None,
            "occurred_at": "2026-12-30T00:00:00+00:00",
        },
        manifest_digest="digest-of-a-save-that-never-landed",
        current_digest=digest((tmp_path / "index.json").read_bytes()),
    )

    reopened = _store(tmp_path)
    assert [e["operation"] for e in reopened.pending_changes()] == ["create"]

    # The next real change does not inherit the orphan either.
    reopened.update("pb-history", {"name": "v2"}, tenant_id=TENANT, actor=OPERATOR, request_id=None)
    assert [e["operation"] for e in reopened.pending_changes()] == ["create", "update"]
    assert "e-orphan" not in json.dumps(_journal(tmp_path))


def test_delivered_entries_leave_the_journal_and_the_rest_stay(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create(_playbook(), tenant_id=TENANT, actor=OPERATOR, request_id=None)
    store.update("pb-history", {"name": "v2"}, tenant_id=TENANT, actor=OPERATOR, request_id=None)
    first, second = store.pending_changes()

    store.mark_delivered([first["entry_id"]])
    assert [e["entry_id"] for e in store.pending_changes()] == [second["entry_id"]]

    reopened = _store(tmp_path)
    assert [e["entry_id"] for e in reopened.pending_changes()] == [second["entry_id"]]


def test_revisions_keep_counting_after_delivery_and_restart(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create(_playbook(), tenant_id=TENANT, actor=OPERATOR, request_id=None)
    store.mark_delivered([e["entry_id"] for e in store.pending_changes()])

    reopened = _store(tmp_path)
    reopened.update("pb-history", {"name": "v2"}, tenant_id=TENANT, actor=OPERATOR, request_id=None)
    (entry,) = reopened.pending_changes()
    assert entry["revision"] == 2


def test_seeding_the_library_is_not_a_tenant_change(tmp_path: Path) -> None:
    store = _store(tmp_path)
    assert store.seed_defaults() > 0
    assert store.pending_changes() == []


def test_a_refused_change_leaves_no_entry(tmp_path: Path) -> None:
    store = _store(tmp_path)
    other = "33333333-3333-4333-8333-333333333333"
    store.create(_playbook(), tenant_id=TENANT, actor=OPERATOR, request_id=None)
    response = store.update("pb-history", {"name": "x"}, tenant_id=other, actor=None, request_id=None)
    assert response is None
    refused = store.delete("pb-history", tenant_id=other, actor=None, request_id=None)
    assert refused is False
    assert [e["operation"] for e in store.pending_changes()] == ["create"]
