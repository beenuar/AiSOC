"""Moving the writable store must not hide the playbooks shipped beside it.

`PLAYBOOK_STORE_DIR` says where `index.json` is written. The store also read its
shipped fixtures from that directory, so pointing it anywhere else dropped them
from the library with nothing logged.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from app.playbook.store import _SHIPPED_FIXTURE_DIR, PlaybookStore

SHIPPED = {"phishing-triage-v1", "ransomware-response-v1"}
TENANT = "tenant-a"


@pytest.fixture
def store_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "playbooks"
    monkeypatch.setenv("PLAYBOOK_STORE_DIR", str(path))
    return path


def test_an_empty_store_directory_keeps_the_shipped_playbooks(store_dir: Path) -> None:
    ids = {p.id for p in PlaybookStore().list(tenant_id=TENANT)}
    assert ids >= SHIPPED


def test_edits_go_to_the_store_directory_only(store_dir: Path) -> None:
    before = {p: p.read_bytes() for p in _SHIPPED_FIXTURE_DIR.iterdir()}
    store = PlaybookStore()
    template = store.get("phishing-triage-v1", tenant_id=TENANT)
    assert template is not None
    created = store.create(template.model_copy(update={"id": "mine"}), tenant_id=TENANT)

    assert (store_dir / "index.json").is_file()
    assert {p: p.read_bytes() for p in _SHIPPED_FIXTURE_DIR.iterdir()} == before
    assert PlaybookStore().get(created.id, tenant_id=TENANT) is not None


def test_a_fixture_in_the_store_directory_wins_over_the_shipped_one(store_dir: Path) -> None:
    store_dir.mkdir()
    fixture = json.loads((_SHIPPED_FIXTURE_DIR / "phishing-triage.playbook.json").read_text())
    (store_dir / "local.playbook.json").write_text(json.dumps(fixture | {"name": "Local override"}))
    playbook = PlaybookStore().get("phishing-triage-v1", tenant_id=TENANT)
    assert playbook is not None
    assert playbook.name == "Local override"
