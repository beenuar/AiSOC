"""The record of confirmed playbook changes waiting to reach tenant history.

Both ways a tenant changes a playbook, the API proxy and the console's direct
route, end in :class:`~app.playbook.store.PlaybookStore`. That makes the store
the only place that knows a change was *confirmed*, so it is the place that
records one (#2705). The API owns the tenant audit log, so each entry is then
delivered there by :mod:`app.playbook.change_relay`.

**One entry per confirmed save, none for a failed one.** The journal and the
index are two files, so they cannot be replaced in one step. The entry is
written first, with the digest of the index the save is about to write, and
the index second. Only the newest entry can be uncommitted, because each save
runs to completion before the next begins. The newest entry counts once the
index on disk has its digest. Each save drops an orphan before it appends,
so the invariant holds after any failure or crash:

* every entry except the newest belongs to a save that reached disk;
* the newest belongs to one only if the index on disk carries its digest.

**Identifiers only.** An entry names the tenant, the operator, the playbook,
the operation, a revision number and the request. It never holds the
definition, step inputs or free text: the audit log keeps who changed what and
when, and the playbook itself remains the place its content lives.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

#: The fields an entry may carry. Anything else is refused rather than
#: written, so a later change cannot start copying content into history.
ENTRY_FIELDS: frozenset[str] = frozenset(
    {
        "entry_id",
        "tenant_id",
        "actor_id",
        "playbook_id",
        "operation",
        "revision",
        "request_id",
        "occurred_at",
    }
)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ChangeJournal:
    """Prepared and committed change entries, kept beside the store's index."""

    def __init__(self, path: Path) -> None:
        self._path = path

    # ------------------------------------------------------------------
    # File
    # ------------------------------------------------------------------

    def _read(self) -> dict[str, Any]:
        if not self._path.exists():
            return {"last_revision": 0, "head": None, "entries": []}
        data = json.loads(self._path.read_text(encoding="utf-8"))
        return {
            "last_revision": int(data.get("last_revision", 0)),
            "head": data.get("head"),
            "entries": list(data.get("entries", [])),
        }

    def _write(self, state: dict[str, Any]) -> None:
        tmp = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self._path.parent, prefix=".changes-", delete=False)
        try:
            with tmp:
                json.dump(state, tmp, indent=2)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, self._path)
        except BaseException:
            Path(tmp.name).unlink(missing_ok=True)
            raise

    # ------------------------------------------------------------------
    # Commit protocol
    # ------------------------------------------------------------------
    #
    # ``head`` names the newest prepared entry and the digest of the index its
    # save was writing. It is kept apart from ``entries`` so that delivering
    # the newest entry does not make an older one look newest.

    @staticmethod
    def _settled(state: dict[str, Any], manifest_digest: str | None) -> dict[str, Any]:
        """The state with the newest entry dropped if its save never reached disk."""
        head = state["head"]
        if head is None or head.get("manifest_digest") == manifest_digest:
            return state
        return {
            "last_revision": int(head.get("revision", state["last_revision"])) - 1,
            "head": None,
            "entries": [e for e in state["entries"] if e.get("entry_id") != head.get("entry_id")],
        }

    def next_revision(self, manifest_digest: str | None) -> int:
        return self._settled(self._read(), manifest_digest)["last_revision"] + 1

    def prepare(self, entry: dict[str, Any], *, manifest_digest: str, current_digest: str | None) -> None:
        """Record *entry* as belonging to the index whose digest is *manifest_digest*.

        ``current_digest`` is the digest of the index on disk now, so an orphan
        left by an earlier crash is dropped before this entry is appended and
        can never look committed.
        """
        unknown = set(entry) - ENTRY_FIELDS
        if unknown:
            raise ValueError(f"a change entry may not carry {sorted(unknown)}")
        state = self._settled(self._read(), current_digest)
        self._write(
            {
                "last_revision": max(state["last_revision"], int(entry["revision"])),
                "head": {
                    "entry_id": entry["entry_id"],
                    "revision": int(entry["revision"]),
                    "manifest_digest": manifest_digest,
                },
                "entries": [*state["entries"], dict(entry)],
            }
        )

    def discard(self, entry_id: str, *, current_digest: str | None) -> None:
        """Remove an entry whose save raised, so it is never delivered."""
        state = self._read()
        head = state["head"]
        if head is not None and head.get("entry_id") == entry_id:
            state = {**state, "head": {**head, "manifest_digest": "discarded"}}
        self._write(self._settled(state, current_digest))

    def advance(self, *, previous_digest: str | None, new_digest: str) -> None:
        """Follow an index write that records no change, such as library seeding.

        Without this, a committed newest entry would stop matching the index
        and be taken for an orphan.
        """
        state = self._read()
        head = state["head"]
        if head is not None and head.get("manifest_digest") == previous_digest:
            self._write({**state, "head": {**head, "manifest_digest": new_digest}})

    def committed(self, manifest_digest: str | None) -> list[dict[str, Any]]:
        """Entries whose save reached disk, oldest first."""
        return [dict(e) for e in self._settled(self._read(), manifest_digest)["entries"]]

    def mark_delivered(self, entry_ids: list[str]) -> None:
        """Remove delivered entries. Revision numbering carries on regardless."""
        if not entry_ids:
            return
        delivered = set(entry_ids)
        state = self._read()
        kept = [e for e in state["entries"] if e.get("entry_id") not in delivered]
        self._write({**state, "entries": kept})
