"""Durable storage for community catalog submissions.

#2579: the community endpoints kept their catalogs in module-level dicts, so
a submission acknowledged 201/approved was gone after a restart and the id
the API returned answered 404 from the next process. The endpoints now write
through this store before acknowledging; the payload column holds exactly
the entry dict the endpoints build, so every read path returns the same
shape it returned from memory.

The catalog is deliberately deployment-global (the dicts already were):
there is no tenant column, and nothing here consults a tenant context.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from sqlalchemy import text

from app.db.database import AsyncSessionLocal

__all__ = ["get_entry", "list_entries", "put_entry", "mutate_entry"]


async def put_entry(kind: str, entry_id: str, entry: dict[str, Any]) -> None:
    """Persist one submission before the caller acknowledges it."""
    async with AsyncSessionLocal.begin() as db:
        await db.execute(
            text("""
                INSERT INTO community_submissions (id, kind, status, payload)
                VALUES (:id, :kind, :status, CAST(:payload AS jsonb))
                ON CONFLICT (id) DO UPDATE
                    SET status = EXCLUDED.status, payload = EXCLUDED.payload
            """),
            {"id": entry_id, "kind": kind, "status": str(entry.get("status", "pending")), "payload": _dump(entry)},
        )


async def get_entry(kind: str, entry_id: str) -> dict[str, Any] | None:
    async with AsyncSessionLocal() as db:
        row = (
            await db.execute(
                text("SELECT payload FROM community_submissions WHERE id = :id AND kind = :kind"),
                {"id": entry_id, "kind": kind},
            )
        ).scalar_one_or_none()
    return dict(row) if row is not None else None


async def list_entries(kind: str, statuses: tuple[str, ...] = ("approved",)) -> list[dict[str, Any]]:
    async with AsyncSessionLocal() as db:
        rows = (
            await db.execute(
                text("""
                    SELECT payload FROM community_submissions
                    WHERE kind = :kind AND status = ANY(:statuses)
                    ORDER BY submitted_at
                """),
                {"kind": kind, "statuses": list(statuses)},
            )
        ).scalars()
        return [dict(r) for r in rows]


async def mutate_entry(kind: str, entry_id: str, change: Callable[[dict[str, Any]], None]) -> dict[str, Any] | None:
    """Apply ``change`` to one entry under a row lock and persist the result.

    Install counts and ratings are read-modify-write; without the lock two
    concurrent installs lose one count, which the dicts' GIL ordering used
    to hide.
    """
    async with AsyncSessionLocal.begin() as db:
        row = (
            await db.execute(
                text("SELECT payload FROM community_submissions WHERE id = :id AND kind = :kind FOR UPDATE"),
                {"id": entry_id, "kind": kind},
            )
        ).scalar_one_or_none()
        if row is None:
            return None
        entry = dict(row)
        change(entry)
        await db.execute(
            text("""
                UPDATE community_submissions
                SET payload = CAST(:payload AS jsonb), status = :status
                WHERE id = :id AND kind = :kind
            """),
            {"id": entry_id, "kind": kind, "payload": _dump(entry), "status": str(entry.get("status", "pending"))},
        )
        return entry


def _dump(entry: dict[str, Any]) -> str:
    return json.dumps(entry, default=str)
