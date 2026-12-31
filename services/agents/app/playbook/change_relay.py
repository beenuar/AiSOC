"""Deliver confirmed playbook changes to the tenant's audit history (#2705).

The store records each confirmed change in its journal
(:mod:`app.playbook.change_journal`). This module hands those entries to the
API, which owns the tenant audit log, over the same service-token path the
playbook engine already uses for step dispatch.

Delivery never decides whether a save succeeded. The save has already been
confirmed to the operator by the time anything here runs, so an API that is
down, slow or refusing leaves the entries in the journal for the next attempt
instead of failing or retrying the save.

Entries go in order and stop at the first one that is not accepted, so a
tenant's history never shows an edit before the create it followed. The API
ignores an entry ID it has already recorded, which makes a repeated delivery
after a lost response harmless.
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

import httpx

from .store import PlaybookStore

logger = logging.getLogger("aisoc.playbook.change_relay")

_PATH = "/api/v1/playbook-steps/change-history"
_TIMEOUT_S = 10.0

#: One delivery at a time per process, so two saves in quick succession
#: cannot send the same entry twice in parallel.
_lock = asyncio.Lock()


def _api_url() -> str:
    # The same address the step dispatch bridge uses, so the two service
    # calls into the API cannot be pointed at different places.
    return os.getenv("API_SERVICE_URL", os.getenv("API_URL", "http://api:8000")).rstrip("/")


def _service_token() -> str:
    return os.getenv("AISOC_AGENTS_SERVICE_TOKEN", "").strip()


async def deliver_pending(store: PlaybookStore, *, client: httpx.AsyncClient | None = None) -> int:
    """Send every committed entry, oldest first. Returns how many were accepted."""
    async with _lock:
        pending = store.pending_changes()
        if not pending:
            return 0
        token = _service_token()
        if not token:
            logger.warning(
                "playbook change history is waiting: AISOC_AGENTS_SERVICE_TOKEN is unset, "
                "so the API's service path is closed (%d entries kept)",
                len(pending),
            )
            return 0

        owned = client is None
        http = client or httpx.AsyncClient(timeout=_TIMEOUT_S)
        delivered: list[str] = []
        try:
            for entry in pending:
                if not await _send(http, entry, token):
                    break
                delivered.append(entry["entry_id"])
        finally:
            if owned:
                await http.aclose()
        store.mark_delivered(delivered)
        return len(delivered)


async def _send(http: httpx.AsyncClient, entry: dict[str, Any], token: str) -> bool:
    try:
        response = await http.post(
            f"{_api_url()}{_PATH}",
            json=entry,
            headers={"X-AiSOC-Service-Token": token},
        )
    except httpx.HTTPError as exc:
        logger.warning("playbook change history delivery failed, will retry: %s", type(exc).__name__)
        return False
    if response.status_code in (200, 201):
        return True
    logger.warning("playbook change history delivery refused with HTTP %d, will retry", response.status_code)
    return False


def schedule_delivery(store: PlaybookStore) -> None:
    """Start a delivery without making the caller wait for it."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    task = loop.create_task(deliver_pending(store))
    _in_flight.add(task)
    task.add_done_callback(_in_flight.discard)


#: Strong references to running deliveries; the event loop keeps only weak ones.
_in_flight: set[asyncio.Task[int]] = set()
