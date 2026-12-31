"""Is a newer AiSOC release out? Asked only when the operator allows it.

An install contacts nobody by default, so this is off until
``AISOC_UPDATE_CHECK`` is set. When it is on, the release feed
(``AISOC_UPDATE_CHECK_URL``, GitHub's latest-release API by default, or a
mirror) is asked at most once a day, under the air-gap policy, with a short
timeout and nothing about the install in the request.

Every way the question can go unanswered is reported as ``unknown`` with the
reason, never as ``current``: "we could not check" and "you are up to date"
are different facts, and only one of them means there is nothing to do.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Literal

import httpx

from app.core.airgap import AirgapViolation, enforce_airgap_for_url
from app.core.config import settings

CACHE_SECONDS = 24 * 3600
TIMEOUT_SECONDS = 5.0
_VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")

State = Literal["disabled", "current", "available", "unknown"]


@dataclass(frozen=True)
class UpdateStatus:
    state: State
    running: str
    latest: str | None
    url: str | None
    detail: str
    checked_at: float | None


_cache: tuple[str, UpdateStatus] | None = None


def reset_cache() -> None:
    global _cache
    _cache = None


def _parse(version: str) -> tuple[int, int, int] | None:
    match = _VERSION.match(version.strip())
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def _unknown(running: str, detail: str) -> UpdateStatus:
    return UpdateStatus("unknown", running, None, None, detail, time.time())


async def _ask(url: str, running: str) -> UpdateStatus:
    try:
        enforce_airgap_for_url(url)
    except AirgapViolation:
        return _unknown(
            running,
            "Air-gapped mode refuses the release feed's host. Point AISOC_UPDATE_CHECK_URL at a mirror on the allowlist.",
        )
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT_SECONDS, follow_redirects=False) as client:
            response = await client.get(url, headers={"Accept": "application/vnd.github+json"})
    except httpx.HTTPError as exc:
        return _unknown(running, f"The release feed could not be reached ({type(exc).__name__}).")
    if response.status_code != 200:
        return _unknown(running, f"The release feed answered HTTP {response.status_code}.")
    try:
        doc = response.json()
    except ValueError:
        return _unknown(running, "The release feed did not answer with JSON.")
    tag = str(doc.get("tag_name") or "") if isinstance(doc, dict) else ""
    latest = _parse(tag)
    current = _parse(running)
    if latest is None:
        return _unknown(running, "The release feed named no release version.")
    if current is None:
        return _unknown(running, f"This build's version ({running!r}) is not a release version, so it cannot be compared.")
    latest_text = ".".join(map(str, latest))
    html_url = doc.get("html_url") if isinstance(doc.get("html_url"), str) else None
    if latest > current:
        return UpdateStatus("available", running, latest_text, html_url, f"AiSOC {latest_text} is available.", time.time())
    return UpdateStatus("current", running, latest_text, html_url, "This is the latest release.", time.time())


async def check_for_update() -> UpdateStatus:
    """The cached answer if it is under a day old, otherwise ask the feed."""
    global _cache
    running = str(settings.VERSION)
    if not settings.AISOC_UPDATE_CHECK:
        return UpdateStatus(
            "disabled",
            running,
            None,
            None,
            "Update checks are off. Set AISOC_UPDATE_CHECK=1 to let the API ask the release feed once a day.",
            None,
        )
    url = settings.AISOC_UPDATE_CHECK_URL
    if _cache is not None:
        cached_url, status = _cache
        if cached_url == url and status.checked_at is not None and time.time() - status.checked_at < CACHE_SECONDS:
            return status
    status = await _ask(url, running)
    _cache = (url, status)
    return status
