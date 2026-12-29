"""Tell the API what a live agentic containment run did, when it ends.

The API compares the time the run's actions finished against when the
activity behind the alert happened and against the attacker's own pace
between stages (``GET /api/v1/agentic/containment/tempo``). That comparison
needs one record per run, written when the run ends: straight away when the
tenant's policy needs no approval, after the approval when it does.

Only a run that carries a ``containment`` decision whose mode is ``live`` is
recorded. A preview is a dry run and touched nothing, so recording it as
containment would put a plan on a scoreboard of outcomes. Failing to record
never fails the run: the containment already happened or did not, and the
record is a measurement of it.
"""

from __future__ import annotations

import logging
import os
import uuid
from typing import Any

import httpx

logger = logging.getLogger(__name__)

#: The containment verbs the scenarios can take, as the API's catalogue names
#: them. A step reporting any other capability is not containment.
CONTAINMENT_CAPABILITIES = frozenset({"block_ip", "isolate_host", "revoke_session", "disable_user"})

_FINAL_STATUSES = {"completed", "failed", "cancelled"}


def build_record(run: Any) -> dict[str, Any] | None:
    """The record for one finished live containment run, or ``None`` if it is not one."""
    context = getattr(run, "context", None) or {}
    decision = context.get("containment")
    if getattr(run, "dry_run", False) or not isinstance(decision, dict) or decision.get("mode") != "live":
        return None
    status = getattr(getattr(run, "status", None), "value", str(getattr(run, "status", "")))
    if status not in _FINAL_STATUSES:
        return None
    try:
        alert_id = str(uuid.UUID(str(context.get("alert_id") or "")))
    except ValueError:
        logger.info("containment_record: run %s names no alert id; not recorded", getattr(run, "run_id", ""))
        return None
    actions = []
    for step in getattr(run, "step_results", []) or []:
        result = step.get("result")
        if not isinstance(result, dict) or result.get("capability") not in CONTAINMENT_CAPABILITIES:
            continue
        action: dict[str, Any] = {
            "capability": result["capability"],
            "executed": result.get("executed") is True,
            "status": str(result.get("status") or "")[:40],
            "vendor_id": str(result.get("vendor_id") or "")[:64],
        }
        # The vendor's handle for what it changed, so the API can release a
        # block when the tenant's policy says it should end.
        if isinstance(result.get("rollback_data"), dict):
            action["rollback_data"] = result["rollback_data"]
        actions.append(action)
    return {
        "tenant_id": str(context.get("tenant_id") or ""),
        "alert_id": alert_id,
        "scenario": str(decision.get("scenario") or ""),
        "run_id": str(getattr(run, "run_id", "")),
        "status": status,
        "actions": actions,
        "finished_at": getattr(run, "finished_at", None),
    }


async def report(run: Any) -> bool:
    """Send the record for a finished live containment run. True when stored."""
    record = build_record(run)
    if record is None:
        return False
    token = os.getenv("AISOC_AGENTS_SERVICE_TOKEN", "").strip()
    if not token:
        # The variable's name goes in as an argument: the message names no
        # credential, and nothing about its value is ever logged.
        logger.warning("containment_record: %s is unset; run %s not recorded", "AISOC_AGENTS_SERVICE_TOKEN", record["run_id"])
        return False
    api_url = os.getenv("AISOC_API_URL", "http://api:8000").rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                f"{api_url}/api/v1/playbook-steps/containment-records",
                json=record,
                headers={"X-AiSOC-Service-Token": token},
            )
    except httpx.HTTPError as exc:
        logger.warning("containment_record: run %s not recorded: %s", record["run_id"], exc)
        return False
    if response.status_code >= 400:
        logger.warning("containment_record: run %s refused: HTTP %s %s", record["run_id"], response.status_code, response.text[:200])
        return False
    return True
