"""Send an analyst's corrected verdict to fusion's priority ranker.

Fusion's LightGBM ranker learns from ``POST /ml/feedback`` and nothing ever
called it: an analyst override was recorded in Postgres, in institutional
memory and as a human prior, and the model that orders the alert queue never
heard about it. This forwards each override, best-effort, after the override
itself is committed.

Best-effort by design: the override is the analyst-visible outcome and is
already durable, so an unreachable fusion is logged and reported back as
``sent: False`` with the reason, never raised.
"""

from __future__ import annotations

import os
import uuid
from typing import Any

import httpx
import structlog

logger = structlog.get_logger(__name__)

#: Must match ``TENANT_HEADER`` in services/fusion/app/security/tenant_scope.py.
_TENANT_HEADER = "X-AiSOC-Tenant-ID"
_TIMEOUT_S = 3.0


def _fusion_url() -> str:
    return (os.getenv("FUSION_SERVICE_URL") or os.getenv("FUSION_URL") or "").rstrip("/")


def _service_token() -> str:
    specific = (os.getenv("AISOC_FUSION_SERVICE_TOKEN") or "").strip()
    return specific or (os.getenv("AISOC_SERVICE_TOKEN") or "").strip()


def ranker_priority(priority: Any) -> int:
    """Map the alert's 0-100 priority onto the ranker's 1 (critical) to 5 (low)."""
    try:
        value = int(priority)
    except (TypeError, ValueError):
        return 3
    value = max(0, min(100, value))
    return 1 + (100 - value) * 4 // 100


async def send_label(
    *,
    tenant_id: uuid.UUID,
    alert_id: uuid.UUID,
    analyst_id: str,
    corrected_verdict: str,
    priority: Any,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Forward one label. Returns ``{"sent": bool, "detail": str}``, never raises."""
    base = _fusion_url()
    if not base:
        return {"sent": False, "detail": "FUSION_SERVICE_URL is unset, so the ranker was not told"}
    headers = {_TENANT_HEADER: str(tenant_id)}
    token = _service_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = {
        "alert_id": str(alert_id),
        "tenant_id": str(tenant_id),
        "analyst_id": str(analyst_id),
        "is_true_positive": corrected_verdict == "true_positive",
        "assigned_priority": ranker_priority(priority),
    }
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT_S, transport=transport) as client:
            resp = await client.post(f"{base}/ml/feedback", json=body, headers=headers)
    except httpx.HTTPError as exc:
        logger.warning("fusion_ranker_feedback.unreachable", alert_id=str(alert_id), error=str(exc))
        return {"sent": False, "detail": f"fusion unreachable: {type(exc).__name__}"}
    if resp.status_code >= 400:
        logger.warning("fusion_ranker_feedback.refused", alert_id=str(alert_id), status=resp.status_code)
        return {"sent": False, "detail": f"fusion answered {resp.status_code}"}
    paired = bool((resp.json() or {}).get("paired")) if resp.headers.get("content-type", "").startswith("application/json") else None
    return {"sent": True, "paired": paired, "detail": "label delivered"}
