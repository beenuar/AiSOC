"""Chat-content labels as stream events (wave-2 D5, implemented).

Migration 146's ``aisoc_ai_chat_content_labels`` rows live in Postgres; the
detection engine evaluates a stream. D5 recorded the decision — *the label
reaches the stream* — and refused the alternative (handing the stateless
engine a database handle would put a Postgres round trip on the per-event
hot path). What it left unbuilt was the mechanics: this service had no
ingest client.

This module is that client, kept to the shape the connectors service
already speaks: ``POST {AISOC_INGEST_URL}/v1/ingest/batch`` with the shared
service token and an ``X-Tenant-ID`` header the ingest service verifies
against the tenants table. One event per *newly* labelled conversation —
the collector re-reads every conversation every pass, so "new" is decided
against the stored row (inserted, or the label set changed), never against
the pass.

The envelope is flat so rules clause it like any connector's output:
``labels_has_any: ["secrets", "personal_data"]`` needs ``labels`` to be a
top-level list, not a nested structure. The snippet is the stored one —
already masked and already cut by the classifier — because this event must
never carry more of a conversation than the row it announces.

``build_label_event`` is pure and is the committed-fixture source for the
fusion replay suite (the two services cannot import each other — both
package their application as ``app`` — so the fixture plus a drift check on
each side is the join, the same pattern ``llm_usage`` uses).
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any

import httpx
import structlog

logger = structlog.get_logger()

#: The one product family rules clause on. The upstream chat vendor
#: (anthropic today, by CHECK constraint) rides in ``chat_provider``;
#: hard-coding the vendor into the rule target would retire the rule the
#: day a second compliance API lands.
PRODUCT = "ai_chat_compliance"

EVENT_TYPE = f"{PRODUCT}.content_labeled"

#: Labels whose presence makes the event high severity. ``secrets`` is the
#: only label that names material an attacker can *use directly*; personal,
#: regulated and financial data are exposures and ship medium. First-party
#: severity, stated here rather than invented downstream.
_HIGH_SEVERITY_LABELS = frozenset({"secrets"})


def build_label_event(
    *,
    provider: str,
    ref: Any,
    classification: Any,
    occurred_at: datetime,
) -> dict[str, Any]:
    """The flat envelope one newly labelled conversation becomes."""

    labels = sorted(str(label) for label in (classification.labels or ()))
    secret_kinds = sorted(str(kind) for kind in (classification.secret_kinds or ()))
    shapes = sorted(str(shape) for shape in (getattr(classification, "shapes", ()) or ()))
    severity = "high" if _HIGH_SEVERITY_LABELS & set(labels) else "medium"
    external_id = str(ref.external_id)
    actor = str(ref.actor_email or "")

    return {
        "source": PRODUCT,
        "provider": PRODUCT,
        "chat_provider": str(provider),
        "event_type": EVENT_TYPE,
        "external_id": external_id,
        "category": "saas",
        "severity": severity,
        "title": f"AI chat content_labeled: {', '.join(labels)}",
        "description": (f"provider={PRODUCT}; event_type={EVENT_TYPE}; actor={actor}; labels={','.join(labels)}"),
        "actor": actor,
        "actor_email": actor,
        "labels": labels,
        "secret_kinds": secret_kinds,
        "shapes": shapes,
        # Already masked and already cut by the classifier; the row's
        # VARCHAR(280) is the backstop. Nothing fuller exists to leak.
        "snippet": str(classification.snippet or ""),
        "project_external_id": str(ref.project_external_id or ""),
        "provider_org_id": str(ref.org_uuid or ""),
        "messages_examined": int(classification.messages_examined or 0),
        "messages_matched": int(classification.messages_matched or 0),
        "created_at": occurred_at.isoformat().replace("+00:00", "Z"),
        "raw_event": {
            "chat_external_id": external_id,
            "chat_provider": str(provider),
            "labels": labels,
            "secret_kinds": secret_kinds,
            "shapes": shapes,
            "snippet_truncated": bool(classification.snippet_truncated),
            "occurred_at": str(ref.occurred_at or ""),
        },
    }


def _ingest_url() -> str:
    return os.getenv("AISOC_INGEST_URL", "http://ingest:8080").rstrip("/")


def _service_token() -> str:
    specific = (os.getenv("AISOC_INGEST_SERVICE_TOKEN") or "").strip()
    return specific or (os.getenv("AISOC_SERVICE_TOKEN") or "").strip()


async def post_label_events(events: list[dict[str, Any]], tenant_id: str) -> int:
    """Push the pass's new-label events through the connector door.

    Returns the number delivered. Raises on failure — the caller records
    the error on the collection result, because a label stored but never
    streamed is invisible to detection and silence here would hide exactly
    that. The labels themselves are already persisted either way.
    """

    if not events:
        return 0
    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.post(
            f"{_ingest_url()}/v1/ingest/batch",
            json={
                "connector_id": f"{PRODUCT}:{tenant_id}",
                "connector_type": PRODUCT,
                "source_format": "json",
                "events": events,
            },
            headers={
                "Authorization": f"Bearer {_service_token()}",
                "X-Tenant-ID": tenant_id,
            },
        )
        response.raise_for_status()
    logger.info("ai_label_events.emitted", tenant_id=tenant_id, count=len(events))
    return len(events)
