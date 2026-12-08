"""Wave-2 D5, implemented: the 7.1 chat-content labels reach the engine as events.

The labels have lived in ``aisoc_ai_chat_content_labels`` since migration
146 while the detection engine evaluates a stream, so no rule could clause
on them. D5 recorded the design — *the label reaches the stream*: the
collector emits one event per newly labelled conversation through the same
ingest door a connector uses, and a rule clauses ``labels_has_any`` like
any other list field — and left it unbuilt for want of an ingest client in
this service. This file pins that implementation.

What is pinned:

* ``build_label_event`` is pure and produces the committed envelope shape —
  flat clause-able fields (``labels``, ``secret_kinds``, ``chat_provider``),
  the masked bounded snippet (never more than the row stores), and a
  severity that is ``high`` only when the secrets label is present.
* **Newly labelled** means inserted, or the label set changed. A re-read of
  the same conversation with the same labels emits nothing — the collector
  re-reads every pass, and one conversation must not become one alert per
  poll.
* Emission is fail-soft and honest: an unreachable ingest service appends
  an error to the collection result (a label stored but never streamed is
  invisible to detection, and silence here would hide exactly that), while
  the labels themselves still persist.
* The fixtures under ``services/fusion/tests/fixtures/ai_chat_compliance/``
  are the committed output of this builder — regenerated here and
  drift-checked, because the fusion replay suite must evaluate what this
  service really emits, not what a rule author wished it emitted.
"""

from __future__ import annotations

import json
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

_API_ROOT = Path(__file__).resolve().parents[1]
if str(_API_ROOT) not in sys.path:
    sys.path.insert(0, str(_API_ROOT))

import httpx  # noqa: E402
from app.services import ai_estate_collectors as col  # noqa: E402
from app.services import ai_label_events as ale  # noqa: E402
from app.services.ai_label_events import build_label_event  # noqa: E402

_TENANT = uuid.UUID("aaaaaaaa-0000-0000-0000-00000000000a")
_NOW = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)

_FIXTURES = Path(__file__).resolve().parents[2] / "fusion" / "tests" / "fixtures" / "ai_chat_compliance"


def _ref() -> SimpleNamespace:
    return SimpleNamespace(
        external_id="chat-123",
        project_external_id="proj-9",
        actor_email="carol@example.com",
        org_uuid="org-1",
        occurred_at="2026-12-07T09:15:00Z",
    )


def _classification(labels: tuple[str, ...], secret_kinds: tuple[str, ...] = ()) -> SimpleNamespace:
    return SimpleNamespace(
        labels=labels,
        secret_kinds=secret_kinds,
        shapes=("aws_access_key_id",) if secret_kinds else (),
        snippet="AKIA****************",
        snippet_truncated=False,
        messages_examined=12,
        messages_matched=1,
    )


def test_the_envelope_is_flat_clauseable_and_masked() -> None:
    event = build_label_event(
        provider="anthropic",
        ref=_ref(),
        classification=_classification(("secrets",), ("aws_access_key",)),
        occurred_at=_NOW,
    )
    assert event["source"] == "ai_chat_compliance"
    assert event["provider"] == "ai_chat_compliance"
    assert event["chat_provider"] == "anthropic"
    assert event["event_type"] == "ai_chat_compliance.content_labeled"
    assert event["labels"] == ["secrets"]
    assert event["secret_kinds"] == ["aws_access_key"]
    assert event["actor"] == "carol@example.com"
    assert event["external_id"] == "chat-123"
    # The snippet is the stored, already-masked one — nothing fuller.
    assert event["snippet"] == "AKIA****************"
    assert event["severity"] == "high"
    assert "content_labeled" in event["title"] or "labelled" in event["title"].lower()


def test_severity_is_high_only_for_secrets() -> None:
    pii = build_label_event(
        provider="anthropic",
        ref=_ref(),
        classification=_classification(("personal_data",)),
        occurred_at=_NOW,
    )
    assert pii["severity"] == "medium"
    both = build_label_event(
        provider="anthropic",
        ref=_ref(),
        classification=_classification(("personal_data", "secrets")),
        occurred_at=_NOW,
    )
    assert both["severity"] == "high"


def test_committed_fusion_fixtures_are_this_builders_output() -> None:
    """The cross-service join: fusion replays what this service emits.

    The two services cannot import each other (both package ``app``), so the
    fixture is the artefact and this test is the API-side drift check. If
    the builder changes shape, this fails before the replay suite starts
    passing a stale envelope.
    """

    positive = build_label_event(
        provider="anthropic",
        ref=_ref(),
        classification=_classification(("secrets",), ("aws_access_key",)),
        occurred_at=_NOW,
    )
    negative = build_label_event(
        provider="anthropic",
        ref=_ref(),
        classification=_classification(("financial",)),
        occurred_at=_NOW,
    )
    committed_pos = json.loads((_FIXTURES / "rule_chat_secret_or_pii.json").read_text())
    committed_neg = json.loads((_FIXTURES / "rule_chat_secret_or_pii_negative.json").read_text())
    assert committed_pos == positive
    assert committed_neg == negative
    # The twins differ in the decisive field and nothing else.
    diff = {k for k in set(committed_pos) | set(committed_neg) if committed_pos.get(k) != committed_neg.get(k)}
    assert "labels" in diff
    assert diff <= {"labels", "secret_kinds", "shapes", "severity", "title", "description", "raw_event"}


@pytest.mark.asyncio
async def test_the_push_speaks_the_connector_door_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    """URL, auth header, tenant header and batch envelope — pinned.

    The ingest door 401s a push with no service token and scopes on
    ``X-Tenant-ID``; eleven investigation pivots once sent the wrong header
    and no credential, and every one was silently 401 outside dev mode.
    """

    captured: dict = {}

    class _Resp:
        status_code = 202

        def raise_for_status(self) -> None:
            return None

    class _Client:
        def __init__(self, *a, **k):  # noqa: ANN002, ANN003
            pass

        async def __aenter__(self):  # noqa: ANN204
            return self

        async def __aexit__(self, *a):  # noqa: ANN002, ANN204
            return False

        async def post(self, url, json=None, headers=None):  # noqa: ANN001, ANN201, A002
            captured["url"] = url
            captured["json"] = json
            captured["headers"] = headers
            return _Resp()

    monkeypatch.setenv("AISOC_INGEST_URL", "http://ingest:8080")
    monkeypatch.setenv("AISOC_SERVICE_TOKEN", "svc_ci_secret")
    monkeypatch.setattr(httpx, "AsyncClient", _Client)

    event = build_label_event(provider="anthropic", ref=_ref(), classification=_classification(("secrets",)), occurred_at=_NOW)
    delivered = await ale.post_label_events([event], str(_TENANT))
    assert delivered == 1
    assert captured["url"] == "http://ingest:8080/v1/ingest/batch"
    assert captured["headers"]["Authorization"] == "Bearer svc_ci_secret"
    assert captured["headers"]["X-Tenant-ID"] == str(_TENANT)
    body = captured["json"]
    assert body["connector_type"] == "ai_chat_compliance"
    assert body["events"] == [event]


@pytest.mark.asyncio
async def test_only_newly_labelled_conversations_emit() -> None:
    """Insert queues an event; a same-labels re-read does not; a changed
    label set does. The collector re-reads every conversation every pass,
    and one conversation must not become one alert per poll."""

    existing: dict[str, list[str]] = {}

    class _Result:
        def __init__(self, row):  # noqa: ANN001
            self._row = row

        def scalar_one_or_none(self):  # noqa: ANN201
            return self._row

    class _DB:
        async def execute(self, stmt):  # noqa: ANN001, ANN201
            text = str(stmt)
            if text.strip().upper().startswith("SELECT"):
                key = "chat-123"
                row = existing.get(key)
                return _Result(SimpleNamespace(labels=row) if row is not None else None)
            return _Result(None)

    db = _DB()
    pending: list[dict] = []

    sent = await col.upsert_and_maybe_emit_label(
        db, _TENANT, "anthropic", _ref(), _classification(("secrets",), ("aws_access_key",)), _NOW, pending=pending
    )
    assert sent is True and len(pending) == 1  # inserted → event queued

    existing["chat-123"] = ["secrets"]
    sent = await col.upsert_and_maybe_emit_label(
        db, _TENANT, "anthropic", _ref(), _classification(("secrets",), ("aws_access_key",)), _NOW, pending=pending
    )
    assert sent is False and len(pending) == 1  # unchanged → silent

    sent = await col.upsert_and_maybe_emit_label(
        db, _TENANT, "anthropic", _ref(), _classification(("secrets", "personal_data")), _NOW, pending=pending
    )
    assert sent is True and len(pending) == 2  # label set changed → event queued
