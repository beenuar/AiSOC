"""UEBA must baseline non-human principals, not just people.

A service account or an AI agent runs continuously with standing credentials.
That is exactly the profile an attacker wants and exactly what nobody watches,
so these are the entities most in need of behavioural baselining rather than
least.

Only the HTTP scoring route constrained the value, to `^(user|device|ip)$`.
The constraint was also inconsistent with the rest of the service: the schema
column is a plain `String(32)` with no CHECK constraint, the Welford
statistics never inspect the type (it is an opaque partition key), and the
Kafka path already accepted any string — so an agent baseline could be created
by publishing to Kafka but not by calling the API.

The degenerate-variance handling added in v8.0 is what makes admitting them
safe, and its absence is why doing so earlier would have been actively
misleading. `compute_z_score` returns None rather than 0.0 when a feature has
no variance, and names the reason: a constant stream collapses the standard
deviation to zero, after which every subsequent value — however extreme — sits
zero deviations from the mean. Without that, every non-human principal would
have read as permanently normal.
"""

from __future__ import annotations

import uuid

import pytest
from app.api.routes import ENTITY_TYPES, ScoreEventRequest
from pydantic import ValidationError


def _payload(entity_type: str) -> dict:
    return {
        "tenant_id": str(uuid.uuid4()),
        "entity_type": entity_type,
        "entity_id": "svc-nightly-backup",
        "event_type": "authentication",
        "features": {"hour_of_day": 3.0},
    }


# ── the regression ────────────────────────────────────────────────────────


@pytest.mark.parametrize("entity_type", ["service_account", "ai_agent", "mcp_server"])
def test_non_human_principals_are_accepted(entity_type: str):
    assert ScoreEventRequest(**_payload(entity_type)).entity_type == entity_type


@pytest.mark.parametrize("entity_type", ["user", "device", "ip"])
def test_the_original_types_still_work(entity_type: str):
    assert ScoreEventRequest(**_payload(entity_type)).entity_type == entity_type


def test_an_unknown_entity_type_is_still_refused():
    """The list widened; it did not become a free-text field.

    An unconstrained type would let a typo create a parallel baseline that
    silently accumulates nothing useful, which is worse than a 422.
    """
    with pytest.raises(ValidationError):
        ScoreEventRequest(**_payload("kitchen_sink"))


def test_the_pattern_is_derived_from_the_list():
    """So adding a kind to ENTITY_TYPES cannot forget to update the regex."""
    for entity_type in ENTITY_TYPES:
        assert ScoreEventRequest(**_payload(entity_type)).entity_type == entity_type


# ── the statistics must actually hold up for these entities ───────────────


def test_a_constant_stream_does_not_read_as_normal():
    """The property that makes non-human baselining meaningful at all.

    A service account authenticating at 03:00 every night has zero variance on
    `hour_of_day`. Returning 0.0 there would mean no observation could ever be
    anomalous; None means "unknown", which the caller excludes.
    """
    from app.services.baseline import compute_z_score

    # Enough samples to clear the minimum, but no variance at all.
    degenerate = {"hour_of_day": {"mean": 3.0, "std": 0.0, "count": 500}}
    assert compute_z_score(degenerate, "hour_of_day", 3.0) is None
    # And a wildly different value against the same degenerate baseline is
    # still unknown rather than confidently zero.
    assert compute_z_score(degenerate, "hour_of_day", 17.0) is None


def test_a_real_deviation_is_still_scored():
    from app.services.baseline import compute_z_score

    stats = {"hour_of_day": {"mean": 3.0, "std": 1.0, "count": 500}}
    score = compute_z_score(stats, "hour_of_day", 17.0)
    assert score is not None
    assert score > 3.0


# ── AI runtime events build ai_agent baselines ────────────────────────────
#
# The entity type was accepted, and nothing produced it: an AI runtime event
# from the SDK carries the agent at `actor.process.name`, which no identity
# field matched, so it was dropped as "no entity", and one from the OTLP span
# path was keyed on its host. Either way no agent ever got a baseline.


def _sdk_envelope() -> dict:
    """The OCSF document ingest builds from an SDK event with ai-runtime.yaml."""
    return {
        "tenant_id": "00000000-0000-0000-0000-0000000000a1",
        "ocsf_event": {
            "class_uid": 6003,
            "time": "2026-12-21T03:14:00Z",
            "severity_id": 1,
            "actor": {"process": {"name": "billing-agent"}, "user": {"name": "alice@example.com"}},
            "activity_name": "read_file",
            "status_detail": "error",
            "duration": 250,
            "finding": {"evidence": {"prompt_tokens": 812, "completion_tokens": 64}},
            "src_endpoint": {"hostname": "agent-host-7"},
            "metadata": {"product": {"name": "AI Runtime", "vendor_name": "AiSOC"}},
            "source_type": "ai-runtime",
        },
    }


def _otlp_envelope() -> dict:
    """The same activity from the OTLP GenAI span path, raw_data carried as a string."""
    import json

    raw = {
        "agent_id": "billing-agent",
        "tool_name": "read_file",
        "hostname": "agent-host-7",
        "on_behalf_of": "alice@example.com",
        "prompt_tokens": 812,
        "completion_tokens": 64,
        "latency_ms": 250,
        "outcome": "ok",
        "timestamp": "2026-12-21T03:14:00Z",
    }
    return {
        "tenant_id": "00000000-0000-0000-0000-0000000000a1",
        "ocsf_event": {"class_uid": 6003, "severity_id": 1, "raw_data": json.dumps(raw)},
    }


@pytest.mark.parametrize("envelope", [_sdk_envelope, _otlp_envelope], ids=["sdk", "otlp"])
def test_ai_runtime_activity_is_scored_against_the_agent(envelope):
    from app.services.feature_extraction import extract

    event = extract(envelope())
    assert event is not None
    assert (event.entity_type, event.entity_id) == ("ai_agent", "billing-agent")
    assert event.features["prompt_tokens"] == 812.0
    assert event.features["completion_tokens"] == 64.0
    assert "hour_of_day" in event.features


def test_the_sdk_shape_reads_its_failure_outcome():
    from app.services.feature_extraction import extract

    event = extract(_sdk_envelope())
    assert event is not None and event.features["is_failure"] == 1.0


def test_an_ordinary_process_event_is_not_mistaken_for_an_agent():
    from app.services.feature_extraction import extract

    envelope = {
        "tenant_id": "00000000-0000-0000-0000-0000000000a1",
        "ocsf_event": {
            "class_uid": 1007,
            "time": "2026-12-21T03:14:00Z",
            "severity_id": 2,
            "actor": {"process": {"name": "powershell.exe"}},
            "user": "bob",
        },
    }
    event = extract(envelope)
    assert event is not None and event.entity_type == "user"


# ── agents acting inside SaaS and cloud audit logs ─────────────────────────


def _saas_envelope(kind: str, *, actor_id: str = "copilot-mail-agent", outcome: str = "failure") -> dict:
    """An audit event as ingest emits it: the vendor payload in `raw_data`, and
    the normalized `activity` block beside it saying who acted and for whom."""
    import json

    raw = {"user": "alice@example.com", "operation": "MailItemsAccessed", "time": "2026-12-21T03:14:00Z"}
    return {
        "tenant_id": "00000000-0000-0000-0000-0000000000a1",
        "ocsf_event": {
            "class_uid": 6003,
            "time": "2026-12-21T03:14:00Z",
            "severity_id": 1,
            "raw_data": json.dumps(raw),
            "activity": {
                "actor": {"kind": kind, "kind_source": "AppAccessContext.ClientAppId", "id": actor_id, "on_behalf_of": "alice@example.com"},
                "action": "mail.read",
                "outcome": outcome,
            },
        },
    }


def test_an_agent_acting_for_a_person_is_scored_as_the_agent_not_the_person():
    """The vendor payload names the mailbox owner. Scoring this against her
    would teach her baseline a machine's habits and give the agent none."""
    from app.services.feature_extraction import extract

    event = extract(_saas_envelope("ai_agent"))
    assert event is not None
    assert (event.entity_type, event.entity_id) == ("ai_agent", "copilot-mail-agent")
    assert event.features["is_failure"] == 1.0, "the normalized outcome is read when the vendor payload has none"
    assert event.features["hour_of_day"] == 3.0


@pytest.mark.parametrize("kind", ["human", "unknown", ""])
def test_a_person_or_an_unknown_actor_is_still_scored_as_the_person(kind: str):
    from app.services.feature_extraction import extract

    event = extract(_saas_envelope(kind))
    assert event is not None
    assert (event.entity_type, event.entity_id) == ("user", "alice@example.com")


def test_an_agent_with_no_identity_is_not_invented_one():
    from app.services.feature_extraction import extract

    event = extract(_saas_envelope("ai_agent", actor_id=""))
    assert event is not None
    assert event.entity_type == "user", "with no agent id there is nothing stable to baseline; fall back"
