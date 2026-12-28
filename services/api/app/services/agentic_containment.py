"""Containment for AI attack agents: who opted in, to what, and what stands it down.

An agent moves from one stage to the next in minutes, so a response that waits
for a person to read the alert arrives after it has left. This module is the
one place that decides whether AiSOC may answer an agentic alert at that speed,
and it decides from three things a tenant controls:

* **the scenario policy** (``agentic_containment_policies``). Each kind of
  agentic intrusion is a scenario with a fixed set of actions it may take. A
  tenant turns a scenario ``off`` (the default, with no row at all),
  ``preview`` (the containment playbook runs as a dry run and its plan is
  attached to the alert) or ``live``, and picks which of the allowed actions
  to use. A credential burst can revoke sessions; it cannot isolate a host,
  however the row is written, because the actions are checked against the
  catalogue below on every read as well as every write.
* **authorised tests** (``authorised_tests``). A purple-team run looks like
  the intrusion it rehearses. A registered test names its source networks,
  its targets and its window, and the scope is signed when it is registered.
  An alert from inside a test whose signature still verifies is not
  contained, and the decision says which test stood it down. A row edited
  after it was signed no longer verifies and stands nothing down.
* **the approval** each live action waits on, with how long it waits and when
  it is put in front of the tenant's admins if nobody has answered.

``decide()`` is what the agents service asks before running the shipped
``agentic-intrusion-containment-v1`` playbook. It never says ``live`` for a
scenario the tenant did not set to ``live``.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import ipaddress
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings

#: What the containment playbook can do, by the step it runs.
ACTIONS: dict[str, str] = {
    "block_ip": "Block the source address at the firewall",
    "isolate_host": "Isolate the host from the network",
    "revoke_session": "Revoke the identity's active sessions",
    "disable_user": "Disable the identity",
}

MODES = ("off", "preview", "live")


@dataclass(frozen=True)
class Scenario:
    key: str
    label: str
    rules: tuple[str, ...]
    #: Every action this scenario may take. A policy picks a subset.
    allowed: tuple[str, ...]
    #: What a tenant gets when it turns the scenario on without choosing.
    default_actions: tuple[str, ...]
    why: str


#: Keyed by the detection that names the intrusion. The rule ids are the ones
#: fusion's agentic detections emit; ``tests/test_agentic_containment_live.py``
#: holds them equal to `app.services.agentic_actors.BEHAVIOURS` and to the
#: tempo rule, so a renamed rule cannot leave a scenario matching nothing.
SCENARIOS: dict[str, Scenario] = {
    s.key: s
    for s in (
        Scenario(
            key="tempo_intrusion",
            label="An AI agent's tempo against your services",
            rules=("agentic-tempo",),
            allowed=("block_ip",),
            default_actions=("block_ip",),
            why="Requests at machine tempo with think cycles between them. The source is all there is to act on.",
        ),
        Scenario(
            key="web_shell_chain",
            label="Web shell upgrade chain",
            rules=("agentic-web-shell-chain", "det-endpoint-297"),
            allowed=("isolate_host", "block_ip"),
            default_actions=("isolate_host", "block_ip"),
            why="A web server wrote a script, ran a shell and fetched tooling. The host is the foothold.",
        ),
        Scenario(
            key="credential_burst",
            label="Credentials and privileges changed in a burst",
            rules=("weak-signal-credential-and-privilege",),
            allowed=("revoke_session", "disable_user"),
            default_actions=("revoke_session",),
            why="One identity minted credentials and granted privileges within the hour. The identity is what is being used.",
        ),
        Scenario(
            key="callback_rotation",
            label="Rotating webhook and callback endpoints",
            rules=("agentic-callback-rotation",),
            allowed=("block_ip", "isolate_host"),
            default_actions=("block_ip",),
            why=(
                "One source reached three or more capture endpoints in fifteen minutes: data leaving, or a blind injection being confirmed."
            ),
        ),
        Scenario(
            key="model_api_from_host",
            label="First model API call from a host",
            rules=("agentic-llm-egress-first",),
            allowed=("isolate_host",),
            default_actions=("isolate_host",),
            why="A host that never called a model provider now does. An agent planted on it is calling home for its next step.",
        ),
        Scenario(
            key="decoy_credential_used",
            label="A decoy's credentials or hostname used",
            rules=("agentic-decoy-marker-used",),
            allowed=("block_ip", "isolate_host"),
            default_actions=("block_ip",),
            why="Something read a decoy and is acting on what it found. Nobody legitimate holds those values.",
        ),
    )
}

_RULE_TO_SCENARIO = {rule: s.key for s in SCENARIOS.values() for rule in s.rules}


def scenario_for(rule_id: str | None) -> Scenario | None:
    if not rule_id:
        return None
    key = _RULE_TO_SCENARIO.get(str(rule_id))
    return SCENARIOS.get(key) if key else None


class PolicyError(ValueError):
    """A policy that cannot be stored as written."""


def clean_actions(scenario: Scenario, actions: list[str] | tuple[str, ...]) -> list[str]:
    """The actions as stored: deduplicated, in catalogue order, inside the scenario."""
    wanted = [a.strip() for a in actions]
    outside = sorted({a for a in wanted if a not in scenario.allowed})
    if outside:
        raise PolicyError(f"{scenario.key} may only take {', '.join(scenario.allowed)}; not {', '.join(outside)}")
    return [a for a in scenario.allowed if a in wanted]


_POLICIES_SQL = text("""
    SELECT scenario, mode, actions, require_approval, approval_minutes, escalate_after_minutes,
           version, updated_by::text AS updated_by, updated_at
      FROM agentic_containment_policies
     WHERE tenant_id = CAST(:t AS uuid)
""")

_POLICY_SQL = text("""
    SELECT scenario, mode, actions, require_approval, approval_minutes, escalate_after_minutes,
           version, updated_by::text AS updated_by, updated_at
      FROM agentic_containment_policies
     WHERE tenant_id = CAST(:t AS uuid) AND scenario = :s
""")

_UPSERT_SQL = text("""
    INSERT INTO agentic_containment_policies
        (tenant_id, scenario, mode, actions, require_approval, approval_minutes,
         escalate_after_minutes, updated_by)
    VALUES (CAST(:t AS uuid), :s, :mode, :actions, :approval, :minutes, :escalate, CAST(:by AS uuid))
    ON CONFLICT (tenant_id, scenario) DO UPDATE
       SET mode = EXCLUDED.mode,
           actions = EXCLUDED.actions,
           require_approval = EXCLUDED.require_approval,
           approval_minutes = EXCLUDED.approval_minutes,
           escalate_after_minutes = EXCLUDED.escalate_after_minutes,
           updated_by = EXCLUDED.updated_by,
           version = agentic_containment_policies.version + 1,
           updated_at = now()
     WHERE agentic_containment_policies.tenant_id = CAST(:t AS uuid)
    RETURNING scenario, mode, actions, require_approval, approval_minutes, escalate_after_minutes,
              version, updated_by::text AS updated_by, updated_at
""")


def _policy_view(scenario: Scenario, row: Any | None) -> dict[str, Any]:
    if row is None:
        return {
            "scenario": scenario.key,
            "label": scenario.label,
            "why": scenario.why,
            "allowed_actions": list(scenario.allowed),
            "mode": "off",
            "actions": list(scenario.default_actions),
            "require_approval": True,
            "approval_minutes": 15,
            "escalate_after_minutes": None,
            "version": 0,
            "updated_by": None,
            "updated_at": None,
            "configured": False,
        }
    data = dict(row._mapping) if hasattr(row, "_mapping") else dict(row)
    # Read back through the catalogue too: a row written before a scenario
    # narrowed still cannot act outside what the scenario allows today.
    actions = [a for a in scenario.allowed if a in (data.get("actions") or [])]
    updated_at = data.get("updated_at")
    return {
        "scenario": scenario.key,
        "label": scenario.label,
        "why": scenario.why,
        "allowed_actions": list(scenario.allowed),
        "mode": data["mode"],
        "actions": actions,
        "require_approval": bool(data["require_approval"]),
        "approval_minutes": int(data["approval_minutes"]),
        "escalate_after_minutes": data.get("escalate_after_minutes"),
        "version": int(data["version"]),
        "updated_by": data.get("updated_by"),
        "updated_at": updated_at.isoformat() if updated_at else None,
        "configured": True,
    }


async def list_policies(db: AsyncSession, tenant_id: str | uuid.UUID) -> dict[str, Any]:
    rows = (await db.execute(_POLICIES_SQL, {"t": str(tenant_id)})).all()
    by_key = {r._mapping["scenario"]: r for r in rows}
    return {
        "actions": ACTIONS,
        "scenarios": [_policy_view(s, by_key.get(s.key)) for s in SCENARIOS.values()],
    }


async def set_policy(
    db: AsyncSession,
    tenant_id: str | uuid.UUID,
    scenario_key: str,
    *,
    mode: str,
    actions: list[str] | None,
    require_approval: bool,
    approval_minutes: int,
    escalate_after_minutes: int | None,
    updated_by: str | uuid.UUID | None,
) -> dict[str, Any]:
    scenario = SCENARIOS.get(scenario_key)
    if scenario is None:
        raise PolicyError(f"no such scenario: {scenario_key}")
    if mode not in MODES:
        raise PolicyError(f"mode must be one of {', '.join(MODES)}")
    chosen = clean_actions(scenario, actions if actions is not None else list(scenario.default_actions))
    if mode != "off" and not chosen:
        raise PolicyError("a scenario that is on needs at least one action")
    if not 1 <= approval_minutes <= 1440:
        raise PolicyError("approval_minutes must be between 1 and 1440")
    if escalate_after_minutes is not None and not 1 <= escalate_after_minutes < approval_minutes:
        raise PolicyError("escalate_after_minutes must be at least 1 and less than approval_minutes")
    row = (
        await db.execute(
            _UPSERT_SQL,
            {
                "t": str(tenant_id),
                "s": scenario.key,
                "mode": mode,
                "actions": chosen,
                "approval": require_approval,
                "minutes": approval_minutes,
                "escalate": escalate_after_minutes,
                "by": str(updated_by) if updated_by else None,
            },
        )
    ).one()
    return _policy_view(scenario, row)


# ── Authorised tests ─────────────────────────────────────────────────────────

_SIGNING_CONTEXT = b"aisoc-authorised-test-scope-v1"


def _signing_key() -> bytes:
    # Derived rather than the secret itself, so a signature can never double
    # as anything else the secret signs.
    return hmac.new(settings.SECRET_KEY.encode(), _SIGNING_CONTEXT, hashlib.sha256).digest()


def _canonical_networks(networks: list[str]) -> list[str]:
    return sorted(str(ipaddress.ip_network(str(n).strip(), strict=False)) for n in networks)


def _instant(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sign_scope(
    *,
    tenant_id: str | uuid.UUID,
    test_id: str | uuid.UUID,
    name: str,
    tester: str,
    source_networks: list[str],
    target_patterns: list[str],
    starts_at: datetime,
    ends_at: datetime,
) -> str:
    """HMAC over everything that decides what the test stands down."""
    payload = json.dumps(
        {
            "tenant": str(tenant_id),
            "id": str(test_id),
            "name": name,
            "tester": tester,
            "networks": _canonical_networks(source_networks),
            "targets": sorted(p.strip().lower() for p in target_patterns),
            "starts": _instant(starts_at),
            "ends": _instant(ends_at),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hmac.new(_signing_key(), payload, hashlib.sha256).hexdigest()


def _verifies(tenant_id: str, row: dict[str, Any]) -> bool:
    expected = sign_scope(
        tenant_id=tenant_id,
        test_id=row["id"],
        name=row["name"],
        tester=row["tester"],
        source_networks=list(row["source_networks"]),
        target_patterns=list(row["target_patterns"]),
        starts_at=row["starts_at"],
        ends_at=row["ends_at"],
    )
    return hmac.compare_digest(expected, str(row.get("signature") or ""))


_TESTS_SQL = text("""
    SELECT id::text AS id, name, tester, source_networks::text[] AS source_networks, target_patterns,
           starts_at, ends_at, signature, created_by::text AS created_by, created_at,
           revoked_at, revoked_by::text AS revoked_by
      FROM authorised_tests
     WHERE tenant_id = CAST(:t AS uuid)
     ORDER BY starts_at DESC
     LIMIT 500
""")

_ACTIVE_TESTS_SQL = text("""
    SELECT id::text AS id, name, tester, source_networks::text[] AS source_networks, target_patterns,
           starts_at, ends_at, signature
      FROM authorised_tests
     WHERE tenant_id = CAST(:t AS uuid)
       AND revoked_at IS NULL
       AND starts_at <= :now AND ends_at > :now
""")

_INSERT_TEST_SQL = text("""
    INSERT INTO authorised_tests
        (id, tenant_id, name, tester, source_networks, target_patterns, starts_at, ends_at, signature, created_by)
    VALUES (CAST(:id AS uuid), CAST(:t AS uuid), :name, :tester, CAST(:networks AS cidr[]), :targets,
            :starts, :ends, :signature, CAST(:by AS uuid))
    RETURNING id::text AS id, name, tester, source_networks::text[] AS source_networks, target_patterns,
              starts_at, ends_at, signature, created_by::text AS created_by, created_at,
              revoked_at, revoked_by::text AS revoked_by
""")

_REVOKE_TEST_SQL = text("""
    UPDATE authorised_tests
       SET revoked_at = now(), revoked_by = CAST(:by AS uuid)
     WHERE id = CAST(:id AS uuid) AND tenant_id = CAST(:t AS uuid) AND revoked_at IS NULL
    RETURNING id::text AS id
""")

MAX_TEST_DAYS = 31


def _test_view(tenant_id: str, row: Any, *, now: datetime) -> dict[str, Any]:
    data = dict(row._mapping) if hasattr(row, "_mapping") else dict(row)
    verified = _verifies(tenant_id, data)
    if data.get("revoked_at"):
        state = "revoked"
    elif not verified:
        state = "signature_invalid"
    elif data["ends_at"] <= now:
        state = "ended"
    elif data["starts_at"] > now:
        state = "scheduled"
    else:
        state = "active"
    out = {k: v for k, v in data.items() if k != "signature"}
    for key in ("starts_at", "ends_at", "created_at", "revoked_at"):
        if out.get(key):
            out[key] = out[key].isoformat()
    out["state"] = state
    out["signature_verified"] = verified
    return out


async def list_tests(db: AsyncSession, tenant_id: str | uuid.UUID) -> list[dict[str, Any]]:
    now = datetime.now(UTC)
    rows = (await db.execute(_TESTS_SQL, {"t": str(tenant_id)})).all()
    return [_test_view(str(tenant_id), r, now=now) for r in rows]


async def register_test(
    db: AsyncSession,
    tenant_id: str | uuid.UUID,
    *,
    name: str,
    tester: str,
    source_networks: list[str],
    target_patterns: list[str],
    starts_at: datetime,
    ends_at: datetime,
    created_by: str | uuid.UUID | None,
) -> dict[str, Any]:
    if starts_at.tzinfo is None or ends_at.tzinfo is None:
        raise PolicyError("starts_at and ends_at need a timezone")
    if ends_at <= starts_at:
        raise PolicyError("ends_at must be after starts_at")
    if (ends_at - starts_at).total_seconds() > MAX_TEST_DAYS * 86400:
        raise PolicyError(f"a test is a window of at most {MAX_TEST_DAYS} days, not a standing exception")
    if ends_at <= datetime.now(UTC):
        raise PolicyError("this window has already ended")
    networks = _canonical_networks(source_networks)
    if not networks:
        raise PolicyError("name the networks the test runs from")
    if any(ipaddress.ip_network(n).prefixlen == 0 for n in networks):
        raise PolicyError("a test from every address stands down every response; name the tester's networks")
    targets = sorted({p.strip().lower() for p in target_patterns if p.strip()})
    if not targets:
        raise PolicyError("name the targets the test may touch")
    if any(p.strip("*?.") == "" for p in targets):
        raise PolicyError("a target pattern that matches everything is a blanket exception; name the targets")
    test_id = str(uuid.uuid4())
    signature = sign_scope(
        tenant_id=tenant_id,
        test_id=test_id,
        name=name,
        tester=tester,
        source_networks=networks,
        target_patterns=targets,
        starts_at=starts_at,
        ends_at=ends_at,
    )
    row = (
        await db.execute(
            _INSERT_TEST_SQL,
            {
                "id": test_id,
                "t": str(tenant_id),
                "name": name,
                "tester": tester,
                "networks": networks,
                "targets": targets,
                "starts": starts_at,
                "ends": ends_at,
                "signature": signature,
                "by": str(created_by) if created_by else None,
            },
        )
    ).one()
    return _test_view(str(tenant_id), row, now=datetime.now(UTC))


async def revoke_test(db: AsyncSession, tenant_id: str | uuid.UUID, test_id: str, *, revoked_by: str | uuid.UUID | None) -> bool:
    try:
        uuid.UUID(str(test_id))
    except ValueError:
        return False
    row = (
        await db.execute(
            _REVOKE_TEST_SQL,
            {"id": str(test_id), "t": str(tenant_id), "by": str(revoked_by) if revoked_by else None},
        )
    ).first()
    return row is not None


def _address(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def _targets(alert: dict[str, Any]) -> list[str]:
    out = []
    for key in ("hostname", "host", "dst_hostname", "domain", "dst_ip", "username", "user"):
        value = alert.get(key)
        if isinstance(value, str) and value.strip():
            out.append(value.strip().lower())
    return out


def covering_test(tenant_id: str, tests: list[dict[str, Any]], alert: dict[str, Any]) -> dict[str, Any] | None:
    """The active, verified test whose scope holds this alert, if any.

    All three must hold: the source inside the test's networks, something the
    alert names inside the test's targets, and a signature that verifies. An
    alert with no source address or no named target is not inside any test,
    because nothing shows it is.
    """
    source = _address(alert.get("src_ip"))
    if source is None:
        return None
    targets = _targets(alert)
    if not targets:
        return None
    for test in tests:
        networks = [ipaddress.ip_network(n, strict=False) for n in test["source_networks"]]
        if not any(source.version == n.version and source in n for n in networks):
            continue
        patterns = [str(p).lower() for p in test["target_patterns"]]
        if not any(fnmatch.fnmatchcase(t, p) for t in targets for p in patterns):
            continue
        if not _verifies(tenant_id, test):
            continue
        return {"id": test["id"], "name": test["name"], "tester": test["tester"], "ends_at": test["ends_at"].isoformat()}
    return None


async def decide(db: AsyncSession, tenant_id: str | uuid.UUID, alert: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
    """What containment may do about this alert, and why.

    Always answers. ``mode`` is ``off`` unless the tenant set the alert's
    scenario to ``preview`` or ``live`` and no authorised test covers it.
    """
    now = now or datetime.now(UTC)
    tenant = str(tenant_id)
    scenario = scenario_for(alert.get("rule_id"))
    base: dict[str, Any] = {
        "scenario": None,
        "mode": "off",
        "actions": [],
        "require_approval": True,
        "approval": None,
        "authorised_test": None,
        "reason": "",
    }
    if scenario is None:
        base["reason"] = "not an agentic intrusion scenario"
        return base
    base["scenario"] = scenario.key
    row = (await db.execute(_POLICY_SQL, {"t": tenant, "s": scenario.key})).first()
    policy = _policy_view(scenario, row)
    if policy["mode"] == "off":
        base["reason"] = f"{scenario.key} is off for this tenant; set it to preview or live to contain it"
        return base
    if not policy["actions"]:
        base["reason"] = f"{scenario.key} has no action this scenario allows"
        return base
    tests = [dict(r._mapping) for r in (await db.execute(_ACTIVE_TESTS_SQL, {"t": tenant, "now": now})).all()]
    covering = covering_test(tenant, tests, alert)
    if covering is not None:
        base["authorised_test"] = covering
        base["reason"] = f"inside authorised test {covering['name']!r} run by {covering['tester']}; not contained"
        return base
    base.update(
        {
            "mode": policy["mode"],
            "actions": policy["actions"],
            "require_approval": policy["require_approval"],
            "approval": {
                "expires_hours": round(policy["approval_minutes"] / 60.0, 4),
                "escalate_after_minutes": policy["escalate_after_minutes"],
            },
            "policy_version": policy["version"],
            "reason": f"{scenario.key} is {policy['mode']} for this tenant",
        }
    )
    return base


# ── Records and tempo: was containment faster than the agent? ────────────────

_RECORD_SQL = text("""
    INSERT INTO agentic_containment_records
        (tenant_id, alert_id, scenario, run_id, status, actions, contained, finished_at)
    VALUES (CAST(:t AS uuid), CAST(:alert AS uuid), :scenario, :run, :status, CAST(:actions AS jsonb), :contained, :finished)
    ON CONFLICT (tenant_id, run_id) DO UPDATE
       SET status = EXCLUDED.status,
           actions = EXCLUDED.actions,
           contained = EXCLUDED.contained,
           finished_at = EXCLUDED.finished_at
     WHERE agentic_containment_records.tenant_id = CAST(:t AS uuid)
    RETURNING id::text AS id
""")

_RECORDS_SQL = text("""
    SELECT r.id::text AS id, r.alert_id::text AS alert_id, r.scenario, r.run_id, r.status, r.actions,
           r.contained, r.finished_at, a.title, COALESCE(a.event_time, a.created_at) AS seen_at, a.chain_id
      FROM agentic_containment_records r
      LEFT JOIN alerts a ON a.id = r.alert_id AND a.tenant_id = r.tenant_id
     WHERE r.tenant_id = CAST(:t AS uuid)
       AND r.finished_at >= now() - make_interval(days => :days)
     ORDER BY r.finished_at DESC
     LIMIT 500
""")

_STAGES_SQL = text("""
    SELECT chain_id, chain_stage, min(COALESCE(event_time, created_at)) AS first_seen
      FROM alerts
     WHERE tenant_id = CAST(:t AS uuid)
       AND chain_id = ANY(:chains)
       AND chain_stage IS NOT NULL
     GROUP BY chain_id, chain_stage
""")

MAX_RECORD_ACTIONS = 16


def _clean_record_actions(actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if len(actions) > MAX_RECORD_ACTIONS:
        raise PolicyError(f"at most {MAX_RECORD_ACTIONS} actions per containment run")
    out = []
    for action in actions:
        capability = str(action.get("capability") or "")
        if capability not in ACTIONS:
            raise PolicyError(f"{capability!r} is not a containment action")
        out.append(
            {
                "capability": capability,
                "executed": action.get("executed") is True,
                "status": str(action.get("status") or "")[:40],
            }
        )
    return out


async def record_run(
    db: AsyncSession,
    tenant_id: str | uuid.UUID,
    *,
    alert_id: str,
    scenario: str,
    run_id: str,
    status: str,
    actions: list[dict[str, Any]],
    finished_at: datetime,
) -> str:
    """Store what one live containment run did. Idempotent on the run."""
    if scenario not in SCENARIOS:
        raise PolicyError(f"no such scenario: {scenario}")
    if status not in ("completed", "failed", "cancelled"):
        raise PolicyError("status must be completed, failed or cancelled")
    try:
        alert = str(uuid.UUID(str(alert_id)))
    except ValueError as exc:
        raise PolicyError("alert_id must be the alert's id") from exc
    if finished_at.tzinfo is None:
        raise PolicyError("finished_at needs a timezone")
    cleaned = _clean_record_actions(actions)
    row = (
        await db.execute(
            _RECORD_SQL,
            {
                "t": str(tenant_id),
                "alert": alert,
                "scenario": scenario,
                "run": run_id,
                "status": status,
                "actions": json.dumps(cleaned),
                "contained": any(a["executed"] for a in cleaned),
                "finished": finished_at,
            },
        )
    ).one()
    return str(row._mapping["id"])


def _median(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2


def stage_pace(first_seen_by_stage: list[datetime]) -> float | None:
    """The attacker's own pace: the median time between reaching one stage and the next.

    ``None`` for a story that reached fewer than two stages, because one
    stage has no pace to measure. Equal timestamps count, as a zero gap: an
    agent that lands two stages in the same second is that fast.
    """
    times = sorted(first_seen_by_stage)
    if len(times) < 2:
        return None
    return _median([(b - a).total_seconds() for a, b in zip(times, times[1:], strict=False)])


async def tempo(db: AsyncSession, tenant_id: str | uuid.UUID, *, days: int = 30) -> dict[str, Any]:
    """Each live containment run beside the attacker's pace, and how often containment was faster.

    Time to contain runs from when the activity behind the alert happened
    (its event time, else when the alert was created) to when the run's
    actions finished. The attacker's pace is the median gap between the
    stages its attack story reached. A run is **ahead** when it contained
    in less time than the attacker takes per stage, **behind** when it did
    not, and **not measured** when the story has fewer than two stages or
    the alert is gone. A run that touched nothing is **not contained**,
    whatever its timing.
    """
    tenant = str(tenant_id)
    rows = [dict(r._mapping) for r in (await db.execute(_RECORDS_SQL, {"t": tenant, "days": days})).all()]
    chains = sorted({r["chain_id"] for r in rows if r.get("chain_id")})
    stages: dict[str, list[datetime]] = {}
    if chains:
        for s in (await db.execute(_STAGES_SQL, {"t": tenant, "chains": chains})).all():
            m = s._mapping
            stages.setdefault(m["chain_id"], []).append(m["first_seen"])

    runs: list[dict[str, Any]] = []
    for r in rows:
        seen = r.get("seen_at")
        ttc = (r["finished_at"] - seen).total_seconds() if seen else None
        pace = stage_pace(stages.get(r.get("chain_id") or "", []))
        if not r["contained"]:
            verdict = "not_contained"
        elif ttc is None or pace is None:
            verdict = "not_measured"
        else:
            verdict = "ahead" if ttc < pace else "behind"
        runs.append(
            {
                "id": r["id"],
                "alert_id": r["alert_id"],
                "alert_title": r.get("title"),
                "scenario": r["scenario"],
                "run_id": r["run_id"],
                "status": r["status"],
                "actions": r["actions"],
                "contained": r["contained"],
                "finished_at": r["finished_at"].isoformat(),
                "time_to_contain_seconds": round(ttc, 1) if ttc is not None else None,
                "attacker_stage_seconds": round(pace, 1) if pace is not None else None,
                "verdict": verdict,
            }
        )

    def summary(subset: list[dict[str, Any]]) -> dict[str, Any]:
        contained = [r for r in subset if r["contained"]]
        timed = [r["time_to_contain_seconds"] for r in contained if r["time_to_contain_seconds"] is not None]
        measured = [r for r in contained if r["verdict"] in ("ahead", "behind")]
        ahead = sum(1 for r in measured if r["verdict"] == "ahead")
        median = _median(timed)
        return {
            "runs": len(subset),
            "contained": len(contained),
            "median_time_to_contain_seconds": round(median, 1) if median is not None else None,
            "measured": len(measured),
            "ahead": ahead,
            "ahead_rate": round(ahead / len(measured), 3) if measured else None,
        }

    return {
        "window_days": days,
        "totals": summary(runs),
        "scenarios": {
            key: summary([r for r in runs if r["scenario"] == key]) for key in SCENARIOS if any(r["scenario"] == key for r in runs)
        },
        "runs": runs,
    }
