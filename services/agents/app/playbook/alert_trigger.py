"""Start a playbook from a fused alert. Off by default, preview before live.

Parity plan 5.1: "`find_matching()` has no production caller today. Call it
from the fused-alert path behind a setting that ships off. A playbook first
runs in preview, with its plan and simulated steps shown on the alert, and
then goes live per tenant and per playbook."

Why three switches rather than one
-----------------------------------
A playbook that runs from an alert is the most consequential thing in this
product: it can isolate a host nobody asked it to. One global flag is not
enough granularity to turn that on safely, so there are three and **all**
must agree:

1. the deployment switch, off by default;
2. the tenant, which must have opted in;
3. the playbook itself, which must be marked live rather than preview.

A playbook that clears the first two still runs in **preview**: its plan
and its simulated steps attach to the alert so an analyst can read what it
would have done. Going live is a separate, per-playbook decision made
after reading that.

The ordering matters: preview is the default state, not a mode somebody
has to remember to use first.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx
import structlog

logger = structlog.get_logger()

#: Header the API reads to learn which tenant this service acts for —
#: ``X-Tenant-ID`` is a different header its auth does not read. These three
#: mirror ``app.tools.investigation``'s identically-named helpers on purpose
#: rather than importing them: that module's import chain pulls optional
#: dependencies (jsonschema via the tool registry) that the route-corpus
#: gates' minimal environment deliberately lacks, and the playbook layer
#: should not depend on the tools layer for three environment reads.
TENANT_HEADER = "X-AiSOC-Tenant-ID"


def _api_url() -> str:
    return os.getenv("AISOC_API_URL", "http://api:8000").rstrip("/")


def _service_token() -> str:
    specific = (os.getenv("AISOC_API_SERVICE_TOKEN") or "").strip()
    return specific or (os.getenv("AISOC_SERVICE_TOKEN") or "").strip()


#: The deployment switch. Off, because the alternative is a fresh install
#: that can take a containment action on its first alert.
ENABLED_ENV = "AISOC_ALERT_PLAYBOOKS_ENABLED"

#: Per-tenant and per-playbook opt-in to **live** execution. Everything
#: else runs in preview.
LIVE_PLAYBOOKS_ENV = "AISOC_ALERT_PLAYBOOKS_LIVE"


#: The trigger event name the shipped playbooks actually declare.
#:
#: All 11 alert-triggered playbooks in the corpus use `on: alert`. This
#: was `alert.created` for the length of one live QA run, which matched
#: **nothing** — the feature was wired, enabled, and dead, and the unit
#: tests passed because the fake store returned a playbook whatever event
#: it was handed. A test now asserts this constant against what the
#: corpus declares, so the two cannot drift apart again.
TRIGGER_EVENT = "alert"


def deployment_enabled() -> bool:
    return os.getenv(ENABLED_ENV, "").strip().lower() in ("1", "true", "yes")


def live_playbook_ids() -> set[str]:
    """Playbooks allowed to run live, as `tenant:playbook` or `playbook`.

    Read per call rather than cached, so turning one off takes effect on
    the next alert rather than on the next restart. A playbook that can
    take a containment action should be switchable off faster than a
    deploy.
    """
    raw = os.getenv(LIVE_PLAYBOOKS_ENV, "")
    return {part.strip() for part in raw.split(",") if part.strip()}


def is_live(*, tenant_id: str, playbook_id: str) -> bool:
    allowed = live_playbook_ids()
    return bool(allowed & {f"{tenant_id}:{playbook_id}", playbook_id})


@dataclass
class TriggerOutcome:
    """What the alert path did, and why. Attached to the alert."""

    considered: int = 0
    matched: list[str] = field(default_factory=list)
    previewed: list[dict[str, Any]] = field(default_factory=list)
    executed: list[dict[str, Any]] = field(default_factory=list)
    #: Containment playbooks that matched and did not run, each with the
    #: tenant's decision: the scenario is off, an authorised test covers the
    #: alert, or the policy could not be read.
    withheld: list[dict[str, Any]] = field(default_factory=list)
    skipped_reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "considered": self.considered,
            "matched": self.matched,
            "previewed": self.previewed,
            "executed": self.executed,
            "withheld": self.withheld,
            "skipped_reason": self.skipped_reason,
        }


def outcome_findings(outcome: TriggerOutcome) -> list[str]:
    """What the alert says about the playbooks its trigger considered.

    A containment playbook the tenant's policy held back is named with the
    reason (the scenario is off, an authorised test covers the alert, the
    policy could not be read), so an analyst reading the alert sees that
    containment was considered and why it did not run, rather than nothing.
    """
    findings: list[str] = []
    if outcome.matched:
        findings.append(
            f"Playbooks matched: {', '.join(outcome.matched)} ({len(outcome.executed)} ran, {len(outcome.previewed)} previewed)"
        )
    for held in outcome.withheld:
        findings.append(f"Containment not run ({held.get('playbook_id')}): {held.get('reason')}")
    return findings


#: A playbook carrying this tag answers to the tenant's agentic containment
#: policy (``/api/v1/agentic/containment``) instead of
#: ``AISOC_ALERT_PLAYBOOKS_LIVE``. The policy is per tenant and per scenario,
#: stored, audited and edited in the console; it is both the tenant's opt-in
#: and the playbook's live switch for these playbooks, and the deployment
#: switch above still has to be on.
CONTAINMENT_TAG = "agentic-containment"

#: The alert fields the API's decision reads.
_DECISION_FIELDS = ("rule_id", "src_ip", "hostname", "host", "dst_ip", "domain", "username", "user")


async def containment_decision(context: dict[str, Any]) -> dict[str, Any]:
    """Ask the API what containment may do about this alert.

    Fails closed: anything other than a decision the API returned is
    ``mode: off`` with the reason, so an unreachable API never turns into
    containment nobody chose, and the alert says why nothing ran.
    """
    tenant_id = str(context.get("tenant_id") or "")
    body = {k: str(context[k]) for k in _DECISION_FIELDS if context.get(k)}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                f"{_api_url()}/api/v1/agentic/containment/decide",
                headers={"Authorization": f"Bearer {_service_token()}", TENANT_HEADER: tenant_id},
                json=body,
            )
    except Exception as exc:  # noqa: BLE001 - every transport failure is the same closed answer
        return {"mode": "off", "reason": f"the containment policy could not be read ({type(exc).__name__}); nothing was contained"}
    if response.status_code >= 400:
        return {"mode": "off", "reason": f"the containment policy could not be read (HTTP {response.status_code}); nothing was contained"}
    decision = response.json()
    if not isinstance(decision, dict) or decision.get("mode") not in ("off", "preview", "live"):
        return {"mode": "off", "reason": "the containment policy answer was unreadable; nothing was contained"}
    return decision


def alert_context(state: Any) -> dict[str, Any]:
    """The trigger context a playbook's conditions read.

    Flat, because `find_matching` filters on `severity` and `tags` at the
    top level and a nested alert would match nothing while looking like it
    should.
    """
    raw = getattr(state, "raw_alert", None) or {}
    if not isinstance(raw, dict):
        raw = {}
    context: dict[str, Any] = {
        "tenant_id": str(getattr(state, "tenant_id", "") or ""),
        "alert_id": str(getattr(state, "incident_id", "") or ""),
        "severity": raw.get("severity") or getattr(state, "severity", None),
        "tags": raw.get("tags") or [],
        "rule_id": raw.get("rule_id") or getattr(state, "rule_id", None) or "",
        "title": raw.get("title") or "",
        "verdict": getattr(state, "verdict", None),
        "confidence": getattr(state, "confidence", None),
    }
    for key in ("host", "hostname", "username", "user", "src_ip", "dst_ip", "domain", "file_hash"):
        value = raw.get(key)
        if value:
            context.setdefault(key, value)
    return context


def alert_context_from_row(row: dict[str, Any], *, tenant_id: str) -> dict[str, Any]:
    """The same flat trigger context, built from the API's alert row.

    ``alert_context()`` reads a fusion state at trigger time; the preview
    route (depth 5.6) reads ``GET /api/v1/alerts/{id}``. The two must
    produce the same context for the same alert — a draft previewed against
    different fields than the live trigger reads is a rehearsal of a
    different play — and ``test_playbook_preview.py`` pins the equivalence
    field for field.

    The row may know entity fields the event payload lacks
    (``affected_hosts`` / ``affected_users`` are fusion's rollups), so those
    fill gaps via ``setdefault`` and never override what the raw event says.
    """

    raw = row.get("raw_event") or {}
    if not isinstance(raw, dict):
        raw = {}
    context: dict[str, Any] = {
        "tenant_id": tenant_id,
        "alert_id": str(row.get("id") or ""),
        "severity": raw.get("severity") or row.get("severity"),
        "tags": raw.get("tags") or [],
        "rule_id": raw.get("rule_id") or row.get("rule_id") or "",
        "title": raw.get("title") or "",
        "verdict": row.get("disposition"),
        "confidence": row.get("confidence"),
    }
    for key in ("host", "hostname", "username", "user", "src_ip", "dst_ip", "domain", "file_hash"):
        value = raw.get(key)
        if value:
            context.setdefault(key, value)
    hosts = row.get("affected_hosts") or []
    if hosts and isinstance(hosts, list):
        context.setdefault("hostname", hosts[0])
    users = row.get("affected_users") or []
    if users and isinstance(users, list):
        context.setdefault("username", users[0])
    return context


class AlertLookupError(Exception):
    """The preview's alert fetch did not produce a row.

    Carries the status the route should answer: the API's own 404 passes
    through unchanged (its tenant scoping already makes unknown and foreign
    byte-identical), and anything else — network failure, 5xx — becomes a
    502 whose wording says *lookup failure*, because an empty preview
    presented as a result would be evidence of absence the caller never
    had.
    """

    def __init__(self, *, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


async def fetch_alert_row(tenant_id: str, alert_id: str) -> dict[str, Any]:
    """Fetch one alert from the API service under the caller's tenant.

    ``alert_id`` is caller-supplied and lands in a URL path, so it is
    validated as the UUID it must be before it touches the request — a
    path-shaped value (``../``, an absolute URL) must die here, not be
    normalised somewhere downstream. The canonical form is what is sent.
    """

    try:
        canonical_id = str(uuid.UUID(str(alert_id)))
    except (ValueError, AttributeError, TypeError) as exc:
        raise AlertLookupError(status_code=404, detail="Alert not found") from exc
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                f"{_api_url()}/api/v1/alerts/{canonical_id}",
                headers={
                    "Authorization": f"Bearer {_service_token()}",
                    TENANT_HEADER: tenant_id,
                },
            )
    except Exception as exc:  # noqa: BLE001 — every transport failure maps to one honest 502
        raise AlertLookupError(
            status_code=502,
            detail=(
                f"Could not reach the API service to load the alert "
                f"({type(exc).__name__}). This is a lookup failure, not an "
                f"absence of evidence — the preview was not run."
            ),
        ) from exc
    if response.status_code == 404:
        raise AlertLookupError(status_code=404, detail="Alert not found")
    if response.status_code >= 400:
        raise AlertLookupError(
            status_code=502,
            detail=(
                f"The API service answered {response.status_code} loading the "
                f"alert. This is a lookup failure, not an absence of evidence — "
                f"the preview was not run."
            ),
        )
    body = response.json()
    return body if isinstance(body, dict) else {}


async def run_for_alert(state: Any) -> TriggerOutcome:
    """Match and run playbooks for one fused alert.

    Never raises. A playbook failure must not lose the triage result it
    was attached to, so every error is captured into the outcome and the
    alert still carries its verdict.
    """
    outcome = TriggerOutcome()

    if not deployment_enabled():
        outcome.skipped_reason = f"alert-triggered playbooks are off; set {ENABLED_ENV}=1 to enable them"
        return outcome

    context = alert_context(state)
    tenant_id = context["tenant_id"]
    if not tenant_id:
        outcome.skipped_reason = "the alert carries no tenant, so no playbook can be scoped to it"
        return outcome

    try:
        from app.playbook.engine import PlaybookEngine
        from app.playbook.store import PlaybookStore

        store = PlaybookStore.default()
        # Scoped to the alert's own tenant: the store holds every tenant's
        # playbooks plus the shipped library, so an unscoped match let one
        # tenant's alert fire another tenant's automation.
        matches: list[Any] = list(store.find_matching(TRIGGER_EVENT, context, tenant_id=str(tenant_id)))
    except Exception as exc:  # noqa: BLE001
        logger.warning("alert_playbooks.match_failed", error=str(exc))
        outcome.skipped_reason = f"could not match playbooks: {exc}"
        return outcome

    outcome.considered = len(matches)
    engine = PlaybookEngine()

    decision: dict[str, Any] | None = None
    for playbook in matches:
        outcome.matched.append(playbook.id)
        run_context = context
        if CONTAINMENT_TAG in (getattr(playbook, "tags", None) or []):
            if decision is None:
                decision = await containment_decision(context)
            if decision.get("mode") not in ("preview", "live"):
                outcome.withheld.append(
                    {
                        "playbook_id": playbook.id,
                        "playbook_name": playbook.name,
                        "reason": decision.get("reason") or "containment is off for this alert",
                        "containment": decision,
                    }
                )
                continue
            live = decision["mode"] == "live"
            run_context = {**context, "containment": decision}
        else:
            live = is_live(tenant_id=tenant_id, playbook_id=playbook.id)
        try:
            run = await engine.run(playbook, run_context, dry_run=not live)
        except Exception as exc:  # noqa: BLE001
            logger.warning("alert_playbooks.run_failed", playbook_id=playbook.id, error=str(exc))
            outcome.previewed.append({"playbook_id": playbook.id, "error": str(exc)})
            continue

        record = {
            "playbook_id": playbook.id,
            "playbook_name": playbook.name,
            "run_id": run.run_id,
            "status": getattr(run.status, "value", str(run.status)),
            "steps": [
                {
                    "step_id": r.get("step_id"),
                    "name": r.get("name"),
                    "status": getattr(r.get("status"), "value", str(r.get("status"))),
                }
                for r in run.step_results
            ],
        }
        if live:
            if run_context is not context:
                record["containment"] = run_context["containment"]
            outcome.executed.append(record)
            logger.info(
                "alert_playbooks.ran_live",
                playbook_id=playbook.id,
                run_id=run.run_id,
                status=record["status"],
            )
        else:
            # The reason is on the record, so an analyst reading the alert
            # sees why it previewed rather than wondering whether it
            # failed.
            record["preview"] = True
            if run_context is not context:
                record["reason"] = "preview only: the tenant set this containment scenario to preview"
                record["containment"] = run_context["containment"]
            else:
                record["reason"] = f"preview only: add {tenant_id}:{playbook.id} to {LIVE_PLAYBOOKS_ENV} to let this playbook act"
            outcome.previewed.append(record)

    return outcome
