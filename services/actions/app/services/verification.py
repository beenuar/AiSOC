"""Post-action verification (Phase B3).

A real SOC doesn't trust "the API returned 200" as proof an action took effect —
it re-queries the vendor. This module adds that read-back step. After an action
executes (and especially when the autonomy decision set
``requires_verification``), :class:`PostActionVerifier.verify` re-queries the
vendor to confirm the effect is actually present and returns a
:class:`VerificationOutcome`:

* ``VERIFIED``   — a real confirming query ran and the effect is present.
* ``FAILED``     — a real query ran and the effect is **absent** (the action
                   silently didn't take, or was undone) — a genuine alarm.
* ``UNVERIFIED`` — no read-back probe exists for this action/vendor yet, so we
                   say so honestly rather than claim success we can't prove.

Verifiers are pluggable async callables keyed by :class:`ActionType`; a probe
receives ``(target, params)`` and returns ``True`` (present) / ``False``
(absent) / ``None`` (couldn't determine). Builtin probes use the same vendor
clients as the forward actions and skip cleanly (→ ``UNVERIFIED``) when
credentials are absent. This keeps the honest default: we never fabricate a
``VERIFIED`` we didn't earn with a real query.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

import structlog

from app.clients.factories import _entra_client, _gmail_client, _m365_mail_client, _mde_client, _okta_client, _velociraptor_client
from app.clients.fileshare_clients import (
    BoxShareClient,
    DropboxShareClient,
    GoogleDriveShareClient,
    GraphDriveClient,
)
from app.clients.gmail_client import GmailClient
from app.clients.m365_mail_client import RECOVERABLE_ITEMS
from app.core.config import get_settings
from app.executors.endpoint import AV_SCAN_ACTION, INVESTIGATION_PACKAGE_ACTION, _cs_client
from app.executors.siem import _ack_vendor, _elastic_client, _normalized_spl, _qradar_client, _splunk_client
from app.models.action import ActionType
from app.services.disposition_writeback import WritebackAction, plan_writeback

logger = structlog.get_logger()


class VerificationOutcome(str, Enum):
    VERIFIED = "verified"
    FAILED = "failed"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class VerificationResult:
    outcome: VerificationOutcome
    action_type: ActionType
    target: str
    reason: str
    vendor: str | None = None


# A probe returns True (effect present), False (absent), or None (indeterminate).
Probe = Callable[[str, dict[str, Any]], Awaitable[bool | None]]


#: CrowdStrike device states that mean containment is actually in force.
#: ``containment_pending`` is deliberately excluded: the request was accepted
#: but the host is not contained yet, which is precisely the "the API returned
#: 200" condition this module exists to distinguish from a real effect.
_CONTAINED_STATES = {"contained"}


async def _probe_isolate(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm host isolation by reading the EDR's containment state.

    This previously returned ``bool(device_id)`` — i.e. "does this hostname
    resolve to a device". That is true of every host in the fleet, contained or
    not, so it would have certified an uncontained host as VERIFIED. Now it
    reads the device's actual ``status``.

    Absent CrowdStrike credentials we return None → UNVERIFIED (honest).
    """
    cs = _cs_client(params)
    if cs is None:
        return None
    device_id = await cs.get_device_id(target)
    if not device_id:
        # The host cannot be found at all, so containment cannot be confirmed.
        # Indeterminate rather than FAILED: a renamed or decommissioned host is
        # not the same fact as "containment did not take".
        return None
    status = await cs.get_containment_status(device_id)
    if status is None:
        return None
    return status.lower() in _CONTAINED_STATES


async def _probe_kill_process(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm a process is gone by reading the host's process table.

    ``kill_process`` is one of three disruptive endpoint verbs whose success
    was inferred from RTR accepting the command. RTR accepting a ``kill`` and
    the process being dead are different facts: the agent may be offline, the
    PID may have been recycled, the process may be protected.

    Only the CrowdStrike arm is readable. The SentinelOne arm targets
    binaries by hash through the management plane and exposes no process
    listing, so it answers indeterminate — the same shape as
    :func:`_probe_block_ip`, where only AWS security groups can be re-read.

    A PID is required. Without one there is no question to ask, and guessing
    from ``process_name`` would confirm the wrong thing on a host running two
    copies of it.
    """
    cs = _cs_client(params)
    if cs is None:
        return None
    pid = params.get("pid")
    if pid is None:
        return None
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return None

    device_id = await cs.get_device_id(target)
    if not device_id:
        return None
    running = await cs.is_process_running(device_id, pid_int)
    return None if running is None else not running


async def _probe_quarantine_file(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm a quarantined file is actually gone from the host.

    ``QuarantineFileExecutor`` issues an RTR ``rm``, so the effect to confirm
    is the file's absence at that path. Reading it back is the difference
    between "RTR accepted a delete" and "the binary is no longer there to be
    run again".

    SentinelOne's arm is a different action — it fetches the file into the
    forensics vault rather than removing it — so its absence is not the
    effect and this reports indeterminate rather than probing for the wrong
    thing.
    """
    cs = _cs_client(params)
    if cs is None:
        return None
    file_path = params.get("file_path")
    if not isinstance(file_path, str) or not file_path.strip():
        return None

    device_id = await cs.get_device_id(target)
    if not device_id:
        return None
    still_there = await cs.path_exists(device_id, file_path)
    return None if still_there is None else not still_there


async def _probe_block_ip(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm an IP block by re-reading the enforcing rule set.

    Only AWS security groups are readable today; every other vendor arm of
    ``BlockIPExecutor`` has no read-back, so this reports indeterminate rather
    than inventing a confirmation.
    """
    from app.executors.network import read_back_blocked_ip  # noqa: PLC0415

    return await read_back_blocked_ip(target, params)


#: Okta lifecycle states that mean sign-in is actually blocked. ACTIVE,
#: PROVISIONED and RECOVERY all permit sign-in and must not count.
_OKTA_BLOCKED_STATES = {"SUSPENDED", "DEPROVISIONED", "LOCKED_OUT"}


async def _probe_disable_user(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm an account is actually blocked by re-reading the directory.

    Both vendors return success on an accepted request, which says nothing
    about whether sign-in is blocked — and for Entra, directory replication
    means the two genuinely differ for a short window. That window is exactly
    what a responder needs told rather than guessed at.

    Vendor is chosen by which credentials are present, in the same order the
    executor uses. Absent both, this is indeterminate rather than a failure:
    "we cannot check" and "the disable did not take" are different facts and
    the dispatcher treats them differently.
    """
    okta = _okta_client(params)
    if okta is not None:
        status = await okta.get_user_status(target)
        if status is None:
            return None
        return status.upper() in _OKTA_BLOCKED_STATES

    entra = _entra_client(params)
    if entra is not None:
        enabled = await entra.get_user_enabled(target)
        if enabled is None:
            return None
        return not enabled

    return None


async def _probe_enable_user(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm an account is usable again. The inverse of the above.

    Worth verifying in its own right: a rollback that silently fails leaves
    someone locked out after the incident is closed, and nobody is watching
    for that.
    """
    blocked = await _probe_disable_user(target, params)
    return None if blocked is None else not blocked


#: MDE machine-action states. Only one means the work finished; three mean it
#: definitively did not; the rest mean it is still going.
_MDE_ACTION_SUCCEEDED = "succeeded"
_MDE_ACTION_TERMINAL_FAILURES = {"failed", "timeout", "cancelled"}


async def _probe_capture_forensics(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm a forensic package actually exists and can be fetched.

    This is the verb where "the API returned 200" is furthest from the truth.
    Collection is asynchronous: MDE queues a machine action, replies
    immediately with ``Pending``, and the package appears minutes later or
    never. An executor reporting that as success tells an analyst the evidence
    is preserved at exactly the moment they stop looking for it.

    So VERIFIED requires two things, not one: the machine action reached
    ``Succeeded`` *and* Defender will hand over a download URI for it. A
    collection that claims to have finished and has nothing to download is a
    failure, not a success — reading only the status would certify it.

    Three outcomes, all of them real:

    * ``Succeeded`` with a package URI → True.
    * ``Failed`` / ``TimeOut`` / ``Cancelled`` → False. A genuine alarm: the
      responder believes they hold evidence and they do not.
    * ``Pending`` / ``InProgress`` → None. Not finished is not the same fact
      as not happening, and the immediate post-dispatch probe will almost
      always land here.

    Which action it reads
    ---------------------
    ``mde_action_id`` in params is used when present and is exact — the
    executor returns it, so a later re-verification can name the acquisition
    it means. Without one the probe falls back to the newest
    ``CollectInvestigationPackage`` action against that machine, which is this
    one unless a second collection was started on the same host in the same
    window. That ambiguity is narrow but real, so the action id is not
    swallowed: it is logged, and a caller who needs certainty passes it in.
    """
    velo = _velociraptor_client(params)
    if velo is not None:
        return await _probe_velociraptor_collection(velo, params)

    mde = _mde_client(params)
    if mde is None:
        return None

    action_id = params.get("mde_action_id")
    if not action_id:
        machine = await mde.find_machine(target)
        if not machine or not machine.get("id"):
            # The host cannot be resolved, so nothing can be read back. Not a
            # failed acquisition — a host we cannot look at.
            return None
        actions = await mde.list_machine_actions(str(machine["id"]), INVESTIGATION_PACKAGE_ACTION, limit=5)
        if not actions:
            return None
        action_id = actions[0].get("id")
        if not action_id:
            return None

    action = await mde.get_machine_action(str(action_id))
    if not action:
        return None

    status = str(action.get("status") or "").lower()
    logger.info("verification.capture_forensics.read", target=target, mde_action_id=str(action_id), mde_status=status)

    if status in _MDE_ACTION_TERMINAL_FAILURES:
        return False
    if status != _MDE_ACTION_SUCCEEDED:
        return None

    # Succeeded. Now the part that makes this a check rather than a restatement
    # of the vendor's own optimism: ask for the artefact.
    return bool(await mde.get_investigation_package_uri(str(action_id)))


async def _probe_velociraptor_collection(velo: Any, params: dict[str, Any]) -> bool | None:
    """The Velociraptor half of the rule above: finished, and with something in it.

    ``FINISHED`` with no rows and no uploads is a collection that ran and
    preserved nothing, which is a failure for an evidence verb. ``ERROR`` is a
    failure. Every other state (scheduled, waiting for the client, running,
    client unresponsive) is not finished, which is not the same fact as not
    happening. Without the flow id there is nothing exact to read, and this
    probe does not guess at "the newest flow on that client".
    """
    client_id = str(params.get("velociraptor_client_id") or "")
    flow_id = str(params.get("velociraptor_flow_id") or "")
    if not (client_id and flow_id):
        return None
    flow = await velo.flow(client_id, flow_id)
    logger.info("verification.capture_forensics.velociraptor", client_id=client_id, flow_id=flow_id, state=flow.state)
    if flow.failed:
        return False
    if not flow.finished:
        return None
    return bool(flow.total_collected_rows or flow.total_uploaded_files)


async def _probe_run_av_scan(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm an AV scan actually ran, not merely that one was requested.

    Defender queues a machine action and replies ``Pending`` immediately, so
    the executor's own response is the clearest possible case of "the API
    accepted the request" standing in for an effect. This reads the action's
    terminal state instead, on the same three outcomes as
    :func:`_probe_capture_forensics`:

    * ``Succeeded`` → True.
    * ``Failed`` / ``TimeOut`` / ``Cancelled`` → False, a real alarm: the
      responder believes the host was swept and it was not.
    * ``Pending`` / ``InProgress`` → None. A full scan takes minutes, so the
      immediate post-dispatch probe lands here almost every time, and "not
      finished" is not "did not happen".

    Unlike the forensics probe there is no artefact to fetch afterwards. A
    clean sweep produces nothing, so absence of findings is the expected
    result and cannot be part of the check — ``Succeeded`` is the whole
    claim, and it is the claim Defender is actually making.

    The SentinelOne arm returns no action id and exposes no equivalent read,
    so it answers indeterminate rather than borrowing Defender's.
    """
    mde = _mde_client(params)
    if mde is None:
        return None

    action_id = params.get("mde_action_id")
    if not action_id:
        machine = await mde.find_machine(target)
        if not machine or not machine.get("id"):
            return None
        actions = await mde.list_machine_actions(str(machine["id"]), AV_SCAN_ACTION, limit=5)
        if not actions:
            return None
        action_id = actions[0].get("id")
        if not action_id:
            return None

    action = await mde.get_machine_action(str(action_id))
    if not action:
        return None

    status = str(action.get("status") or "").lower()
    logger.info("verification.run_av_scan.read", target=target, mde_action_id=str(action_id), mde_status=status)

    if status in _MDE_ACTION_TERMINAL_FAILURES:
        return False
    return True if status == _MDE_ACTION_SUCCEEDED else None


async def _probe_allow_ip(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm an IP block was actually removed.

    The inverse of the block probe, against the same read-back. Worth having
    in its own right: a rollback that silently fails leaves a production
    address blocked after the incident closes, and nobody is watching for
    that the way they watch a containment.
    """
    from app.executors.network import read_back_blocked_ip  # noqa: PLC0415

    still_blocked = await read_back_blocked_ip(target, params)
    return None if still_blocked is None else not still_blocked


#: Splunk ES notable status codes. A new notable is 0 ("unassigned"), so
#: reading 1 back is evidence an acknowledgement landed; 5 is closed.
_SPLUNK_STATUS_IN_PROGRESS = "1"
_SPLUNK_STATUS_CLOSED = "5"


async def _read_back_finding_state(target: str, params: dict[str, Any], *, expect_closed: bool) -> bool | None:
    """Re-read a vendor finding and say whether it reached the expected state.

    Shared by the three verbs that move a finding through its lifecycle:
    acknowledge, suppress, and the disposition writeback that does one or the
    other depending on the verdict.

    Two of the five vendor arms expose a read-back and three do not, so this
    answers ``None`` for the rest rather than inventing a confirmation. That
    is the same shape as ``_probe_block_ip``, where only AWS security groups
    are readable.
    """
    vendor = _ack_vendor(params)

    if vendor == "splunk":
        splunk = _splunk_client(params)
        if splunk is None:
            return None
        state = await splunk.get_notable_event_state(target)
        if state is None or state.get("status") is None:
            return None
        status = str(state["status"])
        if expect_closed:
            # Unambiguous: a notable nobody closed is not status 5.
            return status == _SPLUNK_STATUS_CLOSED
        # An acknowledgement sets status to "in progress" *and* assigns an
        # owner. Status alone would be weak — a notable an analyst had already
        # picked up reads the same — so the owner has to match too. An analyst
        # who takes the notable over afterwards makes this report FAILED,
        # which is the safe direction to be wrong in.
        expected_owner = str(params.get("owner") or "aisoc")
        return status == _SPLUNK_STATUS_IN_PROGRESS and str(state.get("owner") or "") == expected_owner

    if vendor == "qradar":
        qradar = _qradar_client(params)
        if qradar is None:
            return None
        offense = await qradar.get_offense(target)
        status = str(offense.get("status") or "").upper()
        if not status:
            return None
        if expect_closed:
            return status == "CLOSED"
        # An escalation annotates the offense and leaves it OPEN — which is
        # also the state it was in beforehand. Returning True for "still OPEN"
        # would certify a write that never happened, which is exactly what the
        # isolation probe did when it returned bool(device_id). Indeterminate
        # is the honest answer, and QRadar exposes nothing better: the note
        # that carries the verdict is not on the offense record.
        return None

    # Elastic, Sentinel and Defender: their clients expose no read of a
    # finding's current state, so there is nothing to compare against.
    return None


async def _probe_alert_disposition(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm an AiSOC verdict actually reached the finding that produced it.

    The writeback shipped claiming no probe, which was honest — a declared
    probe that does not run is the defect the contract gate exists to catch —
    but the standing rule is that an unverifiable action is not an autonomous
    one, and this one is automatic. So it gets a real read-back.

    The expected state is re-derived from the same ``disposition`` through the
    same :func:`plan_writeback` the executor used, rather than passed in
    alongside it. A probe told separately what to expect can be told wrong.
    """
    plan = plan_writeback(params.get("disposition"), confidence=params.get("confidence"))
    if plan.action is WritebackAction.REFUSE:
        # The executor deliberately wrote nothing, so there is no effect to
        # confirm. Reporting VERIFIED here would mean "the refusal worked",
        # which is not what a verification outcome is read as.
        return None
    return await _read_back_finding_state(target, params, expect_closed=plan.action is WritebackAction.CLOSE)


async def _probe_ack_alert(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm an acknowledgement moved the finding to in-progress and owned."""
    return await _read_back_finding_state(target, params, expect_closed=False)


async def _probe_suppress_alert(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm a suppression actually closed the finding.

    Worth having in its own right: a close that silently fails leaves the
    alert in the analyst queue while AiSOC reports it handled, and the two
    views of the same finding then disagree with nobody watching.
    """
    return await _read_back_finding_state(target, params, expect_closed=True)


async def _mailbox_client(params: dict[str, Any]) -> Any | None:
    """Whichever mail client the credentials in ``params`` describe.

    The two vendors are tried in a fixed order and an explicit
    ``alert_vendor`` pin wins — but a pin is honoured **only** when that
    vendor's credentials are actually present. Honouring a pin without
    checking is how a dry run called a customer's Splunk, and the same shape
    here would probe the wrong tenant's mail.
    """
    pin = str(params.get("alert_vendor") or params.get("vendor") or "").strip().lower()
    m365 = _m365_mail_client(params)
    gmail = _gmail_client(params)
    if pin in {"m365", "microsoft", "microsoft365", "office365"} and m365 is not None:
        return m365
    if pin in {"google_workspace", "gmail", "google"} and gmail is not None:
        return gmail
    return m365 or gmail


async def _probe_purge_email(target: str, params: dict[str, Any]) -> bool | None:
    """Re-query the mailbox and confirm the message is no longer in it.

    This is the read-back the plan's contract clause names: "verification
    re-queries the mailboxes". It is also the one probe in this module whose
    confirming answer is an **absence**, which is worth stating because the
    polarity is easy to invert: ``True`` here means "the effect is present",
    and for a purge the effect is the message being gone.

    Both vendors' searches are scoped to the user-visible store on Microsoft
    and include Trash on Gmail, so the Gmail arm checks the label rather than
    the existence. A trashed Gmail message is still findable; a trashed
    message that still carries ``INBOX`` was not purged.

    Returns ``None`` — indeterminate, never a confirmation — when the feature
    is off, credentials are absent, or no message id was recorded.
    """
    if not get_settings().AISOC_FEATURE_MAILBOX_REMEDIATION:
        return None
    client = await _mailbox_client(params)
    if client is None:
        return None
    internet_id = str(params.get("internet_message_id") or "")
    message_id = str(params.get("purged_message_id") or params.get("message_id") or "")
    if not (internet_id or message_id):
        return None
    try:
        if isinstance(client, GmailClient):
            if not message_id:
                return None
            message = await client.get_message(target, message_id)
            labels = {str(label).upper() for label in (message.get("labelIds") or [])}
            # TRASH is the purge's effect; the absence of INBOX alone is not,
            # because a message the user had already archived never had it.
            return "TRASH" in labels
        if not internet_id:
            return None
        remaining = await client.search_messages(target, internet_message_id=internet_id, limit=5)
        return len(remaining) == 0
    except Exception as exc:  # noqa: BLE001 - an unreadable mailbox is indeterminate
        logger.warning("verification.mailbox_probe_error", target=target, error=str(exc)[:300])
        return None


async def _probe_restore_email(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm the message is back where a user can see it."""
    if not get_settings().AISOC_FEATURE_MAILBOX_REMEDIATION:
        return None
    client = await _mailbox_client(params)
    if client is None:
        return None
    message_id = str(params.get("restored_message_id") or params.get("restore_message_id") or params.get("message_id") or "")
    if not message_id:
        return None
    try:
        if isinstance(client, GmailClient):
            message = await client.get_message(target, message_id)
            return "TRASH" not in {str(label).upper() for label in (message.get("labelIds") or [])}
        message = await client.get_message(target, message_id, with_headers=False)
        folder = str(message.get("parentFolderId") or "")
        # Graph answers with the folder the message now sits in. A restore
        # that landed back in recoverable items did not happen, whatever the
        # move returned.
        return bool(folder) and RECOVERABLE_ITEMS not in folder.lower()
    except Exception as exc:  # noqa: BLE001
        logger.warning("verification.mailbox_probe_error", target=target, error=str(exc)[:300])
        return None


async def _probe_block_sender_org(target: str, params: dict[str, Any]) -> bool | None:
    """Read the Blocked Senders policies back and confirm ours is among them
    . The readback is Mimecast's own get-policy — the same vendor
     answering whether the estate actually changed."""
    if not get_settings().AISOC_FEATURE_MAILBOX_REMEDIATION:
        return None
    from app.executors.mailbox import _mimecast_client

    client = _mimecast_client(params)
    if client is None:
        return None
    policy_id = str(params.get("policy_id") or "")
    if not policy_id:
        return None
    try:
        policies = await client.get_blocked_sender_policies()
    except Exception as exc:  # noqa: BLE001
        logger.warning("verification.mimecast_probe_error", error=str(exc)[:300])
        return None
    return any(str(p.get("id") or "") == policy_id for p in policies)


async def _probe_unblock_sender_org(target: str, params: dict[str, Any]) -> bool | None:
    """The inverse readback: the policy must be GONE."""
    if not get_settings().AISOC_FEATURE_MAILBOX_REMEDIATION:
        return None
    from app.executors.mailbox import _mimecast_client

    client = _mimecast_client(params)
    if client is None:
        return None
    policy_id = str(params.get("policy_id") or "")
    if not policy_id:
        return None
    try:
        policies = await client.get_blocked_sender_policies()
    except Exception as exc:  # noqa: BLE001
        logger.warning("verification.mimecast_probe_error", error=str(exc)[:300])
        return None
    return not any(str(p.get("id") or "") == policy_id for p in policies)


async def _probe_block_sender(target: str, params: dict[str, Any]) -> bool | None:
    """Confirm the rule or filter exists in the mailbox it was created in."""
    if not get_settings().AISOC_FEATURE_MAILBOX_REMEDIATION:
        return None
    client = await _mailbox_client(params)
    if client is None:
        return None
    rule_id = str(params.get("rule_id") or params.get("filter_id") or "")
    if not rule_id:
        return None
    try:
        existing = await (client.list_filters(target) if isinstance(client, GmailClient) else client.list_inbox_rules(target))
    except Exception as exc:  # noqa: BLE001
        logger.warning("verification.mailbox_probe_error", target=target, error=str(exc)[:300])
        return None
    return any(str(entry.get("id") or "") == rule_id for entry in existing)


async def _probe_unblock_sender(target: str, params: dict[str, Any]) -> bool | None:
    """The inverse read: the rule must be gone."""
    present = await _probe_block_sender(target, params)
    return None if present is None else not present


async def _probe_sync_detection_rule(target: str, params: dict[str, Any]) -> bool | None:
    """The stored rule matches the intended content, by independent read-back.

    Existence alone is the wrong check — this verb's failure mode is a rule
    that saved with *different* content (the contract's own words). The probe
    re-reads the saved definition through the same vendor client and compares
    the content-bearing fields with what the request intended. ``None`` when
    neither vendor's credentials or the intended content are present: an
    unverifiable claim stays unverified rather than certified.
    """
    splunk = _splunk_client(params)
    if splunk is not None:
        intended = params.get("query") or params.get("spl") or ""
        if not intended:
            return None
        try:
            stored = await splunk.get_saved_search(target, app=params.get("app", "SplunkEnterpriseSecuritySuite"))
        except Exception as exc:  # noqa: BLE001
            logger.warning("verification.siem_rule_probe_error", target=target, error=str(exc)[:300])
            return None
        if stored is None:
            return False
        matches = _normalized_spl(stored.get("search", "")) == _normalized_spl(intended)
        schedule = params.get("schedule")
        if schedule is not None:
            matches = matches and (stored.get("cron_schedule") or "") == schedule
        return matches

    elastic = _elastic_client(params)
    if elastic is not None:
        rule_config = params.get("rule_config") or {}
        rule_id = rule_config.get("rule_id")
        if not rule_id:
            return None
        try:
            stored = await elastic.get_detection_rule(rule_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("verification.siem_rule_probe_error", target=target, error=str(exc)[:300])
            return None
        if stored is None:
            return False
        return all(
            stored.get(key) == rule_config[key]
            for key in ("name", "query", "severity", "risk_score", "enabled", "type")
            if key in rule_config
        )

    return None


async def _probe_revoke_file_share(target: str, params: dict[str, Any]) -> bool | None:
    """The revoked grant is absent, by independent read-back.

    The executor already read back once inside ``execute()``; this probe is
    the *independent* second look the contract requires for a verb whose
    failure mode is a 2xx that changed nothing. It re-lists the grants
    through the same vendor client family and answers: ``False`` when a
    grant the request asked to revoke is still visible, ``True`` when it is
    gone, ``None`` when no vendor credentials (or no target identity) are
    present — an unverifiable claim stays unverified rather than certified.
    """
    mode = str(params.get("revoke") or "grantee")
    grantee = str(params.get("grantee_email") or "").lower()
    if mode == "grantee" and not grantee:
        return None

    try:
        key, subject = params.get("gws_service_account_key"), params.get("gws_subject_email")
        if key and subject:
            drive = GoogleDriveShareClient(key, subject, transport=params.get("_transport"))
            perms = await drive.list_permissions(target)
            if mode == "grantee":
                return not any(str(p.get("emailAddress") or "").lower() == grantee for p in perms)
            return not any(p.get("type") in ("anyone", "domain") for p in perms)

        if params.get("azure_tenant_id") and params.get("azure_client_id") and params.get("azure_client_secret"):
            drive_id = str(params.get("drive_id") or "")
            if not drive_id:
                return None
            graph = GraphDriveClient(
                str(params["azure_tenant_id"]),
                str(params["azure_client_id"]),
                str(params["azure_client_secret"]),
                transport=params.get("_transport"),
            )
            perms = await graph.list_permissions(drive_id, target)
            if mode == "grantee":

                def _emails(p: dict[str, Any]) -> list[str]:
                    out = [str(((p.get("grantedToV2") or {}).get("user") or {}).get("email") or "")]
                    out += [str((ident.get("user") or {}).get("email") or "") for ident in p.get("grantedToIdentitiesV2") or []]
                    return [e.lower() for e in out if e]

                return not any(grantee in _emails(p) for p in perms)
            return not any("link" in p for p in perms)

        if params.get("box_access_token"):
            box = BoxShareClient(str(params["box_access_token"]), transport=params.get("_transport"))
            if mode == "grantee":
                collabs = await box.list_collaborations(target)
                return not any(str((c.get("accessible_by") or {}).get("login") or "").lower() == grantee for c in collabs)
            return await box.get_shared_link(target) is None

        if params.get("dropbox_access_token"):
            dropbox = DropboxShareClient(str(params["dropbox_access_token"]), transport=params.get("_transport"))
            if mode == "grantee":
                members = await dropbox.list_file_members(target)
                return not any(str(((u.get("user") or {}).get("email")) or "").lower() == grantee for u in members.get("users") or [])
            return not await dropbox.list_shared_links(target)
    except Exception as exc:  # noqa: BLE001 — an unreachable vendor is indeterminate, never certified
        logger.warning("verification.revoke_file_share_probe_error", target=target, error=str(exc)[:300])
        return None

    return None


_DEFAULT_PROBES: dict[ActionType, Probe] = {
    ActionType.ISOLATE_HOST: _probe_isolate,
    ActionType.REVOKE_FILE_SHARE: _probe_revoke_file_share,
    ActionType.BLOCK_IP: _probe_block_ip,
    ActionType.DISABLE_USER: _probe_disable_user,
    ActionType.ALLOW_IP: _probe_allow_ip,
    ActionType.CAPTURE_FORENSICS: _probe_capture_forensics,
    ActionType.UPDATE_ALERT_DISPOSITION: _probe_alert_disposition,
    ActionType.ACK_ALERT: _probe_ack_alert,
    ActionType.SUPPRESS_ALERT: _probe_suppress_alert,
    # The disruptive endpoint verbs. Their success was inferred from RTR or
    # Defender accepting the request, which is the claim this module exists
    # to separate from the effect.
    ActionType.KILL_PROCESS: _probe_kill_process,
    ActionType.QUARANTINE_FILE: _probe_quarantine_file,
    ActionType.RUN_AV_SCAN: _probe_run_av_scan,
    # Depth 7.1. "Verification re-queries the mailboxes" is a clause in the
    # contract the plan specifies, not a nice-to-have: a purge reported from
    # an accepted move, across twenty-five mailboxes, is twenty-five
    # unverified claims that the message is gone.
    ActionType.PURGE_EMAIL: _probe_purge_email,
    ActionType.RESTORE_EMAIL: _probe_restore_email,
    ActionType.BLOCK_SENDER: _probe_block_sender,
    ActionType.UNBLOCK_SENDER: _probe_unblock_sender,
    # The rule write is verified by content read-back, not by existence —
    ActionType.BLOCK_SENDER_ORG: _probe_block_sender_org,
    ActionType.UNBLOCK_SENDER_ORG: _probe_unblock_sender_org,
    # The write is verified by content read-back, not by existence —
    # a tampered or partially-applied save must fail verification.
    ActionType.SYNC_DETECTION_RULE: _probe_sync_detection_rule,
}


@dataclass
class PostActionVerifier:
    probes: dict[ActionType, Probe] = field(default_factory=lambda: dict(_DEFAULT_PROBES))

    def register(self, action_type: ActionType, probe: Probe) -> None:
        self.probes[action_type] = probe

    async def verify(self, action_type: ActionType, target: str, params: dict[str, Any] | None = None) -> VerificationResult:
        probe = self.probes.get(action_type)
        if probe is None:
            return VerificationResult(
                VerificationOutcome.UNVERIFIED,
                action_type,
                target,
                reason=f"no read-back verifier for {action_type.value}",
            )
        params = params or {}
        try:
            present = await probe(target, params)
        except Exception as exc:  # noqa: BLE001 — a probe error is UNVERIFIED, never a false VERIFIED
            logger.warning("verification.probe_error", action=action_type.value, target=target, error=str(exc))
            return VerificationResult(VerificationOutcome.UNVERIFIED, action_type, target, reason=f"probe error: {exc}")

        if present is None:
            return VerificationResult(
                VerificationOutcome.UNVERIFIED,
                action_type,
                target,
                reason="probe could not determine effect (likely no credentials)",
            )
        outcome = VerificationOutcome.VERIFIED if present else VerificationOutcome.FAILED
        reason = "effect confirmed present" if present else "effect NOT present on re-query"
        logger.info("verification.result", action=action_type.value, target=target, outcome=outcome.value)
        return VerificationResult(outcome, action_type, target, reason=reason)
