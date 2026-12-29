"""
Builtin :class:`LiveActionExecutor` adapters for in-tree executors.

The existing ``services/actions/app/executors/*`` modules expose
vendor-aware executors keyed by ``ActionType``. They auto-select a
vendor at call time based on which credentials appear in
``ActionRequest.parameters`` (e.g. ``cs_client_id`` => CrowdStrike,
``mde_tenant_id`` => Microsoft Defender). That dispatch model worked
for the ActionType-based registry but it doesn't expose a clean
``(vendor_id, capability)`` mapping that the agent layer wants.

This module wraps each (vendor, capability) pair as its own
:class:`LiveActionExecutor`, so the live-action registry can answer
"who can isolate a host?" with a specific list of vendors instead
of one fuzzy "isolate_host" entry that may or may not have credentials.

Why adapters instead of porting the executors:
  The legacy executors are exercised by a substantial test suite
  (``services/actions/tests/``) and called from the Action Execution
  REST API. Rewriting them carries regression risk for zero functional
  benefit at this stage. The adapter layer is a thin bridge: it
  constructs the legacy ``ActionRequest``, calls the legacy executor,
  and translates the result into a :class:`LiveActionResult`.

Naming convention for ``vendor_id``:
  We use the matching ``connector_id`` from ``services/connectors``
  whenever one exists (``crowdstrike``, ``defender``, ``okta``,
  ``aws_security_groups``, ``splunk``, ``elastic``, ``slack``,
  ``jira``, ``servicenow``). For built-in actions that don't map to
  a single connector (e.g. the generic ``block_domain`` simulation),
  we use a descriptive vendor like ``"generic"`` so the agent loop
  has *some* vendor to plan against rather than failing the lookup.
"""

from __future__ import annotations

import inspect
from typing import Any
from uuid import uuid4

import structlog

from app.clients.factories import VELOCIRAPTOR_PARAM_KEYS
from app.executors import siem
from app.executors.base import BaseExecutor
from app.executors.chatops import ChatOpsVerifyExecutor
from app.executors.endpoint import (
    CaptureForensicsExecutor,
    IsolateHostExecutor,
    KillProcessExecutor,
    QuarantineFileExecutor,
    RunAVScanExecutor,
    RunScriptExecutor,
)
from app.executors.fileshare import RevokeFileShareExecutor
from app.executors.identity import (
    DisableUserExecutor,
    ForceMFAExecutor,
    ResetPasswordExecutor,
    SuspendSessionExecutor,
)
from app.executors.mailbox import (
    GMAIL_CLIENT_PARAM_KEYS,
    GOOGLE_WORKSPACE,
    M365,
    M365_CLIENT_PARAM_KEYS,
    BlockSenderExecutor,
    BlockSenderOrgExecutor,
    PurgeEmailExecutor,
    RestoreEmailExecutor,
    UnblockSenderExecutor,
    UnblockSenderOrgExecutor,
)
from app.executors.network import (
    AllowIPExecutor,
    BlockDomainExecutor,
    BlockIPExecutor,
)
from app.executors.notification import (
    CreateTicketExecutor,
    NotifySlackExecutor,
)
from app.executors.siem import (
    AckAlertExecutor,
    BlockIOCExecutor,
    CreateNotableEventExecutor,
    ElasticSyncDetectionRuleExecutor,
    SearchSIEMExecutor,
    SplunkSyncDetectionRuleExecutor,
    SuppressAlertExecutor,
    UpdateAlertDispositionExecutor,
    UpdateWatcherExecutor,
)
from app.models.action import ActionRequest, ActionResult, ActionStatus, ActionType, BlastRadius

from . import registry
from .ai_estate_arms import AI_ESTATE_EXECUTORS
from .capability_contracts import apply_contract
from .cloud_matrix import matrix_gaps
from .cloud_saas_arms import CLOUD_SAAS_EXECUTORS
from .edge_rules import EDGE_RULE_EXECUTORS
from .executor import LiveActionExecutor
from .investigation_reads import (
    AWSLookupCloudAudit,
    CrowdStrikeGetDetections,
    CrowdStrikeGetHost,
    CrowdStrikeUnisolateHost,
    DefenderGetDetections,
    DefenderGetHost,
    DefenderLookupEndpointTelemetry,
    DefenderUnisolateHost,
    EntraGetUserActivity,
    ExtraHopLookupNetworkDevice,
    ExtraHopLookupNetworkFlows,
    GmailSearchMailboxes,
    GoogleWorkspaceGetUserActivity,
    M365SearchMailboxes,
    OktaGetUserActivity,
    SentinelOneGetDetections,
    SentinelOneGetHost,
    VelociraptorGetForensicCollection,
)
from .models import LiveActionRequest, LiveActionResult, LiveActionStatus
from .notify_arms import NOTIFY_ARMS
from .osquery_arms import OSQUERY_ARMS
from .vendor_breadth import VENDOR_BREADTH_EXECUTORS

logger = structlog.get_logger(__name__)


def _detect_simulation(output: dict[str, Any]) -> bool:
    """Best-effort: legacy executors signal simulation via a ``note`` string.

    This is a documented contract — every simulation branch in
    ``services/actions/app/executors/*.py`` writes a ``note`` field
    that begins with ``"Simulation mode"``. We detect that here so
    callers see ``LiveActionStatus.SIMULATED`` instead of having to
    parse output dicts themselves.
    """
    note = output.get("note", "")
    return isinstance(note, str) and note.startswith("Simulation mode")


def _to_live_status(legacy_status: ActionStatus, output: dict[str, Any]) -> LiveActionStatus:
    """Translate a legacy ``ActionStatus`` into a :class:`LiveActionStatus`.

    Legacy status has more states (PENDING, AWAITING_APPROVAL, ...) but
    only four are reachable from an executor call: COMPLETED, FAILED,
    RUNNING, and (rarely) ROLLED_BACK. We collapse ROLLED_BACK into
    SUCCEEDED because rollback is out-of-scope for the live-action layer
    — see :class:`LiveActionExecutor` docstring for the rationale.

    RUNNING is **not** collapsed. Two executors return it to mean "the work
    started and the outcome is not known yet": the ChatOps prompt nobody has
    answered, and the forensic package MDE has not finished collecting. This
    function used to fold both into SUCCEEDED, which is why registering either
    one would have reported an unanswered question and an absent evidence
    package as completed actions — and why they had no adapter at all.
    """
    if legacy_status == ActionStatus.FAILED:
        return LiveActionStatus.FAILED
    if _detect_simulation(output):
        return LiveActionStatus.SIMULATED
    if legacy_status == ActionStatus.RUNNING:
        return LiveActionStatus.AWAITING_COMPLETION
    return LiveActionStatus.SUCCEEDED


class _LegacyExecutorAdapter(LiveActionExecutor):
    """Wrap a legacy :class:`BaseExecutor` as a :class:`LiveActionExecutor`.

    Subclasses set ``vendor_id``, ``capability``, ``description``,
    ``requires_credentials``, ``_legacy_executor``, and the optional
    ``_credential_keys`` / ``_blast_radius_action_type`` fields. Doing
    the wrapping in a base class keeps the per-vendor adapters tiny
    (one class with three class-level attributes).
    """

    #: The legacy executor instance this adapter delegates to.
    _legacy_executor: BaseExecutor = None  # type: ignore[assignment]

    #: ``ActionType`` used to compute blast radius + bridge into the legacy
    #: simulation gating. Required because the legacy ``ActionRequest``
    #: schema mandates an ``action_type`` field.
    _legacy_action_type: ActionType = None  # type: ignore[assignment]

    #: Keys in ``request.params`` that signal "credentials present, this
    #: would talk to the real vendor". Used by the discovery API so the
    #: UI can show "credentials missing — will simulate" badges and by
    #: ``execute()`` to set ``requires_credentials`` correctly per call.
    #: An empty tuple means "no credentials are required at any point"
    #: (e.g. notifications via webhook URL only).
    _credential_keys: tuple[str, ...] = ()

    async def execute(self, request: LiveActionRequest) -> LiveActionResult:
        # Legacy executors expect an ``ActionRequest`` populated with
        # ``incident_id`` / ``tenant_id`` / ``action_type``. The live-action
        # layer is incident-agnostic by design (it can be called from the
        # agent loop, a playbook, or an ad-hoc CLI), so we synthesise
        # placeholder UUIDs when the caller doesn't provide them. This
        # preserves the legacy contract without forcing every caller to
        # invent fake context.
        legacy_request = ActionRequest(
            incident_id=request.case_id or uuid4(),
            tenant_id=request.tenant_id or uuid4(),
            action_type=self._legacy_action_type,
            target=request.target,
            parameters=request.params,
            requested_by=request.requested_by,
            rationale="",
        )

        # ``dry_run`` short-circuit: the legacy executors don't all honour
        # a dry-run flag, so we enforce it here by stripping credentials.
        # The legacy executor will then fall through to its simulation
        # branch and we tag the result as SIMULATED. This is the safest
        # interpretation of "dry_run" — even a credentialed call must
        # not touch the real vendor.
        if request.dry_run:
            stripped = {k: v for k, v in request.params.items() if k not in self._credential_keys}
            legacy_request = legacy_request.model_copy(update={"parameters": stripped})

        legacy_result = await self._legacy_executor.execute(legacy_request)

        live_status = _to_live_status(legacy_result.status, legacy_result.output)

        summary = self._summarise(legacy_result.output, live_status)
        details = dict(legacy_result.output)
        if legacy_result.rollback_data:
            # Captured prior state (never credentials): what a rollback needs
            # to restore, carried on the result so the reverse dispatch can
            # find it after the fact.
            details["rollback_data"] = legacy_result.rollback_data
        return LiveActionResult(
            request_id=request.request_id,
            status=live_status,
            capability=self.capability,
            vendor_id=self.vendor_id,
            summary=summary,
            details=details,
            error=legacy_result.error,
        )

    async def rollback(self, result: LiveActionResult, params: dict[str, Any] | None = None) -> bool:
        """Reverse through the wrapped executor, with caller-supplied credentials.

        ``rollback_data`` travels on the result's details (prior state only,
        never secrets); ``params`` carries the connection credentials the way
        a reverse dispatch would. Executors predating the ``params`` argument
        are called with the one-argument form.
        """
        legacy_result = ActionResult(
            action_id=result.request_id,
            status=ActionStatus.COMPLETED,
            blast_radius=BlastRadius.MEDIUM,
            output=dict(result.details),
            rollback_data=dict(result.details.get("rollback_data") or {}),
            completed_at=result.completed_at,
        )
        rollback_fn = self._legacy_executor.rollback
        if "params" in inspect.signature(rollback_fn).parameters:
            # The base signature is `(result)`; the vendor arms that need
            # credentials to reverse widen it to `(result, params=None)`.
            # The signature check above is what makes this call safe, and it
            # is a runtime fact the checker cannot see.
            return bool(await rollback_fn(legacy_result, params=params))  # type: ignore[call-arg]
        return bool(await rollback_fn(legacy_result))

    def _summarise(self, output: dict[str, Any], status: LiveActionStatus) -> str:
        """Produce a one-line human-readable summary for the UI / audit log.

        Subclasses can override for vendor-specific shape, but the default
        captures the common case: ``<verb> <target> (<status>)``.
        """
        verb = self.capability.replace("_", " ")
        target = output.get("hostname") or output.get("ip") or output.get("user") or output.get("domain") or ""
        if status == LiveActionStatus.SIMULATED:
            return f"Simulated {verb} {target}".strip()
        if status == LiveActionStatus.FAILED:
            return f"Failed to {verb} {target}".strip()
        if status == LiveActionStatus.AWAITING_COMPLETION:
            # Past tense here would say the work is done. It is not — that is
            # the whole reason this status exists.
            return f"Started {verb} {target}; not finished".strip()
        return f"{verb.capitalize()} {target}".strip()


# ---------------------------------------------------------------------------
# Endpoint vendor adapters
# ---------------------------------------------------------------------------
#
# Both CrowdStrike and Defender share the legacy ``IsolateHostExecutor``;
# the executor picks vendor at runtime based on which credential block
# is present. Each adapter declares the credential keys it cares about so
# the discovery API can surface "credentials missing" accurately and so
# ``dry_run`` strips the right keys.
#
# The Defender arms borrow the SIEM module's tuple rather than repeating the
# three key names, because ``_mde_client`` and the SIEM module read the same
# set and ``tests/test_dry_run_credential_strip.py`` grades *every* adapter
# whose vendor is ``defender`` against it. A hand-copied list here is the
# shape that let a "dry run" reach production Splunk.
_MDE_KEYS = siem.DEFENDER_CLIENT_PARAM_KEYS


@apply_contract
class CrowdStrikeIsolateHost(_LegacyExecutorAdapter):
    vendor_id = "crowdstrike"
    capability = "isolate_host"
    description = "Contain a host on CrowdStrike Falcon (network containment)."
    requires_credentials = True
    _legacy_executor = IsolateHostExecutor()
    _legacy_action_type = ActionType.ISOLATE_HOST
    _credential_keys = ("cs_client_id", "cs_client_secret", "cs_base_url")


@apply_contract
class DefenderIsolateHost(_LegacyExecutorAdapter):
    vendor_id = "defender"
    capability = "isolate_host"
    description = "Isolate a machine on Microsoft Defender for Endpoint."
    requires_credentials = True
    _legacy_executor = IsolateHostExecutor()
    _legacy_action_type = ActionType.ISOLATE_HOST
    _credential_keys = _MDE_KEYS


@apply_contract
class CrowdStrikeQuarantineFile(_LegacyExecutorAdapter):
    vendor_id = "crowdstrike"
    capability = "quarantine_file"
    description = "Quarantine a file via CrowdStrike Real-Time Response."
    requires_credentials = True
    _legacy_executor = QuarantineFileExecutor()
    _legacy_action_type = ActionType.QUARANTINE_FILE
    _credential_keys = ("cs_client_id", "cs_client_secret", "cs_base_url")


@apply_contract
class CrowdStrikeKillProcess(_LegacyExecutorAdapter):
    vendor_id = "crowdstrike"
    capability = "kill_process"
    description = "Terminate a running process via CrowdStrike RTR."
    requires_credentials = True
    _legacy_executor = KillProcessExecutor()
    _legacy_action_type = ActionType.KILL_PROCESS
    _credential_keys = ("cs_client_id", "cs_client_secret", "cs_base_url")


@apply_contract
class CrowdStrikeRunScript(_LegacyExecutorAdapter):
    vendor_id = "crowdstrike"
    capability = "run_script"
    description = "Run a pre-staged RTR script against a host."
    requires_credentials = True
    _legacy_executor = RunScriptExecutor()
    _legacy_action_type = ActionType.RUN_SCRIPT
    _credential_keys = ("cs_client_id", "cs_client_secret", "cs_base_url")


@apply_contract
class DefenderRunAVScan(_LegacyExecutorAdapter):
    vendor_id = "defender"
    capability = "run_av_scan"
    description = "Trigger an antivirus scan via Microsoft Defender for Endpoint."
    requires_credentials = True
    _legacy_executor = RunAVScanExecutor()
    _legacy_action_type = ActionType.RUN_AV_SCAN
    _credential_keys = _MDE_KEYS


@apply_contract
class DefenderCaptureForensics(_LegacyExecutorAdapter):
    """Evidence acquisition, which had no executor at all until now.

    Only Defender: MDE's investigation package is a whole-host artefact
    bundle whose completion and download URI are both readable. CrowdStrike
    RTR's ``get`` fetches one named path, which is a different verb — see
    :class:`app.executors.endpoint.CaptureForensicsExecutor`.
    """

    vendor_id = "defender"
    capability = "capture_forensics"
    description = "Collect a Microsoft Defender investigation package from a host."
    requires_credentials = True
    _legacy_executor = CaptureForensicsExecutor()
    _legacy_action_type = ActionType.CAPTURE_FORENSICS
    _credential_keys = _MDE_KEYS

    def _summarise(self, output: dict[str, Any], status: LiveActionStatus) -> str:
        host = output.get("hostname") or ""
        action_id = output.get("mde_action_id") or ""
        if status == LiveActionStatus.FAILED:
            return f"Failed to start forensic acquisition on {host}".strip()
        if status == LiveActionStatus.SIMULATED:
            return f"Simulated forensic acquisition on {host}".strip()
        # The only other state this executor produces is AWAITING_COMPLETION.
        # Naming the machine action matters: it is what a later verification
        # pass reads, and without it the analyst has nothing to follow up.
        return f"Forensic acquisition queued on {host} (machine action {action_id}); package not yet available".strip()


@apply_contract
class VelociraptorCaptureForensics(_LegacyExecutorAdapter):
    """A forensic collection the investigation chose, on Velociraptor.

    The same verb as Defender's package, collected differently: named
    artifacts from an allow-list of reads (``app.clients.velociraptor_artifacts``), chosen
    from the stages the investigation found unless the requester names them.
    Completion is read by the same probe, by flow state rather than machine
    action.
    """

    vendor_id = "velociraptor"
    capability = "capture_forensics"
    description = "Collect forensic artifacts from a host with Velociraptor, chosen from what the investigation found."
    requires_credentials = True
    _legacy_executor = CaptureForensicsExecutor()
    _legacy_action_type = ActionType.CAPTURE_FORENSICS
    _credential_keys = (*VELOCIRAPTOR_PARAM_KEYS.values(), "velociraptor_org_id")

    def _summarise(self, output: dict[str, Any], status: LiveActionStatus) -> str:
        host = output.get("hostname") or ""
        if status == LiveActionStatus.FAILED:
            return f"Velociraptor collection did not start on {host}".strip()
        if status == LiveActionStatus.SIMULATED:
            return f"Simulated Velociraptor collection on {host}".strip()
        count = len(output.get("artifacts") or [])
        flow = output.get("velociraptor_flow_id") or ""
        return f"Velociraptor collection {flow} started on {host}: {count} artifacts; results not yet read".strip()


# ---------------------------------------------------------------------------
# Identity vendor adapters (Okta)
# ---------------------------------------------------------------------------


_OKTA_KEYS = ("okta_domain", "okta_api_token")


@apply_contract
class OktaDisableUser(_LegacyExecutorAdapter):
    vendor_id = "okta"
    capability = "disable_user"
    description = "Deactivate (disable) a user account in Okta."
    requires_credentials = True
    _legacy_executor = DisableUserExecutor()
    _legacy_action_type = ActionType.DISABLE_USER
    _credential_keys = _OKTA_KEYS


@apply_contract
class OktaResetPassword(_LegacyExecutorAdapter):
    vendor_id = "okta"
    capability = "reset_password"
    description = "Force a password reset for an Okta user."
    requires_credentials = True
    _legacy_executor = ResetPasswordExecutor()
    _legacy_action_type = ActionType.RESET_PASSWORD
    _credential_keys = _OKTA_KEYS


@apply_contract
class OktaSuspendSession(_LegacyExecutorAdapter):
    vendor_id = "okta"
    capability = "suspend_session"
    description = "Clear sessions and suspend an Okta user."
    requires_credentials = True
    _legacy_executor = SuspendSessionExecutor()
    _legacy_action_type = ActionType.SUSPEND_SESSION
    _credential_keys = _OKTA_KEYS


@apply_contract
class OktaForceMFA(_LegacyExecutorAdapter):
    vendor_id = "okta"
    capability = "force_mfa"
    description = "Force MFA re-enrollment for an Okta user."
    requires_credentials = True
    _legacy_executor = ForceMFAExecutor()
    _legacy_action_type = ActionType.FORCE_MFA
    _credential_keys = _OKTA_KEYS


# ---------------------------------------------------------------------------
# Network vendor adapters
# ---------------------------------------------------------------------------


_AWS_SG_KEYS = (
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_security_group_id",
    "aws_role_arn",
)


@apply_contract
class AwsSecurityGroupBlockIP(_LegacyExecutorAdapter):
    vendor_id = "aws_security_groups"
    capability = "block_ip"
    description = "Add a deny rule for an IP to an AWS Security Group."
    requires_credentials = True
    _legacy_executor = BlockIPExecutor()
    _legacy_action_type = ActionType.BLOCK_IP
    _credential_keys = _AWS_SG_KEYS


@apply_contract
class AwsSecurityGroupAllowIP(_LegacyExecutorAdapter):
    vendor_id = "aws_security_groups"
    capability = "allow_ip"
    description = "Remove a previously added deny rule from an AWS Security Group."
    requires_credentials = True
    _legacy_executor = AllowIPExecutor()
    _legacy_action_type = ActionType.ALLOW_IP
    _credential_keys = _AWS_SG_KEYS


@apply_contract
class GenericBlockDomain(_LegacyExecutorAdapter):
    vendor_id = "generic"
    capability = "block_domain"
    description = "Generic DNS-block placeholder; integrate with Route53 / Umbrella for live execution."
    requires_credentials = False
    _legacy_executor = BlockDomainExecutor()
    _legacy_action_type = ActionType.BLOCK_DOMAIN
    _credential_keys = ()


# ---------------------------------------------------------------------------
# SIEM vendor adapters
# ---------------------------------------------------------------------------
#
# The SIEM executors handle both Splunk and Elastic — the legacy
# implementation chooses based on which credential block is present.
# We register the same legacy executor under each vendor with
# vendor-specific credential keys so dry-run + discovery work correctly.


# The strip list MUST be the client factory's read set, not a hand-written
# approximation of it. These used to be `("splunk_host", "splunk_token",
# "splunk_index")` while `executors.siem._splunk_client` reads `splunk_url`
# first and also accepts basic auth — so a dry run against a
# connector-configured tenant stripped three keys the factory did not need,
# left the ones it did, built a real client and called the customer's
# production Splunk. Elastic was identical (`elastic_host` vs `elastic_url`).
#
# Importing the factories' own key tuples makes the two impossible to
# disagree; `tests/test_dry_run_credential_strip.py` additionally re-derives
# each read set from the factory source, so a factory that grows a key fails
# the build rather than widening the dry-run hole.
_SPLUNK_KEYS = siem.SPLUNK_CLIENT_PARAM_KEYS
_ELASTIC_KEYS = siem.ELASTIC_CLIENT_PARAM_KEYS
_SENTINEL_KEYS = siem.SENTINEL_CLIENT_PARAM_KEYS
_QRADAR_KEYS = siem.QRADAR_CLIENT_PARAM_KEYS
_DEFENDER_IOC_KEYS = _MDE_KEYS


@apply_contract
class SplunkSearchSIEM(_LegacyExecutorAdapter):
    vendor_id = "splunk"
    capability = "search_siem"
    description = "Run a search against Splunk and return results."
    requires_credentials = True
    _legacy_executor = SearchSIEMExecutor()
    _legacy_action_type = ActionType.SEARCH_SIEM
    _credential_keys = _SPLUNK_KEYS


@apply_contract
class ElasticSearchSIEM(_LegacyExecutorAdapter):
    vendor_id = "elastic"
    capability = "search_siem"
    description = "Run an ES|QL or KQL search against Elasticsearch."
    requires_credentials = True
    _legacy_executor = SearchSIEMExecutor()
    _legacy_action_type = ActionType.SEARCH_SIEM
    _credential_keys = _ELASTIC_KEYS


@apply_contract
class SplunkCreateNotable(_LegacyExecutorAdapter):
    vendor_id = "splunk"
    capability = "create_notable_event"
    description = "Create a notable event in Splunk Enterprise Security."
    requires_credentials = True
    _legacy_executor = CreateNotableEventExecutor()
    _legacy_action_type = ActionType.CREATE_NOTABLE_EVENT
    _credential_keys = _SPLUNK_KEYS


@apply_contract
class SplunkSyncDetectionRule(_LegacyExecutorAdapter):
    # This adapter described creating a Splunk saved search while delegating
    # to an executor that only ever built an Elastic client — with Splunk
    # credentials the call could only simulate. It now delegates to
    # the Splunk arm, which captures the prior definition, verifies the
    # write by read-back, and restores or deletes on rollback.
    vendor_id = "splunk"
    capability = "sync_detection_rule"
    description = "Create or update a Splunk ES correlation search from an AiSOC detection."
    requires_credentials = True
    _legacy_executor = SplunkSyncDetectionRuleExecutor()
    _legacy_action_type = ActionType.SYNC_DETECTION_RULE
    _credential_keys = _SPLUNK_KEYS


@apply_contract
class ElasticSyncDetectionRule(_LegacyExecutorAdapter):
    vendor_id = "elastic"
    capability = "sync_detection_rule"
    description = "Create or update an Elastic Security detection rule from an AiSOC detection."
    requires_credentials = True
    _legacy_executor = ElasticSyncDetectionRuleExecutor()
    _legacy_action_type = ActionType.SYNC_DETECTION_RULE
    _credential_keys = _ELASTIC_KEYS


@apply_contract
class ElasticUpdateWatcher(_LegacyExecutorAdapter):
    vendor_id = "elastic"
    capability = "update_watcher"
    description = "Create or update an Elasticsearch Watcher rule."
    requires_credentials = True
    _legacy_executor = UpdateWatcherExecutor()
    _legacy_action_type = ActionType.UPDATE_WATCHER
    _credential_keys = _ELASTIC_KEYS


@apply_contract
class DefenderBlockIOC(_LegacyExecutorAdapter):
    vendor_id = "defender"
    capability = "block_ioc"
    description = "Add an IoC to the Microsoft Defender block list."
    requires_credentials = True
    _legacy_executor = BlockIOCExecutor()
    _legacy_action_type = ActionType.BLOCK_IOC
    _credential_keys = _DEFENDER_IOC_KEYS


# ── revoke_file_share — four estates, one executor, four arms ──────
#
# One executor instance shared by the four adapters: the vendor arm is
# selected inside by which credentials appear, and each adapter's
# ``_credential_keys`` names exactly the set that selects its vendor (which
# is also what the dry-run credential-strip removes, so a dry run can only
# ever reach the simulation note).

_REVOKE_FILE_SHARE = RevokeFileShareExecutor()

_GOOGLE_DRIVE_SHARE_KEYS: tuple[str, ...] = ("gws_service_account_key", "gws_subject_email")
_M365_DRIVE_SHARE_KEYS: tuple[str, ...] = ("azure_tenant_id", "azure_client_id", "azure_client_secret")
_BOX_SHARE_KEYS: tuple[str, ...] = ("box_access_token",)
_DROPBOX_SHARE_KEYS: tuple[str, ...] = ("dropbox_access_token",)


@apply_contract
class GoogleDriveRevokeFileShare(_LegacyExecutorAdapter):
    vendor_id = "google_workspace"
    capability = "revoke_file_share"
    description = "Remove a grantee's access or the sharing link(s) from a Google Drive file, with prior grants captured for rollback."
    requires_credentials = True
    _legacy_executor = _REVOKE_FILE_SHARE
    _legacy_action_type = ActionType.REVOKE_FILE_SHARE
    _credential_keys = _GOOGLE_DRIVE_SHARE_KEYS


@apply_contract
class M365RevokeFileShare(_LegacyExecutorAdapter):
    vendor_id = "m365"
    capability = "revoke_file_share"
    description = (
        "Remove a grantee's access or the sharing link(s) from a OneDrive/SharePoint "
        "item via Microsoft Graph, with prior grants captured for rollback."
    )
    requires_credentials = True
    _legacy_executor = _REVOKE_FILE_SHARE
    _legacy_action_type = ActionType.REVOKE_FILE_SHARE
    _credential_keys = _M365_DRIVE_SHARE_KEYS


@apply_contract
class BoxRevokeFileShare(_LegacyExecutorAdapter):
    vendor_id = "box"
    capability = "revoke_file_share"
    description = "Remove a collaborator or the shared link from a Box file, with prior grants captured for rollback."
    requires_credentials = True
    _legacy_executor = _REVOKE_FILE_SHARE
    _legacy_action_type = ActionType.REVOKE_FILE_SHARE
    _credential_keys = _BOX_SHARE_KEYS


@apply_contract
class DropboxRevokeFileShare(_LegacyExecutorAdapter):
    vendor_id = "dropbox"
    capability = "revoke_file_share"
    description = "Remove a file member or revoke the shared link(s) on a Dropbox file, with prior grants captured for rollback."
    requires_credentials = True
    _legacy_executor = _REVOKE_FILE_SHARE
    _legacy_action_type = ActionType.REVOKE_FILE_SHARE
    _credential_keys = _DROPBOX_SHARE_KEYS


# ---------------------------------------------------------------------------
# Two-way SIEM loop — AiSOC's verdict back onto the source finding
# ---------------------------------------------------------------------------
#
# One executor, four vendor arms, because what the verb *means* is identical
# everywhere: a finding AiSOC dismissed should not be re-triaged by a human,
# and one AiSOC confirmed should already be assigned. Registering a vendor per
# arm is what lets the planner answer "can I write back to this tenant's SIEM"
# without constructing a client to find out.
#
# Each adapter pins `alert_vendor` so a tenant with two SIEMs configured does
# not have the vendor chosen by credential ordering — but the pin is checked
# against the credentials before it is honoured (see `siem._ack_vendor`), so
# pinning a vendor the tenant has not configured simulates rather than
# pretending an arm ran.


class _DispositionWriteback(_LegacyExecutorAdapter):
    """Shared body for the disposition-writeback vendor arms.

    Deliberately declares no ``capability``: an intermediate class that named
    one without a ``vendor_id`` would be graded by the action-contract gate as
    a half-declared executor. Each concrete arm below declares both.
    """

    requires_credentials = True
    _legacy_executor = UpdateAlertDispositionExecutor()
    _legacy_action_type = ActionType.UPDATE_ALERT_DISPOSITION

    async def execute(self, request: LiveActionRequest) -> LiveActionResult:
        pinned = {**request.params, "alert_vendor": self.vendor_id}
        return await super().execute(request.model_copy(update={"params": pinned}))

    def _summarise(self, output: dict[str, Any], status: LiveActionStatus) -> str:
        finding = output.get("finding_id") or ""
        disposition = output.get("disposition") or "unknown"
        verb = output.get("writeback_action") or "refuse"
        if status == LiveActionStatus.FAILED:
            return f"Failed to write {disposition} back to {self.vendor_id} finding {finding}".strip()
        if not output.get("written"):
            # Covers both the refusal and the no-credentials simulation. Saying
            # "updated" for either is the exact dishonesty this verb must not
            # commit: an unexecuted writeback reported as executed means an
            # analyst trusts a queue that was never touched.
            return f"No change to {self.vendor_id} finding {finding}: {output.get('reason') or 'not written'}".strip()
        return f"Wrote {disposition} ({verb}) to {self.vendor_id} finding {finding}".strip()


@apply_contract
class SplunkUpdateAlertDisposition(_DispositionWriteback):
    capability = "update_alert_disposition"
    vendor_id = "splunk"
    description = "Write an AiSOC verdict onto the Splunk ES notable that raised the alert."
    _credential_keys = _SPLUNK_KEYS


@apply_contract
class ElasticUpdateAlertDisposition(_DispositionWriteback):
    capability = "update_alert_disposition"
    vendor_id = "elastic"
    description = "Write an AiSOC verdict onto the Elastic Security signal that raised the alert."
    _credential_keys = _ELASTIC_KEYS


@apply_contract
class SentinelUpdateAlertDisposition(_DispositionWriteback):
    capability = "update_alert_disposition"
    vendor_id = "sentinel"
    description = "Write an AiSOC verdict onto the Microsoft Sentinel incident that raised the alert."
    _credential_keys = _SENTINEL_KEYS


@apply_contract
class QRadarUpdateAlertDisposition(_DispositionWriteback):
    capability = "update_alert_disposition"
    vendor_id = "qradar"
    description = "Write an AiSOC verdict onto the IBM QRadar offense that raised the alert."
    _credential_keys = _QRADAR_KEYS


@apply_contract
class DefenderUpdateAlertDisposition(_DispositionWriteback):
    capability = "update_alert_disposition"
    vendor_id = "defender"
    description = "Write an AiSOC verdict onto the Microsoft Defender alert that raised it."
    _credential_keys = _DEFENDER_IOC_KEYS


# ---------------------------------------------------------------------------
# Alert lifecycle — acknowledge and suppress
# ---------------------------------------------------------------------------
#
# Both executors have had Splunk, Elastic and Defender arms since Phase 3.3,
# sat in EXECUTOR_REGISTRY the whole time, and had no adapter here — so
# governed dispatch answered executor_not_found for working code, and the only
# route to it was the ActionType REST endpoint, which has no capability
# contract, no approval matrix and no autonomy policy in front of it.
#
# `alert_vendor` is pinned per arm for the same reason the writeback pins it:
# a tenant with two SIEMs configured would otherwise have the target chosen by
# whichever credential block `_ack_vendor` happens to check first. The pin is
# still verified against the credentials inside `siem._ack_vendor`, so pinning
# a vendor the tenant has not configured simulates rather than claiming an arm
# that could not have run.


class _AlertLifecycleAdapter(_LegacyExecutorAdapter):
    """Shared body for the ack / suppress vendor arms.

    Declares no ``capability`` and no ``vendor_id``: an intermediate class
    naming one without the other is graded by the action-contract gate as a
    half-declared executor. Each concrete arm below declares both.
    """

    requires_credentials = True

    async def execute(self, request: LiveActionRequest) -> LiveActionResult:
        pinned = {**request.params, "alert_vendor": self.vendor_id}
        return await super().execute(request.model_copy(update={"params": pinned}))

    def _summarise(self, output: dict[str, Any], status: LiveActionStatus) -> str:
        alert_id = output.get("alert_id") or ""
        verb = self.capability.replace("_", " ")
        if status == LiveActionStatus.FAILED:
            return f"Failed to {verb} {self.vendor_id} finding {alert_id}".strip()
        if status == LiveActionStatus.SIMULATED:
            return f"Simulated {verb} on {self.vendor_id} finding {alert_id}".strip()
        return f"{verb.capitalize()} on {self.vendor_id} finding {alert_id}".strip()


class _AckAlert(_AlertLifecycleAdapter):
    _legacy_executor = AckAlertExecutor()
    _legacy_action_type = ActionType.ACK_ALERT


class _SuppressAlert(_AlertLifecycleAdapter):
    _legacy_executor = SuppressAlertExecutor()
    _legacy_action_type = ActionType.SUPPRESS_ALERT


@apply_contract
class SplunkAckAlert(_AckAlert):
    capability = "ack_alert"
    vendor_id = "splunk"
    description = "Acknowledge a Splunk ES notable and assign it to AiSOC."
    _credential_keys = _SPLUNK_KEYS


@apply_contract
class ElasticAckAlert(_AckAlert):
    capability = "ack_alert"
    vendor_id = "elastic"
    description = "Acknowledge an Elastic Security signal."
    _credential_keys = _ELASTIC_KEYS


@apply_contract
class DefenderAckAlert(_AckAlert):
    capability = "ack_alert"
    vendor_id = "defender"
    description = "Acknowledge a Microsoft Defender alert and assign it."
    _credential_keys = _DEFENDER_IOC_KEYS


@apply_contract
class SplunkSuppressAlert(_SuppressAlert):
    capability = "suppress_alert"
    vendor_id = "splunk"
    description = "Close a Splunk ES notable event."
    _credential_keys = _SPLUNK_KEYS


@apply_contract
class ElasticSuppressAlert(_SuppressAlert):
    capability = "suppress_alert"
    vendor_id = "elastic"
    description = "Close an Elastic Security signal."
    _credential_keys = _ELASTIC_KEYS


@apply_contract
class DefenderSuppressAlert(_SuppressAlert):
    capability = "suppress_alert"
    vendor_id = "defender"
    description = "Resolve a Microsoft Defender alert with a classification."
    _credential_keys = _DEFENDER_IOC_KEYS


# ---------------------------------------------------------------------------
# Phase B2 — previously-unregistered vendor adapters.
#
# The legacy executors already speak these vendors (they pick the client at
# call time from which credential block is present), but the live-action
# registry had no (vendor, capability) entry for them — so the agent layer
# could never plan against SentinelOne / Entra / GWS / PAN-OS / FortiGate /
# Cloudflare / Jira / ServiceNow / PagerDuty / Slack. Registering them here
# (with the exact credential keys their client builders read) completes the
# discovery surface; the credential_resolver maps connector auth_config onto
# these keys.
# ---------------------------------------------------------------------------


@apply_contract
class SentinelOneIsolateHost(_LegacyExecutorAdapter):
    vendor_id = "sentinelone"
    capability = "isolate_host"
    description = "Disconnect an endpoint from the network on SentinelOne."
    requires_credentials = True
    _legacy_executor = IsolateHostExecutor()
    _legacy_action_type = ActionType.ISOLATE_HOST
    _credential_keys = ("s1_console_url", "s1_api_token")


@apply_contract
class EntraDisableUser(_LegacyExecutorAdapter):
    vendor_id = "azure_entra"
    capability = "disable_user"
    description = "Disable a user account in Microsoft Entra ID."
    requires_credentials = True
    _legacy_executor = DisableUserExecutor()
    _legacy_action_type = ActionType.DISABLE_USER
    _credential_keys = ("azure_tenant_id", "azure_client_id", "azure_client_secret")


@apply_contract
class GoogleWorkspaceDisableUser(_LegacyExecutorAdapter):
    vendor_id = "google_workspace"
    capability = "disable_user"
    description = "Suspend a user account in Google Workspace."
    requires_credentials = True
    _legacy_executor = DisableUserExecutor()
    _legacy_action_type = ActionType.DISABLE_USER
    _credential_keys = ("gws_service_account_key", "gws_subject_email")


@apply_contract
class PanOsBlockIP(_LegacyExecutorAdapter):
    vendor_id = "panos"
    capability = "block_ip"
    description = "Block an IP on a Palo Alto NGFW via a dynamic address group tag."
    requires_credentials = True
    _legacy_executor = BlockIPExecutor()
    _legacy_action_type = ActionType.BLOCK_IP
    _credential_keys = ("panos_host", "panos_api_key", "panos_tag")


@apply_contract
class FortiGateBlockIP(_LegacyExecutorAdapter):
    vendor_id = "fortigate"
    capability = "block_ip"
    description = "Block an IP on a FortiGate firewall via an address group."
    requires_credentials = True
    _legacy_executor = BlockIPExecutor()
    _legacy_action_type = ActionType.BLOCK_IP
    _credential_keys = ("fgt_host", "fgt_api_token", "fgt_address_group")


@apply_contract
class CloudflareBlockIP(_LegacyExecutorAdapter):
    vendor_id = "cloudflare"
    capability = "block_ip"
    description = "Block an IP at the Cloudflare edge (zone firewall access rule)."
    requires_credentials = True
    _legacy_executor = BlockIPExecutor()
    _legacy_action_type = ActionType.BLOCK_IP
    _credential_keys = ("cf_api_token", "cf_zone_id")


@apply_contract
class JiraCreateTicket(_LegacyExecutorAdapter):
    vendor_id = "jira"
    capability = "create_ticket"
    description = "Create a Jira issue for the incident."
    requires_credentials = True
    _legacy_executor = CreateTicketExecutor()
    _legacy_action_type = ActionType.CREATE_TICKET
    _credential_keys = ("jira_base_url", "jira_email", "jira_api_token")


@apply_contract
class ServiceNowCreateTicket(_LegacyExecutorAdapter):
    vendor_id = "servicenow"
    capability = "create_ticket"
    description = "Create a ServiceNow incident record."
    requires_credentials = True
    _legacy_executor = CreateTicketExecutor()
    _legacy_action_type = ActionType.CREATE_TICKET
    _credential_keys = ("snow_instance_url", "snow_username", "snow_password")


@apply_contract
class PagerDutyCreateTicket(_LegacyExecutorAdapter):
    vendor_id = "pagerduty"
    capability = "create_ticket"
    description = "Trigger a PagerDuty incident (Events API v2)."
    requires_credentials = True
    _legacy_executor = CreateTicketExecutor()
    _legacy_action_type = ActionType.CREATE_TICKET
    _credential_keys = ("pd_routing_key",)


@apply_contract
class SlackNotify(_LegacyExecutorAdapter):
    """Post a notification to Slack through an incoming webhook.

    API reference: https://api.slack.com/messaging/webhooks

    Overrides ``execute`` for the same reason ``_ChatOpsVerify`` does, and it
    is the same defect wearing different clothes. The base class previews by
    stripping ``_credential_keys`` so the legacy executor falls into its
    simulation branch; ``NotifySlackExecutor`` has no simulation branch, so
    a stripped ``webhook_url`` took its no-webhook path — which, until this
    change, returned COMPLETED with ``message_sent: true``. Every dry run
    therefore reported a completed send.

    Fixing the executor to fail closed with no webhook (it now does) is
    necessary and not sufficient: a preview would then report a *failure*,
    which is equally untrue. Simulate here, before anything is stripped.
    """

    vendor_id = "slack"
    capability = "notify"
    description = "Post an incident notification to a Slack channel."
    requires_credentials = True
    _legacy_executor = NotifySlackExecutor()
    _legacy_action_type = ActionType.NOTIFY_SLACK
    _credential_keys = ("webhook_url",)

    async def execute(self, request: LiveActionRequest) -> LiveActionResult:
        if request.dry_run:
            message = str((request.params or {}).get("message") or "AiSOC playbook notification")
            return LiveActionResult(
                request_id=request.request_id,
                status=LiveActionStatus.SIMULATED,
                capability=self.capability,
                vendor_id=self.vendor_id,
                summary=f"would notify slack: {message[:120]}",
                details={"would_notify": "slack", "message": message},
            )
        return await super().execute(request)


# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Human-in-the-loop — ask the affected user, route the signed answer back
# ---------------------------------------------------------------------------
#
# ``ChatOpsVerifyExecutor`` worked and sat in ``EXECUTOR_REGISTRY`` with no
# adapter, because the only honest thing it can say — "the prompt went out and
# nobody has answered" — had no ``LiveActionStatus`` to land in, and
# ``_to_live_status`` folded it into SUCCEEDED. Registering it before
# AWAITING_COMPLETION existed would have reported an unanswered question as a
# completed action, which is worse than leaving it unreachable.
#
# ``transport`` is pinned per arm for the reason the SIEM arms pin
# ``alert_vendor``: otherwise the channel a prompt goes out on is decided by a
# default buried in the executor rather than by the caller's choice of vendor.
# Unlike those, there is no credential-ordering hazard to guard against — both
# transports authenticate with the same single ``webhook_url``, so the pin
# selects a message format, and a missing webhook still fails rather than
# silently choosing the other transport.


class _ChatOpsVerify(_LegacyExecutorAdapter):
    """Shared body for the ChatOps transports.

    Declares neither ``capability`` nor ``vendor_id``: an intermediate class
    naming one without the other is graded by the action-contract gate as a
    half-declared executor.
    """

    requires_credentials = True
    _legacy_executor = ChatOpsVerifyExecutor()
    _legacy_action_type = ActionType.CHATOPS_VERIFY
    _credential_keys = ("webhook_url", "bot_token")
    _transport: str = ""

    async def execute(self, request: LiveActionRequest) -> LiveActionResult:
        # The base class implements dry_run by stripping credentials so the
        # legacy executor falls into its simulation branch. This executor has
        # no such branch on purpose — its module docstring is explicit that an
        # unreachable transport is a hard failure, because an action whose
        # entire point is asking a person a question must not quietly not ask.
        # Stripping the webhook here would therefore report a preview as a
        # failure. Simulate in the adapter instead, before anything mints a
        # callback token or opens a socket.
        if request.dry_run:
            return LiveActionResult(
                request_id=request.request_id,
                status=LiveActionStatus.SIMULATED,
                capability=self.capability,
                vendor_id=self.vendor_id,
                summary=f"Simulated {self._transport} verification prompt to {request.target or 'the affected user'}",
                details={
                    "action": "chatops_verify",
                    "transport": self._transport,
                    "user_ref": request.params.get("user_ref") or request.target,
                    "note": "Simulation mode — dry run, no prompt was delivered and no callback token was minted.",
                },
            )
        pinned = {**request.params, "transport": self._transport}
        return await super().execute(request.model_copy(update={"params": pinned}))

    def _summarise(self, output: dict[str, Any], status: LiveActionStatus) -> str:
        user = output.get("user_ref") or ""
        if status == LiveActionStatus.FAILED:
            return f"Failed to send a {self._transport} verification prompt to {user}".strip()
        if status == LiveActionStatus.SIMULATED:
            return f"Simulated {self._transport} verification prompt to {user}".strip()
        ttl = output.get("expires_in_seconds")
        return f"Asked {user} to confirm on {self._transport}; awaiting their reply (expires in {ttl}s)".strip()


@apply_contract
class SlackChatOpsVerify(_ChatOpsVerify):
    capability = "chatops_verify"
    vendor_id = "slack"
    description = "Ask the affected user to confirm or deny activity via an interactive Slack prompt."
    _transport = "slack"


@apply_contract
class TeamsChatOpsVerify(_ChatOpsVerify):
    capability = "chatops_verify"
    vendor_id = "teams"
    description = "Ask the affected user to confirm or deny activity via a Microsoft Teams card."
    _transport = "teams"


# ---------------------------------------------------------------------------
# Mailbox remediation (depth 7.1)
# ---------------------------------------------------------------------------
#
# Ten adapters over the five verbs in `app.executors.mailbox`. The legacy
# executors are vendor-agnostic — `ActionType` is, and the post-action
# verifier is keyed by it — so each adapter pins its vendor into the request
# and the executor honours the pin **only when that vendor's credentials are
# present**. Honouring a pin blindly is the defect that had a dry run call a
# customer's Splunk; here it would act on the wrong tenant's mail.
#
# `_credential_keys` is imported from the executor module rather than
# retyped, so the dry-run strip and the client factory read one list.


class _MailboxAdapter(_LegacyExecutorAdapter):
    """Pin the vendor, refuse a preview before any client is built.

    The dry-run override is not redundant with `_LegacyExecutorAdapter`'s
    credential strip. That strip works by making the legacy executor fall
    through to a simulation branch, and these executors deliberately have no
    simulation branch: a purge that did not happen must never be reported as
    one that did. Returning SIMULATED here, before a client exists, says what
    is true — nothing was read and nothing was changed — and the step grader
    counts `simulated` as a failure to execute, which is correct.
    """

    _vendor_pin: str = ""

    async def execute(self, request: LiveActionRequest) -> LiveActionResult:
        if request.dry_run:
            return LiveActionResult(
                request_id=request.request_id,
                status=LiveActionStatus.SIMULATED,
                capability=self.capability,
                vendor_id=self.vendor_id,
                summary=f"would {self.capability.replace('_', ' ')} for {request.target or 'the named mailbox'}",
                details={
                    "would_run": self.capability,
                    "mailbox": request.target,
                    "internet_message_id": (request.params or {}).get("internet_message_id", ""),
                    "executed": False,
                },
            )
        pinned = {**(request.params or {}), "alert_vendor": self._vendor_pin}
        return await super().execute(request.model_copy(update={"params": pinned}))

    def _summarise(self, output: dict[str, Any], status: LiveActionStatus) -> str:
        # The executors write a summary that states the scope of what they
        # did — "per-mailbox rule, not a tenant-wide block" — and the base
        # class's generic "<verb> <target>" would drop exactly that.
        return str(output.get("summary") or super()._summarise(output, status))


@apply_contract
class M365PurgeEmail(_MailboxAdapter):
    vendor_id = M365
    capability = "purge_email"
    description = "Soft-delete a message from one Microsoft 365 mailbox (recoverable items)."
    requires_credentials = True
    _legacy_executor = PurgeEmailExecutor()
    _legacy_action_type = ActionType.PURGE_EMAIL
    _credential_keys = M365_CLIENT_PARAM_KEYS
    _vendor_pin = M365


@apply_contract
class M365RestoreEmail(_MailboxAdapter):
    vendor_id = M365
    capability = "restore_email"
    description = "Move a soft-deleted message back into a Microsoft 365 mailbox folder."
    requires_credentials = True
    _legacy_executor = RestoreEmailExecutor()
    _legacy_action_type = ActionType.RESTORE_EMAIL
    _credential_keys = M365_CLIENT_PARAM_KEYS
    _vendor_pin = M365


@apply_contract
class M365BlockSender(_MailboxAdapter):
    vendor_id = M365
    capability = "block_sender"
    description = "Add an inbox rule deleting future mail from a sender, in one mailbox."
    requires_credentials = True
    _legacy_executor = BlockSenderExecutor()
    _legacy_action_type = ActionType.BLOCK_SENDER
    _credential_keys = M365_CLIENT_PARAM_KEYS
    _vendor_pin = M365


@apply_contract
class M365UnblockSender(_MailboxAdapter):
    vendor_id = M365
    capability = "unblock_sender"
    description = "Remove the inbox rule block_sender created."
    requires_credentials = True
    _legacy_executor = UnblockSenderExecutor()
    _legacy_action_type = ActionType.UNBLOCK_SENDER
    _credential_keys = M365_CLIENT_PARAM_KEYS
    _vendor_pin = M365


@apply_contract
class MimecastBlockSenderOrg(_MailboxAdapter):
    vendor_id = "mimecast"
    capability = "block_sender_org"
    description = "Create an organisation-wide Blocked Senders policy on the Mimecast gateway — every mailbox, future mail, by policy."
    requires_credentials = True
    _legacy_executor = BlockSenderOrgExecutor()
    _legacy_action_type = ActionType.BLOCK_SENDER_ORG
    _credential_keys = ("mimecast_client_id", "mimecast_client_secret")
    _vendor_pin = "mimecast"


@apply_contract
class MimecastUnblockSenderOrg(_MailboxAdapter):
    vendor_id = "mimecast"
    capability = "unblock_sender_org"
    description = "Delete the Blocked Senders policy block_sender_org created."
    requires_credentials = True
    _legacy_executor = UnblockSenderOrgExecutor()
    _legacy_action_type = ActionType.UNBLOCK_SENDER_ORG
    _credential_keys = ("mimecast_client_id", "mimecast_client_secret")
    _vendor_pin = "mimecast"


@apply_contract
class GmailPurgeEmail(_MailboxAdapter):
    vendor_id = GOOGLE_WORKSPACE
    capability = "purge_email"
    description = "Move a message to Trash in one Gmail mailbox."
    requires_credentials = True
    _legacy_executor = PurgeEmailExecutor()
    _legacy_action_type = ActionType.PURGE_EMAIL
    _credential_keys = GMAIL_CLIENT_PARAM_KEYS
    _vendor_pin = GOOGLE_WORKSPACE


@apply_contract
class GmailRestoreEmail(_MailboxAdapter):
    vendor_id = GOOGLE_WORKSPACE
    capability = "restore_email"
    description = "Take a message back out of Gmail Trash."
    requires_credentials = True
    _legacy_executor = RestoreEmailExecutor()
    _legacy_action_type = ActionType.RESTORE_EMAIL
    _credential_keys = GMAIL_CLIENT_PARAM_KEYS
    _vendor_pin = GOOGLE_WORKSPACE


@apply_contract
class GmailBlockSender(_MailboxAdapter):
    vendor_id = GOOGLE_WORKSPACE
    capability = "block_sender"
    description = "Add a Gmail filter trashing future mail from a sender, in one mailbox."
    requires_credentials = True
    _legacy_executor = BlockSenderExecutor()
    _legacy_action_type = ActionType.BLOCK_SENDER
    _credential_keys = GMAIL_CLIENT_PARAM_KEYS
    _vendor_pin = GOOGLE_WORKSPACE


@apply_contract
class GmailUnblockSender(_MailboxAdapter):
    vendor_id = GOOGLE_WORKSPACE
    capability = "unblock_sender"
    description = "Remove the Gmail filter block_sender created."
    requires_credentials = True
    _legacy_executor = UnblockSenderExecutor()
    _legacy_action_type = ActionType.UNBLOCK_SENDER
    _credential_keys = GMAIL_CLIENT_PARAM_KEYS
    _vendor_pin = GOOGLE_WORKSPACE


# ---------------------------------------------------------------------------
# Registration entry point
# ---------------------------------------------------------------------------


_BUILTIN_ADAPTERS: tuple[type[LiveActionExecutor], ...] = (
    # share revocation across the four file-sharing estates.
    GoogleDriveRevokeFileShare,
    M365RevokeFileShare,
    BoxRevokeFileShare,
    DropboxRevokeFileShare,
    # Read-only investigation verbs. Registered first because they are
    # the ones an agent should reach for before anything below them.
    CrowdStrikeGetHost,
    CrowdStrikeGetDetections,
    DefenderGetHost,
    OktaGetUserActivity,
    VelociraptorGetForensicCollection,
    # Gap-closure Phase 4.2. Three read verbs with one vendor arm each is a
    # CrowdStrike-and-Okta surface, not a vendor-read surface: a tenant on
    # SentinelOne and Entra ID had the same investigation reach as a tenant
    # with no EDR at all, because dispatch answered executor_not_found, which
    # reads as a broken deployment rather than as a capability nobody wrote.
    SentinelOneGetHost,
    SentinelOneGetDetections,
    DefenderGetDetections,
    EntraGetUserActivity,
    GoogleWorkspaceGetUserActivity,
    AWSLookupCloudAudit,
    ExtraHopLookupNetworkDevice,
    ExtraHopLookupNetworkFlows,
    DefenderLookupEndpointTelemetry,
    # Depth 7.1. The read every mailbox-remediation verb depends on: a
    # purge takes a per-mailbox message id, and only a search maps one
    # internet message id onto the mailboxes holding a copy.
    M365SearchMailboxes,
    GmailSearchMailboxes,
    # Rollback for the most disruptive action, which had no executor.
    CrowdStrikeUnisolateHost,
    DefenderUnisolateHost,
    # Vendor breadth: capabilities the clients already implemented and
    # the registry could not reach. SentinelOne exposed seven
    # operations and one was wired; Entra six and one.
    *VENDOR_BREADTH_EXECUTORS,
    *EDGE_RULE_EXECUTORS,
    # Wave-2 Phase 6.1 (depth 5.5). Cloud, SaaS, code-platform and gateway
    # containment: the half of the estate where the response surface
    # stopped at "open a ticket for the cloud team".
    *CLOUD_SAAS_EXECUTORS,
    # Wave-2 Phase 7.5 (depth 6.6). The AI inventory could score a
    # provider key's exposure and nothing could act on it, so a key found
    # in a public repository was a finding with a recommendation.
    *AI_ESTATE_EXECUTORS,
    # Endpoint
    CrowdStrikeIsolateHost,
    DefenderIsolateHost,
    CrowdStrikeQuarantineFile,
    CrowdStrikeKillProcess,
    CrowdStrikeRunScript,
    DefenderRunAVScan,
    # Evidence acquisition: an ActionType the agent proposes on the C2 /
    # exfiltration path, which had no executor anywhere.
    DefenderCaptureForensics,
    VelociraptorCaptureForensics,
    # Identity (Okta)
    OktaDisableUser,
    OktaResetPassword,
    OktaSuspendSession,
    OktaForceMFA,
    # Network
    AwsSecurityGroupBlockIP,
    AwsSecurityGroupAllowIP,
    GenericBlockDomain,
    # SIEM
    SplunkSearchSIEM,
    ElasticSearchSIEM,
    SplunkCreateNotable,
    SplunkSyncDetectionRule,
    ElasticSyncDetectionRule,
    ElasticUpdateWatcher,
    DefenderBlockIOC,
    # Two-way SIEM loop
    SplunkUpdateAlertDisposition,
    ElasticUpdateAlertDisposition,
    SentinelUpdateAlertDisposition,
    QRadarUpdateAlertDisposition,
    DefenderUpdateAlertDisposition,
    # Alert lifecycle: executors that existed with three vendor arms each and
    # were unreachable through governed dispatch.
    SplunkAckAlert,
    ElasticAckAlert,
    DefenderAckAlert,
    SplunkSuppressAlert,
    ElasticSuppressAlert,
    DefenderSuppressAlert,
    # Phase B2 — previously-unregistered vendors
    SentinelOneIsolateHost,
    EntraDisableUser,
    GoogleWorkspaceDisableUser,
    PanOsBlockIP,
    FortiGateBlockIP,
    CloudflareBlockIP,
    JiraCreateTicket,
    ServiceNowCreateTicket,
    PagerDutyCreateTicket,
    # Human-in-the-loop: a working executor whose honest "not answered yet"
    # had no status to land in until AWAITING_COMPLETION existed.
    SlackChatOpsVerify,
    TeamsChatOpsVerify,
    # Depth 5.1. `notify` had one arm and the playbook engine reached none of
    # them, so all 63 notify steps in the shipped packs delivered nothing.
    SlackNotify,
    *NOTIFY_ARMS,
    # Depth 5.1. The engine's osquery handler imported clients that live here,
    # so it raised in every agents image. Same verb, run where its clients and
    # its credentials are.
    *OSQUERY_ARMS,
    # Depth 7.1. A phishing response that could block the sender's domain at
    # the firewall and could not remove the message it arrived in.
    # Registered like every other arm, so discovery lists them and the
    # console can say the verb exists, and refused at execute() unless
    # AISOC_FEATURE_MAILBOX_REMEDIATION is set. Gating registration instead
    # would make a disabled deployment answer executor_not_found, which
    # reads as a missing integration rather than as a deliberate setting.
    M365PurgeEmail,
    M365RestoreEmail,
    M365BlockSender,
    M365UnblockSender,
    MimecastBlockSenderOrg,
    MimecastUnblockSenderOrg,
    GmailPurgeEmail,
    GmailRestoreEmail,
    GmailBlockSender,
    GmailUnblockSender,
)


def register_builtin_executors(*, overwrite: bool = False) -> int:
    """Register every builtin adapter with the live-action registry.

    Idempotent when ``overwrite=True`` — useful in tests that want a
    clean baseline. In production, called once at app startup from
    ``main.py``. Returns the number of executors registered so the
    startup log can show ``"live_action.builtins_registered count=19"``.
    """
    count = 0
    for adapter_cls in _BUILTIN_ADAPTERS:
        registry.register_executor(adapter_cls(), source="builtin", overwrite=overwrite)
        count += 1
    logger.info("live_action.builtins_registered", count=count)
    gaps = matrix_gaps((d.vendor_id, d.capability) for d in registry.list_descriptors())
    if gaps:
        logger.warning("live_action.cloud_matrix_incomplete", missing=gaps)
    return count
