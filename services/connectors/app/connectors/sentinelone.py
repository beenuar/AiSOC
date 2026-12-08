"""
SentinelOne connector.
Fetches threat detections from the SentinelOne Management Console API.
"""

from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog

from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field
from app.workforce import DeviceRecord

logger = structlog.get_logger()

_PER_PAGE = 100
# Bound on pages per poll so a misbehaving cursor cannot loop forever.
_MAX_PAGES = 50

# Vulnerability (Application Risk) pull. Live behaviour forced every choice here:
#   * No delta window: the vendor's published time filters are
#     ``riskUpdatedDate__gte`` / ``detectionDate__gte`` (``updatedAt``/
#     ``createdAt`` are "Unknown field"), but a clock-derived window with no
#     checkpoint is this platform's recorded data-loss class, and ``sortBy``
#     does not surface the worst first either (``baseScore`` desc sorts NULL
#     scores to the top). So the sweep re-reads the *high-value subset* whole
#     each poll, filtered with ``severities`` — the one value lever that is not
#     SKU-gated (unlike ``exploitedInTheWild``, Singularity Vulnerability
#     Management only). The values are UPPER-CASED, the API's own casing.
#   * CRITICAL is pulled before HIGH so criticals are never starved by the cap
#     when a site holds more high-value findings than one poll should write.
#   * Large pages time out (``limit=1000`` hung >400s); 100 is reliable.
#   * The endpoint is ~40–60% flaky with transient 500s that succeed on retry,
#     so a page is retried rather than abandoning the sweep.
_VULN_PER_PAGE = 100
_MAX_VULN_PAGES = 30
_VULN_PAGE_RETRIES = 3
_VULN_RETRY_BACKOFF_S = 1.0
#: The high-value severities to ingest, in priority order (the API spells them
#: upper-case). Medium/Low are the long low-value tail and are left out.
_VULN_SEVERITIES = ("CRITICAL", "HIGH")
#: Per-poll ceiling, mirroring ``app.vulnerabilities.MAX_FINDINGS_PER_SYNC`` — the
#: sync truncates past it anyway, so stop fetching there rather than paging a
#: huge site to no effect. CRITICAL-first means the kept rows are the worst ones.
_VULN_FETCH_CAP = 2000

# Device inventory (managed agents). The ``/agents`` endpoint is a full
# snapshot per poll — inventory, not a delta stream — so the sweep re-reads the
# whole site each time; the upsert keyed by ``(tenant, connector, external_id)``
# makes a re-read idempotent. Large pages are reliable here (unlike the Risk
# endpoint), so a 1000-row page keeps a big site to ~tens of requests; the page
# cap only guards against a cursor that never terminates.
_DEVICE_PER_PAGE = 1000
_MAX_DEVICE_PAGES = 60

_SEVERITY_MAP = {
    "Undefined": "info",
    "Info": "info",
    "Low": "low",
    "Medium": "medium",
    "High": "high",
    # SentinelOne natively ships a ``Critical`` severity. Preserve it on the
    # AiSOC side so P1 EDR detections stay in the dedicated critical band
    # rather than getting collapsed into ``high``.
    "Critical": "critical",
}

# ``threatInfo.confidenceLevel`` is the agent's verdict, not a severity
# ladder: the API reports ``malicious`` or ``suspicious``. None of the keys
# above can match it, so without this map every threat landed on the
# ``medium`` default and a malicious detection ranked level with a
# suspicious one.
_CONFIDENCE_SEVERITY = {
    "malicious": "high",
    "suspicious": "medium",
}


def _severity(confidence: Any) -> str:
    value = str(confidence or "")
    return _CONFIDENCE_SEVERITY.get(value.lower()) or _SEVERITY_MAP.get(value, "medium")


_HEX = re.compile(r"\A[a-f0-9]+\Z")


def _hex(value: Any, length: int) -> str:
    """A validated, lower-cased hash of exactly ``length`` hex chars, or ``""``.

    The hash is the one IOC a SentinelOne threat carries on nearly every
    detection, and it is emitted under the canonical-envelope keys the pipeline
    already types as a hash (``sha256`` / ``sha1`` / ``md5``). Validation keeps a
    placeholder like ``"N/A"`` or an empty behavioural detection from becoming a
    bogus indicator — an absent hash is empty, never a guess.
    """
    s = str(value or "").strip().lower()
    return s if len(s) == length and _HEX.match(s) else ""


# The Application Risk endpoint reports severity UPPER-CASED (``LOW``, ``HIGH``,
# ``CRITICAL`` — observed live), not the title-case the threat stream uses. The
# threat-side ``_severity`` / ``_SEVERITY_MAP`` miss those and silently default
# every risk to ``medium``, so vulnerability severity is mapped case-insensitively
# here against the five-tier ladder; an unrecognised value is ``info`` (honest
# low) rather than a fabricated ``medium``.
_VULN_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "none": "info",
    "undefined": "info",
    "info": "info",
    "informational": "info",
}


def _vuln_severity(value: Any) -> str:
    return _VULN_SEVERITY.get(str(value or "").strip().lower(), "info")


# SentinelOne reports no single "agent health" field; it reports a set of
# booleans. This folds them into one honest token by precedence — each input is
# a real reported state, so the result is a faithful summary, not a guess. A
# device that reports none of these signals is ``None`` (not "healthy").
_HEALTH_SIGNALS = ("isActive", "isUpToDate", "infected", "isDecommissioned", "isUninstalled")


def _agent_health(agent: dict[str, Any]) -> str | None:
    if all(agent.get(k) is None for k in _HEALTH_SIGNALS):
        return None
    if agent.get("infected"):
        return "infected"
    if agent.get("isDecommissioned") or agent.get("isUninstalled"):
        return "decommissioned"
    if agent.get("isActive") is False:
        return "inactive"
    if agent.get("isUpToDate") is False:
        return "outdated"
    return "healthy"


def _mitre_techniques(raw: dict[str, Any]) -> list[str]:
    """ATT&CK technique IDs from a threat's ``indicators[].tactics[].techniques[]``.

    SentinelOne nests ATT&CK here, not in a top-level field, so the ingest
    normaliser (which scans top-level keys) never saw it and every S1 alert
    reached triage with no techniques. Lifting them onto the envelope's
    ``mitre_techniques`` lets the existing projection carry them through.

    Deduped and sorted for a stable envelope. Fully defensive: a malformed
    indicator (missing tactics/techniques, a technique with no id, a non-dict
    entry) is skipped, never raised — a schema quirk must not cost a poll.
    """
    ids: set[str] = set()
    for indicator in raw.get("indicators") or []:
        if not isinstance(indicator, dict):
            continue
        for tactic in indicator.get("tactics") or []:
            if not isinstance(tactic, dict):
                continue
            for technique in tactic.get("techniques") or []:
                if not isinstance(technique, dict):
                    continue
                tid = str(technique.get("id") or "").strip()
                if tid:
                    ids.add(tid)
    return sorted(ids)


class SentinelOneConnector(BaseConnector):
    connector_id = "sentinelone"
    connector_name = "SentinelOne"
    connector_category = "edr"

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        # Response actions are executed by services/actions SentinelOneClient
        # (contain_host / lift_containment / quarantine_file are all live). PID
        # kill + run_script are unsupported by the S1 API, so they're omitted.
        return (
            Capability.PULL_ALERTS,
            # Application Risk findings (per-endpoint CVE state) → the scheduler
            # detects `fetch_vulnerability_findings` and materialises them into
            # `asset_vulnerabilities` (+ `assets`), not the alert stream.
            Capability.PULL_VULNERABILITIES,
            # Managed-agent inventory (`fetch_devices`) → the scheduler
            # materialises it into `workforce_devices` (owner/OS/encryption/
            # EDR agent health), reconciled device state, not the alert stream.
            Capability.PULL_DEVICE_INVENTORY,
            Capability.ISOLATE_HOST,
            Capability.UNISOLATE_HOST,
            Capability.QUARANTINE_FILE,
        )

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description="SentinelOne threat detections via the Management Console API.",
            docs_url="/docs/connectors/sentinelone",
            fields=[
                Field("api_token", "secret", "API Token"),
                Field(
                    "base_url",
                    "string",
                    "Base URL",
                    placeholder="https://usea1-partners.sentinelone.net",
                ),
                Field(
                    "site_id",
                    "string",
                    "Site ID",
                    required=True,
                    help_text=(
                        "Required. One AiSOC tenant = one SentinelOne site. The token is "
                        "account-scoped and spans every site (customer); without a site "
                        "the poll would pull every customer's threats and CVEs under this "
                        "one tenant, breaking isolation. Configure one connector per site."
                    ),
                ),
            ],
        )

    def __init__(self, api_token: str, base_url: str, site_id: str | None = None):
        self._api_token = api_token
        self._base_url = base_url.rstrip("/")
        self._site_id = site_id or None

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"APIToken {self._api_token}",
            "Accept": "application/json",
        }

    async def test_connection(self) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(
                    f"{self._base_url}/web/api/v2.1/system/info",
                    headers=self._headers(),
                )
                resp.raise_for_status()
                return {"success": True, "connector": self.connector_id}
        except Exception as exc:
            logger.warning("sentinelone.test_connection.failed", error=str(exc))
            return {"success": False, "connector": self.connector_id, "error": str(exc)}

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        # The token is account-scoped and spans every site (customer). Polling
        # without a site pulls every customer's threats under this one tenant —
        # a cross-tenant leak. Refuse rather than mis-attribute; the site is a
        # required config field, so this only trips a mis-provisioned instance.
        if not self._site_id:
            logger.error("sentinelone.fetch_alerts.no_site_scope", connector_id=self.connector_id)
            return []
        since = (datetime.now(UTC) - timedelta(seconds=since_seconds)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
        params: dict[str, Any] = {
            "createdAt__gte": since,
            "limit": _PER_PAGE,
            "siteIds": self._site_id,
        }

        threats: list[dict[str, Any]] = []
        async with httpx.AsyncClient(timeout=30.0) as client:
            # The threats endpoint is cursor-paginated. Reading only the first
            # page dropped every threat past the 100th in a poll window, and the
            # next poll's window starts later, so those threats were never read.
            for _ in range(_MAX_PAGES):
                resp = await client.get(
                    f"{self._base_url}/web/api/v2.1/threats",
                    headers=self._headers(),
                    params=params,
                )
                resp.raise_for_status()
                body = resp.json()
                page = body.get("data") or []
                threats.extend(page)
                cursor = (body.get("pagination") or {}).get("nextCursor")
                if not cursor or not page:
                    break
                params["cursor"] = cursor
            else:
                logger.warning("sentinelone.fetch_alerts.page_cap_reached", pages=_MAX_PAGES, threats=len(threats))

        return [self.normalize(t) for t in threats]

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        threat_info = raw.get("threatInfo", {})
        agent_info = raw.get("agentRealtimeInfo", {}) or raw.get("agentDetectionInfo", {})

        return {
            "source": self.connector_id,
            "external_id": raw.get("id", ""),
            "title": threat_info.get("threatName", "SentinelOne Threat"),
            "description": (
                f"{threat_info.get('classification', 'unknown')} — "
                f"{threat_info.get('threatName', 'unknown')} on "
                f"{agent_info.get('agentComputerName', 'unknown')}"
            ),
            "severity": _severity(threat_info.get("confidenceLevel")),
            "src_ip": agent_info.get("agentIpV4", agent_info.get("externalIp")),
            "hostname": agent_info.get("agentComputerName"),
            "actor": threat_info.get("processUser"),
            # The file hash is the primary IOC on a SentinelOne detection; it is
            # present on nearly every threat and was previously dropped into
            # raw_event only. Lift it so it is enriched, swept and scored.
            "sha256": _hex(threat_info.get("sha256"), 64),
            "sha1": _hex(threat_info.get("sha1"), 40),
            "md5": _hex(threat_info.get("md5"), 32),
            # ATT&CK techniques S1 tagged, lifted from the nested indicators so
            # the ingest normaliser's top-level projection carries them to the
            # alert and triage no longer reports "no MITRE techniques mapped".
            "mitre_techniques": _mitre_techniques(raw),
            "raw_event": raw,
            "created_at": threat_info.get("createdAt"),
        }

    def normalize_vulnerability(self, row: dict[str, Any]) -> dict[str, Any] | None:
        """Project one Application-Risk row (endpoint × CVE) into the
        :func:`app.vulnerabilities.sync_findings` finding shape.

        Returns ``None`` for a row without a CVE or an endpoint — the two
        fields ``sync_findings`` would refuse anyway — so the row is dropped
        here at the boundary rather than shipped downstream to fail.
        """
        cve = str(row.get("cveId") or "").strip().upper()
        hostname = (row.get("endpointName") or "").strip()
        if not cve.startswith("CVE-") or not hostname:
            return None

        raw_score = row.get("baseScore")
        try:
            cvss = float(raw_score) if raw_score not in (None, "") else None
        except (TypeError, ValueError):
            # A placeholder like "N/A" must not crash the poll or masquerade as
            # a score. Absent is the truth.
            cvss = None

        app = (row.get("applicationName") or "").strip()
        version = (row.get("applicationVersion") or "").strip()
        title = f"{app} {version}".strip() + f": {cve}" if app else cve

        return {
            "cve_id": cve,
            "hostname": hostname,
            # The risks row carries no IP; a /agents join could add it later.
            "ip_address": None,
            "severity": _vuln_severity(row.get("severity")),
            "cvss_score": cvss,
            "title": title,
            "source": self.connector_id,
            "external_id": str(row.get("id") or "") or None,
        }

    async def fetch_vulnerability_findings(self) -> list[dict[str, Any]]:
        """Pull per-endpoint CVE findings from the Application Risk endpoint.

        One row per (endpoint, CVE), mapped to the sync shape so the scheduler
        materialises ``assets`` + ``asset_vulnerabilities`` — reconciled
        inventory (CVE↔asset), deliberately NOT the alert stream.

        Scoped by the configured site (mandatory): the token spans every
        site/customer, and an account-wide read both 500s at scale (millions of
        rows) and would mix tenants. No delta window is used — a clock-derived
        window with no checkpoint is this platform's recorded data-loss class,
        and no sort surfaces the worst first — so the sweep instead *filters to
        the high-value subset* — ``severities=CRITICAL`` then ``HIGH`` — and
        stops at the per-poll cap. CRITICAL is swept first so it is never
        crowded out of the cap by a site's HIGH volume. Re-reads are idempotent
        (sync keys by ``(tenant, asset, cve, source)`` and only moves
        ``last_found``). A transient 500 (the endpoint is flaky) retries with
        backoff rather than abandoning the sweep.
        """
        if not self._site_id:
            logger.error("sentinelone.vulnerability_findings.no_site_scope", connector_id=self.connector_id)
            return []

        findings: list[dict[str, Any]] = []
        url = f"{self._base_url}/web/api/v2.1/application-management/risks"
        async with httpx.AsyncClient(timeout=60.0) as client:
            for severity in _VULN_SEVERITIES:
                if len(findings) >= _VULN_FETCH_CAP:
                    break
                params: dict[str, Any] = {
                    "siteIds": self._site_id,
                    "severities": severity,
                    "limit": _VULN_PER_PAGE,
                }
                for _ in range(_MAX_VULN_PAGES):
                    body = await self._get_risk_page(client, url, params)
                    if body is None:
                        # The page kept 500ing through its retries. Move on with
                        # what we have; the next poll re-reads this severity.
                        logger.warning(
                            "sentinelone.vulnerability_findings.page_failed",
                            severity=severity,
                            have=len(findings),
                        )
                        break
                    for row in body.get("data") or []:
                        if isinstance(row, dict):
                            finding = self.normalize_vulnerability(row)
                            if finding is not None:
                                findings.append(finding)
                    if len(findings) >= _VULN_FETCH_CAP:
                        break
                    cursor = (body.get("pagination") or {}).get("nextCursor")
                    if not cursor or not (body.get("data") or []):
                        break
                    params["cursor"] = cursor
                else:
                    logger.warning(
                        "sentinelone.vulnerability_findings.page_cap_reached",
                        severity=severity,
                        pages=_MAX_VULN_PAGES,
                        findings=len(findings),
                    )
        findings = findings[:_VULN_FETCH_CAP]
        logger.info("sentinelone.vulnerability_findings", findings=len(findings), site_id=self._site_id)
        return findings

    async def _get_risk_page(self, client: httpx.AsyncClient, url: str, params: dict[str, Any]) -> dict[str, Any] | None:
        """GET one risks page, retrying transient 500s with backoff.

        The Application Risk endpoint returns a 500 on roughly half of requests
        even for a valid site-scoped query, and the same request succeeds on a
        retry (observed live). Returns the parsed body, or ``None`` if every
        attempt 500'd. A non-500 error status still raises — that is a real
        problem (bad scope, auth), not the known flakiness.
        """
        for attempt in range(_VULN_PAGE_RETRIES):
            resp = await client.get(url, headers=self._headers(), params=params)
            if resp.status_code == 500:
                if attempt + 1 < _VULN_PAGE_RETRIES:
                    await asyncio.sleep(_VULN_RETRY_BACKOFF_S * (attempt + 1))
                continue
            resp.raise_for_status()
            body = resp.json()
            return body if isinstance(body, dict) else {}
        return None

    def normalize_device(self, agent: dict[str, Any]) -> DeviceRecord | None:
        """Project one SentinelOne agent into a :class:`DeviceRecord`.

        Returns ``None`` for an agent with no id — the field ``sync_workforce``
        would reject anyway — so the row is dropped at the boundary.
        """
        external_id = str(agent.get("id") or "").strip()
        if not external_id:
            return None

        encrypted = agent.get("encryptedApplications")
        return DeviceRecord(
            external_id=external_id,
            hostname=(agent.get("computerName") or "").strip() or None,
            # S1 reports ``lastLoggedInUserName`` ("DOMAIN\\user"), which is
            # neither an email nor a stable owner id. Leave owner fields empty
            # rather than fabricate an address the console never gave.
            owner_email=None,
            owner_external_id=None,
            # S1 is an EDR, not an MDM: it reports no policy-compliance state.
            # "unknown" is honest; deriving it from agent health would overload
            # the field with a different meaning.
            compliance_state="unknown",
            os_name=(agent.get("osName") or "").strip() or None,
            os_version=(agent.get("osRevision") or "").strip() or None,
            # Tri-state: only a real boolean sets it; a device S1 did not report
            # on is None, never a fabricated False (which reads as "unencrypted").
            encrypted=(encrypted if isinstance(encrypted, bool) else None),
            edr_agent_health=_agent_health(agent),
            serial_number=(str(agent.get("serialNumber") or "").strip() or None),
            last_seen=(str(agent.get("lastActiveDate") or "").strip() or None),
        )

    async def fetch_devices(self) -> list[DeviceRecord]:
        """Pull managed-agent inventory from ``/web/api/v2.1/agents``.

        One row per endpoint, mapped to :class:`DeviceRecord` so the scheduler
        materialises ``workforce_devices`` — reconciled device state (owner, OS,
        encryption, EDR agent health), deliberately NOT the alert stream.

        Scoped by the configured site (mandatory): the token spans every
        site/customer, and an account-wide read would mix tenants. A full
        snapshot is read each poll (inventory, not a delta); the upsert keyed by
        ``(tenant, connector, external_id)`` makes a re-read idempotent.
        """
        if not self._site_id:
            logger.error("sentinelone.fetch_devices.no_site_scope", connector_id=self.connector_id)
            return []

        records: list[DeviceRecord] = []
        url = f"{self._base_url}/web/api/v2.1/agents"
        params: dict[str, Any] = {"siteIds": self._site_id, "limit": _DEVICE_PER_PAGE}
        async with httpx.AsyncClient(timeout=60.0) as client:
            for _ in range(_MAX_DEVICE_PAGES):
                resp = await client.get(url, headers=self._headers(), params=params)
                resp.raise_for_status()
                body = resp.json()
                page = body.get("data") or []
                for agent in page:
                    if isinstance(agent, dict):
                        record = self.normalize_device(agent)
                        if record is not None:
                            records.append(record)
                cursor = (body.get("pagination") or {}).get("nextCursor")
                if not cursor or not page:
                    break
                params["cursor"] = cursor
            else:
                logger.warning(
                    "sentinelone.fetch_devices.page_cap_reached",
                    pages=_MAX_DEVICE_PAGES,
                    devices=len(records),
                )
        logger.info("sentinelone.fetch_devices", devices=len(records), site_id=self._site_id)
        return records
