"""Jamf Pro device context (requested in #356).

Jamf Pro is the inventory of record for a Mac fleet, so it answers the
question triage asks of every host in an alert: whose device is it, what is it
running, and is its disk encrypted. That is device context, the same contract
``microsoft_intune`` meets, and it lands in ``workforce_devices`` through
``fetch_devices()``. Jamf Pro has no security event stream to poll, so
``fetch_alerts`` returns nothing; the ``jamf-mdm`` plugin is the separate,
response-side integration.

Vendor reference, from the Jamf Pro API schema
(developer.jamf.com/jamf-pro/reference/get_v4-computers-inventory):

* ``GET {instance}/api/v4/computers-inventory`` with repeated ``section``
  parameters, ``page`` (from 0) and ``page-size`` (default 100). The answer is
  ``{"totalCount": n, "results": [...]}``. The v1 endpoint is deprecated.
* OAuth client credentials at ``{instance}/api/v1/oauth/token`` (Jamf Pro
  10.49 and later). The API client needs the **Read Computers** privilege and
  nothing else.

The fields read, by their documented names:

| Device context | Jamf Pro |
|---|---|
| host name | ``general.name`` |
| owner | ``userAndLocation.email``, ``userAndLocation.username`` |
| OS | ``operatingSystem.name``, ``operatingSystem.version`` |
| encryption | ``diskEncryption.bootPartitionEncryptionDetails.partitionFileVault2State`` |
| serial | ``hardware.serialNumber`` |
| last seen | ``general.lastContact`` |

Encryption keeps the tri-state ``DeviceRecord`` asks for. ``ENCRYPTED`` is
``True``; ``UNENCRYPTED`` and ``DECRYPTED`` are ``False``, a finding; every
in-between state (``ENCRYPTING``, ``RESTART_NEEDED``, ``INELIGIBLE``,
``UNKNOWN`` and the rest) is ``None``, because nobody can say yet.

Jamf Pro publishes no compliance verdict, so ``compliance_state`` stays
``unknown`` rather than one this connector would have to invent.
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import structlog

from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field
from app.workforce import DeviceRecord

logger = structlog.get_logger()

_SECTIONS = ("GENERAL", "HARDWARE", "USER_AND_LOCATION", "OPERATING_SYSTEM", "DISK_ENCRYPTION")
_PAGE_SIZE = 100
#: 200 pages of 100 is 20,000 computers. A fleet past that is read to this
#: bound and logged, rather than holding the poller indefinitely.
_MAX_PAGES = 200
_ENCRYPTED = {"ENCRYPTED": True, "UNENCRYPTED": False, "DECRYPTED": False}


def _text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


class JamfProConnector(BaseConnector):
    """Jamf Pro computer inventory as device context."""

    connector_id = "jamf_pro"
    connector_name = "Jamf Pro"
    connector_category = "mdm"

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description=(
                "Jamf Pro computer inventory as device context: owner, OS version, FileVault state and last contact for every managed Mac."
            ),
            docs_url="/docs/connectors/jamf-pro",
            fields=[
                Field(
                    "instance_url",
                    "string",
                    "Jamf Pro URL",
                    help_text="Your instance, e.g. https://yourcompany.jamfcloud.com.",
                ),
                Field(
                    "client_id",
                    "string",
                    "API client ID",
                    help_text="Settings → API roles and clients. The role needs only the Read Computers privilege.",
                ),
                Field("client_secret", "secret", "API client secret"),
            ],
        )

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        return (Capability.PULL_DEVICE_INVENTORY,)

    def __init__(self, instance_url: str, client_id: str, client_secret: str, transport: Any | None = None) -> None:
        self._base = instance_url.rstrip("/")
        self._client_id = client_id
        self._client_secret = client_secret
        self._transport = transport
        self._token: str | None = None
        self._token_expires_at = 0.0

    async def _access_token(self) -> str:
        # A minute of headroom, as in microsoft_intune: a token that expires
        # between the check and the call reads to an operator as a bad secret.
        if self._token and time.time() < self._token_expires_at - 60:
            return self._token
        async with httpx.AsyncClient(timeout=30.0, transport=self._transport) as client:
            response = await client.post(
                f"{self._base}/api/v1/oauth/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                },
            )
            response.raise_for_status()
            body = response.json()
        self._token = str(body["access_token"])
        self._token_expires_at = time.time() + float(body.get("expires_in") or 1200)
        return self._token

    async def test_connection(self) -> dict[str, Any]:
        try:
            token = await self._access_token()
            async with httpx.AsyncClient(timeout=15.0, transport=self._transport) as client:
                response = await client.get(
                    f"{self._base}/api/v4/computers-inventory",
                    headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                    params={"section": "GENERAL", "page": 0, "page-size": 1},
                )
            if response.status_code == 200:
                return {"success": True, "connector": self.connector_id}
            return {"success": False, "connector": self.connector_id, "error": f"HTTP {response.status_code}: {response.text[:200]}"}
        except Exception as exc:  # noqa: BLE001 - reported to the operator, not raised
            return {"success": False, "connector": self.connector_id, "error": str(exc)}

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        """No alerts. Jamf Pro reports device state, not security events."""
        return []

    async def fetch_devices(self) -> list[DeviceRecord]:
        token = await self._access_token()
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        params: list[tuple[str, str | int]] = [("section", s) for s in _SECTIONS]
        records: list[DeviceRecord] = []
        read = 0
        async with httpx.AsyncClient(timeout=30.0, transport=self._transport) as client:
            for page in range(_MAX_PAGES):
                response = await client.get(
                    f"{self._base}/api/v4/computers-inventory",
                    headers=headers,
                    params=[*params, ("page", page), ("page-size", _PAGE_SIZE)],
                )
                response.raise_for_status()
                body = response.json() or {}
                results = body.get("results") or []
                read += len(results)
                for computer in results:
                    record = self._to_record(computer)
                    if record is not None:
                        records.append(record)
                total = body.get("totalCount")
                if len(results) < _PAGE_SIZE or (isinstance(total, int) and read >= total):
                    break
            else:
                logger.warning("jamf_pro.page_bound_reached", pages=_MAX_PAGES, read=read)
        return records

    @staticmethod
    def _to_record(computer: dict[str, Any]) -> DeviceRecord | None:
        external_id = _text(computer.get("id"))
        if not external_id:
            return None
        general = computer.get("general") or {}
        user = computer.get("userAndLocation") or {}
        os_info = computer.get("operatingSystem") or {}
        hardware = computer.get("hardware") or {}
        boot = (computer.get("diskEncryption") or {}).get("bootPartitionEncryptionDetails") or {}
        state = str(boot.get("partitionFileVault2State") or "").strip().upper()
        email = _text(user.get("email"))
        return DeviceRecord(
            external_id=external_id,
            hostname=_text(general.get("name")),
            owner_email=email,
            owner_external_id=_text(user.get("username")),
            compliance_state="unknown",
            os_name=_text(os_info.get("name")),
            os_version=_text(os_info.get("version")),
            encrypted=_ENCRYPTED.get(state),
            serial_number=_text(hardware.get("serialNumber")),
            last_seen=_text(general.get("lastContact")),
        )
