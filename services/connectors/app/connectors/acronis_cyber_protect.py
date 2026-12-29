"""Acronis Cyber Protect Cloud: security alerts for the customer tenants an MSP maps.

Read-only. Acronis Cyber Protect Cloud is run by service providers for many
customers, and the API client an MSP creates at partner level can see every
customer below it (Acronis: an API client "can access only the tenant in which
it is created, and the child tenants of that tenant", and acts as an
administrator in all of them). So a partner credential is configured once and
one connector reads only the customer tenants named on it. An AiSOC tenant
receives exactly the alerts of the Acronis customers mapped to it:

* ``customer_tenant_ids`` names them. A partner credential with none named is
  refused, and the refusal lists the customers the credential can see, so the
  mapping is made by choosing from what is there rather than by guessing IDs.
* Every alert is requested with those IDs as the ``tenant`` filter, and every
  alert that comes back is checked against them again. One whose tenant is
  not on the list is dropped and counted, never delivered, so an API that
  widens its filter cannot move a customer's alerts into the wrong tenant.

APIs used, all on the configured data centre (``https://<dc>-cloud.acronis.com``):

* ``POST /api/2/idp/token`` with the client's credentials (HTTP Basic,
  ``grant_type=client_credentials``);
* ``GET /api/2/clients/{client_id}`` for the tenant the client belongs to,
  ``GET /api/2/tenants/{id}`` for its kind and ``GET /api/2/tenants/{id}/children``
  to list customers;
* ``GET /api/alert_manager/v1/alerts`` (scope ``alert_manager::viewer``).

The Alert Manager has no page cursor: ``limit`` caps a page and ``skip`` takes
alert IDs to leave out. So pages are read in ascending ``updated_at``, the next
page starts at the last alert's time (``ge``) and skips the IDs already read at
that instant, which can neither lose nor repeat an alert at a page boundary.
Times in its filters are Unix nanoseconds. The framework cursor
(``checkpoint_time_field``) drops what an overlapping poll reads again.

Severity: Acronis publishes ``ok``, ``information``, ``warning``, ``error`` and
``critical``; they map to info, info, medium, high and critical. Dismissed
alerts are not read (``show_deleted`` stays false).
"""

from __future__ import annotations

import re
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog

from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field

logger = structlog.get_logger()

_TOKEN_PATH = "/api/2/idp/token"
_ALERTS_PATH = "/api/alert_manager/v1/alerts"
_PAGE_SIZE = 500
#: Pages one poll reads. 50 x 500 is far above a normal window; the cap keeps
#: a misbehaving filter from spinning a poll forever, and reaching it is logged.
_MAX_PAGES = 50
#: Tenants listed when a partner credential names no customer, and walked in all.
_MAX_TENANTS = 2000
#: A data centre is `https://<name>.acronis.com`, nothing else.
_DATACENTRE = re.compile(r"^https://[a-z0-9-]+(\.[a-z0-9-]+)*\.acronis\.com$")
_SEVERITIES = {"ok": "info", "information": "info", "warning": "medium", "error": "high", "critical": "critical"}
#: Tenant kinds whose alerts are an end customer's: a customer and its units.
_CUSTOMER_KINDS = {"customer", "unit"}


class AcronisError(RuntimeError):
    """Acronis refused a step, with a message written for the operator."""


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _nanoseconds(value: str) -> int | None:
    """An ISO 8601 time as Unix nanoseconds, keeping up to nine fractional digits."""
    match = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?$", value or "")
    if not match:
        return None
    whole, fraction, zone = match.groups()
    try:
        moment = datetime.fromisoformat(whole + ("+00:00" if zone in (None, "Z") else zone))
    except ValueError:
        return None
    return int(moment.timestamp()) * 1_000_000_000 + int((fraction or "").ljust(9, "0") or 0)


def datacentre_url(value: str) -> str:
    """The configured data centre, refused unless it is an Acronis https host.

    The client secret is sent to this host, so it is held to Acronis's own
    domain and rebuilt from its parts: a path or query riding along is dropped.
    """
    raw = _text(value).rstrip("/")
    if not _DATACENTRE.match(raw.lower()):
        raise ValueError(
            f"datacenter_url {value!r} is not an Acronis data centre; use the address you sign in to, such as https://eu8-cloud.acronis.com"
        )
    return raw.lower()


def _tenant_ids(value: str) -> list[str]:
    ids: list[str] = []
    for part in re.split(r"[\s,]+", value or ""):
        if not part:
            continue
        try:
            ids.append(str(uuid.UUID(part)))
        except ValueError:
            raise ValueError(f"customer tenant ID {part!r} is not an Acronis tenant ID, which is a UUID") from None
    return sorted(set(ids))


class AcronisCyberProtectConnector(BaseConnector):
    connector_id = "acronis_cyber_protect"
    connector_name = "Acronis Cyber Protect Cloud"
    connector_category = "edr"

    #: Resumes on the alert's last update, with its ID breaking ties.
    checkpoint_time_field = ("updatedAt", "createdAt")
    checkpoint_id_field = ("id",)

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description=(
                "Acronis Cyber Protect Cloud security alerts (EDR detections, malware, ransomware "
                "and protection alerts) through the Alert Manager API, with a partner-level API "
                "client reading only the customer tenants mapped to this AiSOC tenant. Read-only."
            ),
            docs_url="/docs/connectors/acronis-cyber-protect",
            fields=[
                Field(
                    "datacenter_url",
                    "string",
                    "Data centre URL",
                    placeholder="https://eu8-cloud.acronis.com",
                    help_text="The address you sign in to the Acronis console at.",
                ),
                Field("client_id", "string", "API client ID"),
                Field(
                    "client_secret",
                    "secret",
                    "API client secret",
                    help_text="Created in the Acronis console under Settings, API clients, at partner or customer level.",
                ),
                Field(
                    "customer_tenant_ids",
                    "string",
                    "Customer tenant IDs",
                    required=False,
                    placeholder="0fcd4a69-8a40-4de8-b711-d9c83dc000f7",
                    help_text=(
                        "The Acronis customer tenants whose alerts belong to this AiSOC tenant, separated by commas. "
                        "Required for a partner-level client: leave it blank and test the connection to see the "
                        "customers it can reach. Blank for a client created inside one customer."
                    ),
                ),
            ],
            capabilities=cls.capabilities(),
        )

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        return (Capability.PULL_ALERTS,)

    def __init__(
        self,
        datacenter_url: str,
        client_id: str,
        client_secret: str,
        customer_tenant_ids: str = "",
        transport: Any | None = None,
    ) -> None:
        self._base = datacentre_url(datacenter_url)
        self._client_id = _text(client_id)
        self._client_secret = client_secret
        self._configured = _tenant_ids(customer_tenant_ids)
        self._transport = transport
        self._token: str | None = None
        self._token_expires_at = 0.0
        self._tenants: list[str] | None = None
        #: Alerts dropped in the last poll because their tenant was not mapped.
        self.dropped_unmapped = 0

    # ------------------------------------------------------------------ auth

    async def _access_token(self, client: httpx.AsyncClient) -> str:
        if self._token and time.time() < self._token_expires_at - 60:
            return self._token
        response = await client.post(
            f"{self._base}{_TOKEN_PATH}",
            auth=(self._client_id, self._client_secret),
            data={"grant_type": "client_credentials"},
        )
        if response.status_code != 200:
            raise AcronisError(
                f"Acronis refused the API client credentials (HTTP {response.status_code}). Check the client ID and "
                "secret and that the client has not been disabled."
            )
        try:
            body = response.json()
        except ValueError:
            body = None
        token = body.get("access_token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise AcronisError("Acronis answered the token request without an access token")
        self._token = token
        self._token_expires_at = time.time() + float(body.get("expires_in") or 3600)
        return token

    async def _get(self, client: httpx.AsyncClient, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        token = await self._access_token(client)
        response = await client.get(f"{self._base}{path}", headers={"Authorization": f"Bearer {token}"}, params=params)
        if response.status_code == 401:
            self._token = None
            token = await self._access_token(client)
            response = await client.get(f"{self._base}{path}", headers={"Authorization": f"Bearer {token}"}, params=params)
        return response

    async def _json(self, client: httpx.AsyncClient, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        response = await self._get(client, path, params)
        if response.status_code != 200:
            raise AcronisError(f"Acronis answered HTTP {response.status_code} for {path}: {response.text[:300]}")
        try:
            return _object(response.json())
        except ValueError as exc:
            raise AcronisError(f"Acronis answered {path} with something that is not JSON") from exc

    # --------------------------------------------------------------- tenants

    async def _own_tenant(self, client: httpx.AsyncClient) -> dict[str, Any]:
        own = _text((await self._json(client, f"/api/2/clients/{self._client_id}")).get("tenant_id"))
        if not own:
            raise AcronisError("Acronis did not say which tenant this API client belongs to")
        return await self._json(client, f"/api/2/tenants/{own}")

    async def customers(self, client: httpx.AsyncClient | None = None) -> list[dict[str, str]]:
        """The customer tenants (and their units) this credential can see, for mapping."""
        if client is None:
            async with httpx.AsyncClient(timeout=30.0, transport=self._transport) as owned:
                return await self.customers(owned)
        root = await self._own_tenant(client)
        found: list[dict[str, str]] = []
        queue = [root]
        seen: set[str] = set()
        while queue and len(seen) < _MAX_TENANTS:
            tenant = queue.pop(0)
            tid = _text(tenant.get("id"))
            if not tid or tid in seen:
                continue
            seen.add(tid)
            kind = _text(tenant.get("kind")).lower()
            if kind in _CUSTOMER_KINDS:
                found.append({"id": tid, "name": _text(tenant.get("name")), "kind": kind, "parent_id": _text(tenant.get("parent_id"))})
            if kind != "unit" or tid == _text(root.get("id")):
                children = await self._json(client, f"/api/2/tenants/{tid}/children", {"include_details": "true"})
                queue.extend(_object(c) for c in children.get("items") or [] if isinstance(c, dict))
        return sorted(found, key=lambda t: (t["name"].lower(), t["id"]))

    async def _resolve_tenants(self, client: httpx.AsyncClient) -> list[str]:
        if self._tenants is not None:
            return self._tenants
        if self._configured:
            self._tenants = self._configured
            return self._tenants
        root = await self._own_tenant(client)
        if _text(root.get("kind")).lower() in _CUSTOMER_KINDS:
            self._tenants = [_text(root.get("id"))]
            return self._tenants
        visible = await self.customers(client)
        listed = "; ".join(f"{c['name'] or '(unnamed)'} {c['id']}" for c in visible[:50]) or "none"
        raise AcronisError(
            f"This is a {_text(root.get('kind')) or 'partner'}-level API client, which can see {len(visible)} customer "
            f"tenant(s). Name the ones whose alerts belong to this AiSOC tenant in Customer tenant IDs. Visible: {listed}"
        )

    # ------------------------------------------------------------- runtime

    async def test_connection(self) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=30.0, transport=self._transport) as client:
                tenants = await self._resolve_tenants(client)
                response = await self._get(client, _ALERTS_PATH, {"limit": 1, "tenant": ",".join(tenants)})
            if response.status_code != 200:
                return {
                    "success": False,
                    "connector": self.connector_id,
                    "error": f"Acronis answered HTTP {response.status_code} for alerts in tenants {', '.join(tenants)}; "
                    "check those IDs are customers below this API client's tenant",
                }
            return {"success": True, "connector": self.connector_id, "customer_tenants": tenants}
        except (httpx.HTTPError, AcronisError, ValueError) as exc:
            return {"success": False, "connector": self.connector_id, "error": str(exc)}

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        lookback = self.contiguous_since_seconds(since_seconds, now=datetime.now(UTC))
        start_ns = (int(time.time()) - max(1, lookback)) * 1_000_000_000
        alerts: list[dict[str, Any]] = []
        self.dropped_unmapped = 0
        async with httpx.AsyncClient(timeout=60.0, transport=self._transport) as client:
            tenants = await self._resolve_tenants(client)
            allowed = set(tenants)
            boundary_ns = start_ns
            boundary_ids: list[str] = []
            operator = "gt"
            for page_number in range(_MAX_PAGES):
                # Array filters go as one comma-separated value, the form the
                # Acronis platform APIs take for a list of IDs.
                params: dict[str, Any] = {
                    "updated_at": f"{operator}({boundary_ns})",
                    "order": "asc(updated_at)",
                    "limit": _PAGE_SIZE,
                    "tenant": ",".join(tenants),
                }
                if boundary_ids:
                    params["skip"] = ",".join(boundary_ids)
                response = await self._get(client, _ALERTS_PATH, params)
                if response.status_code != 200:
                    if page_number == 0:
                        # Raised on the first page: an empty list would read as a
                        # quiet estate. A later page failing keeps what was read.
                        raise AcronisError(f"Acronis answered HTTP {response.status_code} for alerts: {response.text[:300]}")
                    logger.warning("acronis.page_failed", status=response.status_code, alerts=len(alerts))
                    break
                items = [i for i in _object(response.json()).get("items") or [] if isinstance(i, dict)]
                for item in items:
                    if _text(_object(item.get("tenant")).get("id")) in allowed:
                        alerts.append(item)
                    else:
                        self.dropped_unmapped += 1
                if len(items) < _PAGE_SIZE:
                    break
                last_ns = _nanoseconds(_text(items[-1].get("updatedAt")) or _text(items[-1].get("createdAt")))
                if last_ns is None:
                    logger.warning("acronis.unparseable_time", alert=_text(items[-1].get("id")))
                    break
                at_last = [
                    _text(i.get("id")) for i in items if _nanoseconds(_text(i.get("updatedAt")) or _text(i.get("createdAt"))) == last_ns
                ]
                boundary_ids = sorted(set(at_last) | (set(boundary_ids) if last_ns == boundary_ns else set()))
                boundary_ns, operator = last_ns, "ge"
            else:
                logger.warning("acronis.page_cap_reached", pages=_MAX_PAGES, alerts=len(alerts))
        if self.dropped_unmapped:
            logger.warning("acronis.unmapped_tenant_alerts_dropped", count=self.dropped_unmapped)
        unique = {_text(a.get("id")): a for a in alerts if _text(a.get("id"))}
        return [self.normalize(a) for a in self.apply_checkpoint(list(unique.values()))]

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Canonical envelope, with the vendor record under ``raw_event``."""
        if raw.get("source") == self.connector_id and "raw_event" in raw:
            return raw
        details = _object(raw.get("details"))
        tenant = _object(raw.get("tenant"))
        alert_type = _text(raw.get("type"))
        title = _text(details.get("title")) or _text(details.get("verdict")) or alert_type or "Acronis alert"
        event: dict[str, Any] = {
            "source": self.connector_id,
            "external_id": _text(raw.get("id")),
            "title": title,
            "description": _text(details.get("description")) or _text(details.get("incidentCategories")),
            "event_type": alert_type,
            "category": _text(raw.get("category")),
            "created_at": _text(raw.get("createdAt")) or _text(raw.get("receivedAt")),
            "updated_at": _text(raw.get("updatedAt")),
            "hostname": _text(details.get("resourceName")),
            "device_id": _text(details.get("resourceId")),
            "vendor_tenant_id": _text(tenant.get("id")),
            "incident_id": _text(details.get("incidentId")),
            "url": _text(details.get("redirectLink")),
            "raw_event": raw,
        }
        severity = _SEVERITIES.get(_text(raw.get("severity")).lower())
        if severity is not None:
            event["severity"] = severity
        return {key: value for key, value in event.items() if value not in (None, "")}
