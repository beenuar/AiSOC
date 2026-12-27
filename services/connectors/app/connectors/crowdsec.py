"""
CrowdSec Local API connector (requested in #356).

CrowdSec's Security Engine parses logs on the protected hosts, matches them
against behaviour scenarios, and reports each match to the Local API (LAPI)
as an **alert**, usually with the remediation **decisions** it took (ban,
captcha, throttle) attached. This connector reads those alerts.

Credentials
-----------
LAPI has two kinds of client. A *bouncer* API key can only read decisions,
which carry no account of what happened. A *machine* (registered with
``cscli machines add <name> --auto``) logs in with an id and password at
``POST /v1/watchers/login`` and receives a JWT that can read alerts, so that
is what this connector uses. The machine needs no scenarios of its own.

What is read
------------
``GET /v1/alerts`` with ``since`` and ``until``. LAPI takes both as Go
durations measured back from now (``time.ParseDuration``), and caps the
answer at ``limit``. There is no cursor, so a full page narrows the window:
the next request ends where the oldest alert of the page began, until a page
comes back short or the window is exhausted.

Community blocklist pulls (origin ``CAPI`` or ``lists``) also appear in LAPI
as alerts, one per refresh, each carrying thousands of decisions that are
somebody else's observations rather than this deployment's. They are left
out: they are threat intelligence, not detections, and they would bury the
alerts this deployment's own engines raised.

Severity
--------
CrowdSec publishes no severity. The remediation taken is the closest thing it
has to a verdict, so:

* a ``ban`` decision → ``high``
* any other decision (captcha, throttle, a custom type) → ``medium``
* an alert with no decision → ``low``
* a simulated alert (the scenario is in simulation mode, so nothing was
  enforced) → ``info``
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog

from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field

logger = structlog.get_logger()

_DEFAULT_LAPI = "http://localhost:8080"
_PAGE_LIMIT = 500
#: Bound on narrowing passes in one poll, so a LAPI that kept answering full
#: pages could not hold the poller forever. At 500 alerts a page this is
#: 25,000 alerts in one window, far past any single engine's burst.
_MAX_PAGES = 50
_COMMUNITY_ORIGINS = frozenset({"capi", "lists"})


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    # LAPI emits RFC 3339 with up to nanosecond precision; Python takes six digits.
    if "." in text:
        head, _, rest = text.partition(".")
        digits = "".join(ch for ch in rest if ch.isdigit())
        tail = rest[len(digits) :]
        text = f"{head}.{digits[:6]}{tail}"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _duration(seconds: float) -> str:
    """A Go duration string LAPI's ``since``/``until`` accept."""
    return f"{max(int(seconds), 0)}s"


class CrowdSecConnector(BaseConnector):
    """CrowdSec Local API alerts and the decisions taken on them."""

    connector_id = "crowdsec"
    connector_name = "CrowdSec"
    connector_category = "network"

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description=(
                "CrowdSec Security Engine alerts from the Local API: the scenario that "
                "matched, the source address, and the remediation decisions taken."
            ),
            docs_url="/docs/connectors/crowdsec",
            fields=[
                Field(
                    "lapi_url",
                    "string",
                    "Local API URL",
                    default=_DEFAULT_LAPI,
                    required=False,
                    help_text="Where the Local API listens, e.g. http://crowdsec.internal:8080.",
                ),
                Field(
                    "machine_id",
                    "string",
                    "Machine ID",
                    help_text="A machine registered for AiSOC: `cscli machines add aisoc --auto` prints the id and password.",
                ),
                Field(
                    "machine_password",
                    "secret",
                    "Machine password",
                    help_text="The password `cscli machines add` generated. A bouncer API key cannot read alerts.",
                ),
            ],
        )

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        return (Capability.PULL_ALERTS, Capability.PIVOT_IP)

    def __init__(self, machine_id: str, machine_password: str, lapi_url: str | None = None) -> None:
        self._machine_id = machine_id
        self._password = machine_password
        self._base = (lapi_url or _DEFAULT_LAPI).rstrip("/")

    async def _login(self, client: httpx.AsyncClient) -> str:
        resp = await client.post(
            f"{self._base}/v1/watchers/login",
            json={"machine_id": self._machine_id, "password": self._password, "scenarios": []},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"LAPI login answered HTTP {resp.status_code}: {resp.text[:200]}")
        token = (resp.json() or {}).get("token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("LAPI login returned no token")
        return token

    async def test_connection(self) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                token = await self._login(client)
                resp = await client.get(
                    f"{self._base}/v1/alerts",
                    headers={"Authorization": f"Bearer {token}"},
                    params={"limit": 1},
                )
                if resp.status_code == 200:
                    return {"success": True, "connector": self.connector_id}
                return {"success": False, "connector": self.connector_id, "error": f"HTTP {resp.status_code}: {resp.text[:200]}"}
        except Exception as exc:  # noqa: BLE001 - reported to the operator, not raised
            return {"success": False, "connector": self.connector_id, "error": str(exc)}

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        now = datetime.now(UTC)
        floor = now - timedelta(seconds=since_seconds)
        upper = now
        out: list[dict[str, Any]] = []
        seen: set[Any] = set()
        async with httpx.AsyncClient(timeout=30.0) as client:
            try:
                token = await self._login(client)
            except (httpx.HTTPError, RuntimeError) as exc:
                logger.warning("crowdsec.login_failed", error=str(exc))
                return []
            for _ in range(_MAX_PAGES):
                params = {
                    "since": _duration((now - floor).total_seconds()),
                    "until": _duration((now - upper).total_seconds()),
                    "limit": _PAGE_LIMIT,
                }
                try:
                    resp = await client.get(
                        f"{self._base}/v1/alerts",
                        headers={"Authorization": f"Bearer {token}"},
                        params=params,
                    )
                except httpx.HTTPError as exc:
                    logger.warning("crowdsec.fetch_network_error", error=str(exc))
                    break
                if resp.status_code != 200:
                    logger.warning("crowdsec.fetch_failed", status=resp.status_code, body=resp.text[:300])
                    break
                page = resp.json() or []
                if not isinstance(page, list):
                    break
                oldest: datetime | None = None
                for alert in page:
                    if not isinstance(alert, dict):
                        continue
                    created = _parse_ts(alert.get("created_at"))
                    if created is not None and (oldest is None or created < oldest):
                        oldest = created
                    key = alert.get("id") if alert.get("id") is not None else alert.get("uuid")
                    if key in seen:
                        continue
                    seen.add(key)
                    if self._is_community_pull(alert):
                        continue
                    out.append(self.normalize(alert))
                # A short page is the end of the window. A full one is not:
                # read again up to the oldest alert it held.
                if len(page) < _PAGE_LIMIT or oldest is None or oldest <= floor:
                    break
                # LAPI's durations are whole seconds, so the next window ends one
                # second past the oldest alert (the overlap is de-duplicated by id).
                # If that does not move the bound, more than a page shares one
                # second and narrowing cannot make progress: stop rather than spin.
                narrowed = oldest + timedelta(seconds=1)
                if narrowed >= upper:
                    logger.warning("crowdsec.window_not_narrowing", page=len(page), at=oldest.isoformat())
                    break
                upper = narrowed
        return out

    @staticmethod
    def _is_community_pull(alert: dict[str, Any]) -> bool:
        decisions = [d for d in alert.get("decisions") or [] if isinstance(d, dict)]
        if decisions and all(str(d.get("origin", "")).lower() in _COMMUNITY_ORIGINS for d in decisions):
            return True
        return str(alert.get("scenario", "")).startswith("update :")

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        raw_source = raw.get("source")
        source: dict[str, Any] = raw_source if isinstance(raw_source, dict) else {}
        decisions = [d for d in raw.get("decisions") or [] if isinstance(d, dict)]
        types = [str(d.get("type", "")).lower() for d in decisions]
        if raw.get("simulated"):
            severity = "info"
        elif "ban" in types:
            severity = "high"
        elif decisions:
            severity = "medium"
        else:
            severity = "low"
        scenario = str(raw.get("scenario") or "unknown")
        ip = source.get("ip") or (source.get("value") if str(source.get("scope", "")).lower() == "ip" else None)
        action = types[0] if types else "none"
        return {
            "source": self.connector_id,
            "external_id": str(raw.get("uuid") or raw.get("id") or ""),
            "title": raw.get("message") or f"CrowdSec: {scenario}",
            "description": (
                f"scenario={scenario}; source={source.get('scope')}:{source.get('value')}; "
                f"events={raw.get('events_count')}; decisions={','.join(types) or 'none'}"
            ),
            "severity": severity,
            "event_type": "crowdsec.alert",
            "rule_name": scenario,
            "src_ip": ip,
            "src_country": source.get("cn"),
            "src_asn": source.get("as_number"),
            "action": action,
            "simulated": bool(raw.get("simulated")),
            "events_count": raw.get("events_count"),
            "machine_id": raw.get("machine_id"),
            "raw_event": raw,
            "created_at": raw.get("created_at") or raw.get("start_at"),
        }
