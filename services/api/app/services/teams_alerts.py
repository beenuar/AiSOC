"""Transport for Microsoft Teams Workflows webhooks; the URL is a credential (#2747).

A Teams channel receives AiSOC alerts through a Workflows "When a Teams
webhook request is received" trigger. Since the retirement of Office 365
connectors, that trigger is the supported way for another system to post to a
channel, and it accepts Adaptive Cards only, wrapped in a message envelope.

The webhook URL carries its own signature in the query string, so anyone who
holds it can post to the channel. It is stored vault-encrypted, never
returned by the API, never logged, and sent through the transport directly so
that neither the client's request logging nor a redirect can disclose it.

The card carries only what an analyst needs to decide whether to open the
console: severity, title, tenant, source, hosts, time, alert ID and a link.
Never raw event data, entity values beyond host names, or credentials.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from app.core.airgap import enforce_airgap_for_url
from app.core.config import console_base_url

#: Hosts a Teams Workflows webhook is served from. ``*.api.powerplatform.com``
#: is what the Workflows app issues today; ``*.logic.azure.com`` is the older
#: form still held by flows created before the move.
_ALLOWED_SUFFIXES = (".api.powerplatform.com", ".logic.azure.com")
_MAX_URL = 2048
_MAX_HOSTS = 3

_SEVERITY_STYLE = {
    "critical": "attention",
    "high": "warning",
    "medium": "accent",
    "low": "good",
    "info": "default",
}


def webhook_host(url: str) -> str | None:
    """The webhook's host if *url* is a Teams Workflows webhook, else ``None``."""
    if len(url) > _MAX_URL or any(char.isspace() for char in url):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or parts.username or parts.password or port not in (None, 443):
        return None
    if not host.endswith(_ALLOWED_SUFFIXES) or not parts.path.startswith(("/workflows/", "/powerautomate/")):
        return None
    return host


def _alert_link(alert_id: UUID) -> str | None:
    base = console_base_url()
    try:
        parsed = urlsplit(base)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None:
        return None
    if parsed.query or parsed.fragment or any(char.isspace() for char in base):
        return None
    return f"{base}/alerts/{alert_id}"


def _one_line(value: object, limit: int) -> str:
    text = " ".join(str(value or "").split())
    return text[:limit] + ("…" if len(text) > limit else "")


def _hosts(affected_hosts: object) -> str:
    if not isinstance(affected_hosts, list):
        return ""
    names = [_one_line(h, 80) for h in affected_hosts if isinstance(h, str) and h.strip()]
    shown = ", ".join(dict.fromkeys(names[:_MAX_HOSTS]))
    return shown + (f" and {len(names) - _MAX_HOSTS} more" if len(names) > _MAX_HOSTS else "")


def alert_card(
    *,
    alert_id: UUID,
    severity: str,
    title: str,
    tenant_label: str,
    source: str | None,
    affected_hosts: object,
    raised_at: datetime | None,
    test: bool = False,
) -> dict[str, object]:
    """The Workflows message envelope around one Adaptive Card."""
    severity = severity if severity in _SEVERITY_STYLE else "info"
    heading = f"AiSOC {severity.upper()} alert" if not test else "AiSOC test notification"
    facts = [
        {"title": "Severity", "value": severity.capitalize()},
        {"title": "Tenant", "value": _one_line(tenant_label, 120) or "Unknown"},
        {"title": "Source", "value": _one_line(source, 120) or "Not recorded"},
    ]
    hosts = _hosts(affected_hosts)
    if hosts:
        facts.append({"title": "Hosts", "value": hosts})
    if raised_at is not None:
        facts.append({"title": "Raised", "value": raised_at.isoformat(timespec="seconds")})
    facts.append({"title": "Alert ID", "value": str(alert_id)})

    body: list[dict[str, object]] = [
        {
            "type": "TextBlock",
            "text": heading,
            "weight": "Bolder",
            "size": "Medium",
            "color": _SEVERITY_STYLE[severity] if not test else "default",
            "wrap": True,
        },
        {"type": "TextBlock", "text": _one_line(title, 300) or "Untitled alert", "wrap": True},
        {"type": "FactSet", "facts": facts},
    ]
    if test:
        body.append(
            {
                "type": "TextBlock",
                "text": "This is a test sent from AiSOC settings. It describes no real alert.",
                "isSubtle": True,
                "wrap": True,
            }
        )
    card: dict[str, object] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
    }
    link = None if test else _alert_link(alert_id)
    if link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "View alert", "url": link}]
    return {
        "type": "message",
        "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}],
    }


async def post_card(transport: httpx.AsyncBaseTransport, url: str, message: dict[str, object]) -> int:
    """POST *message* to the webhook. Returns the status code; never follows a redirect."""
    host = webhook_host(url)
    if host is None:
        raise ValueError("not a Teams Workflows webhook URL")
    enforce_airgap_for_url(f"https://{host}")
    request = httpx.Request("POST", url, json=message)
    async with asyncio.timeout(10):
        response = await transport.handle_async_request(request)
        try:
            return response.status_code
        finally:
            await response.aclose()
