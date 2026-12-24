"""Transport for Slack incoming webhooks; the URL path is a credential."""

import asyncio
import re
from html import escape
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from app.core.airgap import enforce_airgap_for_url
from app.core.config import console_base_url

_WEBHOOK = re.compile(r"(https://hooks\.slack(?:-gov)?\.com)/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+")


def webhook_origin(url: str) -> str | None:
    match = _WEBHOOK.fullmatch(url) if len(url) <= 512 else None
    return match[1] if match else None


_SEVERITY_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
_ENTITY_KIND = {"hostname": "host", "device": "host", "username": "user", "account": "user", "ip_address": "ip", "src_ip": "ip"}
_MAX_ENTITIES = 6


def related_entity_fields(entities: object, **affected: object) -> list[tuple[str, str]]:
    """Summarize recorded entity fields without exporting raw event data."""
    recorded: list[tuple[object, object]] = (
        [(item.get("type"), item.get("value")) for item in entities if isinstance(item, dict)] if isinstance(entities, list) else []
    )
    for kind, values in affected.items():
        if isinstance(values, list):
            recorded.extend((kind, value) for value in values)

    fields: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw_kind, raw_value in recorded:
        if not isinstance(raw_kind, str) or not isinstance(raw_value, str):
            continue
        kind = " ".join(raw_kind.split()).lower()
        kind = _ENTITY_KIND.get(kind, kind)
        value = " ".join(raw_value.split())
        key = (kind, value.casefold())
        if not all(key) or key in seen:
            continue
        if len(fields) == _MAX_ENTITIES:
            fields.append(("", "More in AiSOC"))
            break
        seen.add(key)
        label = "IP" if kind == "ip" else kind.replace("_", " ").title()
        fields.append((label[:32], value[:160] + ("…" if len(value) > 160 else "")))
    return fields


def _alert_link(alert_id: UUID) -> str | None:
    base = console_base_url()
    try:
        parsed = urlsplit(base)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None:
            return None
        link = f"{base}/alerts/{alert_id}"
        if parsed.query or parsed.fragment or len(link) > 3000 or any(char.isspace() for char in base):
            return None
        return link
    except ValueError:
        return None


def _alert_message(alert_id: UUID, severity: str, title: str, status: str, entities: list[tuple[str, str]]) -> dict[str, object]:
    emoji = _SEVERITY_EMOJI.get(severity, "⚪")
    label = f"{emoji} AiSOC {severity.upper()} alert"
    title = title.strip() or "Untitled alert"
    triage = status.replace("_", " ").strip().title() or "Unknown"
    # Native rich text styles the keys without interpreting entity values as markup.
    parts: list[tuple[str, bool]] = [("Triage status:", True), (f" {triage}\n", False), ("Related entities:", True)]
    for key, value in entities:
        parts.append(("\n• ", False))
        if key:
            parts.extend(((f"{key}:", True), (f" {value}", False)))
        else:
            parts.append((value, False))
    if not entities:
        parts.append(("\nNone recorded", False))
    elements = [
        {"type": "text", "text": value, "style": {"bold": True}} if bold else {"type": "text", "text": value} for value, bold in parts
    ]
    details = "".join(value for value, _ in parts)
    blocks: list[dict[str, object]] = [
        {"type": "header", "text": {"type": "plain_text", "text": label}},
        {"type": "section", "text": {"type": "plain_text", "text": title}},
        {"type": "rich_text", "elements": [{"type": "rich_text_section", "elements": elements}]},
    ]
    link = _alert_link(alert_id)
    if link:
        blocks.append(
            {
                "type": "actions",
                "elements": [
                    {"type": "button", "text": {"type": "plain_text", "text": "View alert"}, "url": link, "action_id": "view_alert"}
                ],
            }
        )
    fallback = escape(f"{label} · {alert_id}\n{title}\n{details}", quote=False)
    return {
        "text": fallback,
        "blocks": blocks,
        "mrkdwn": False,
        "unfurl_links": False,
        "unfurl_media": False,
    }


async def post_alert(
    transport: httpx.AsyncBaseTransport,
    url: str,
    alert_id: UUID,
    severity: str,
    title: str,
    *,
    status: str,
    entities: list[tuple[str, str]],
) -> int:
    origin = webhook_origin(url)
    if origin is None:
        raise ValueError("Invalid Slack webhook URL")
    enforce_airgap_for_url(origin)
    request = httpx.Request("POST", url, json=_alert_message(alert_id, severity, title, status, entities))
    # The client layer logs full URLs and can follow redirects; call the
    # transport directly so neither can disclose the webhook credential.
    async with asyncio.timeout(5):
        response = await transport.handle_async_request(request)
        try:
            return response.status_code
        finally:
            await response.aclose()
