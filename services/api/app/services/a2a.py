"""Agent2Agent (A2A), both ways.

**Inbound.** AiSOC publishes an Agent Card at ``/.well-known/agent-card.json``
and answers the A2A 1.0 JSON-RPC binding at ``/api/v1/a2a``
(``app/api/v1/endpoints/a2a.py``). Two skills:

* ``investigate-case`` starts the multi-agent investigation on a case. The A2A
  task *is* the investigation run: its id is the run id, its context is the
  case, and ``GetTask`` reads the run, so there is no second record to drift.
* ``alert-verdict`` answers with what the triage agent decided about one
  alert, as a message, and says so when nothing has triaged it yet.

**Outbound.** An operator registers another A2A agent by the URL of its card.
AiSOC fetches and checks the card, then can send it a message on behalf of a
case and poll the task it gets back. Version 1.0 cards are spoken in 1.0;
a card that only offers 0.3 is spoken in 0.3, because that is still what
much of the installed base answers.

The wire shapes here follow the 1.0 protocol definition (``a2a.proto``):
camelCase JSON, ``ROLE_USER``/``ROLE_AGENT``, ``TASK_STATE_*``, parts told
apart by which content field they carry, and ``SendMessage`` answered with
``{"task": ...}`` or ``{"message": ...}``.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from app._vendor.ssrf_guard import SSRFError, validate_outbound_url
from app._vendor.ssrf_guard import _allow_private_by_default as _ssrf_allow_private
from app._vendor.ssrf_guard import _allowed_hosts as _ssrf_allowed_hosts
from app._vendor.ssrf_guard import _coerce_ip as _ssrf_coerce_ip
from app._vendor.ssrf_guard import _is_disallowed_address as _ssrf_disallowed
from app._vendor.ssrf_guard import _resolve_host_addresses as _ssrf_resolve

PROTOCOL_VERSION = "1.0"
JSONRPC_BINDING = "JSONRPC"

# JSON-RPC error codes. The first five are JSON-RPC's own; the rest are the
# A2A codes for the conditions this endpoint can meet.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
TASK_NOT_FOUND = -32001
TASK_NOT_CANCELABLE = -32002
UNSUPPORTED_OPERATION = -32004

SKILL_INVESTIGATE = "investigate-case"
SKILL_VERDICT = "alert-verdict"
SKILLS = (SKILL_INVESTIGATE, SKILL_VERDICT)

#: investigation_runs.status -> TaskState.
RUN_STATES = {
    "running": "TASK_STATE_WORKING",
    "completed": "TASK_STATE_COMPLETED",
    "failed": "TASK_STATE_FAILED",
}
TERMINAL_STATES = frozenset({"TASK_STATE_COMPLETED", "TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED"})

#: 0.3 spells states in lower case with hyphens.
_V03_STATES = {
    "submitted": "TASK_STATE_SUBMITTED",
    "working": "TASK_STATE_WORKING",
    "completed": "TASK_STATE_COMPLETED",
    "failed": "TASK_STATE_FAILED",
    "canceled": "TASK_STATE_CANCELED",
    "rejected": "TASK_STATE_REJECTED",
    "input-required": "TASK_STATE_INPUT_REQUIRED",
    "auth-required": "TASK_STATE_AUTH_REQUIRED",
}

_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_MAX_TEXT = 20_000
_MAX_CARD_BYTES = 256 * 1024
_TIMEOUT = 20.0


# ── inbound ───────────────────────────────────────────────────────────────


def agent_card(*, base_url: str, version: str) -> dict[str, Any]:
    """AiSOC's Agent Card, in the 1.0 shape."""
    base = base_url.rstrip("/")
    return {
        "name": "AiSOC",
        "description": (
            "Open-source AI-assisted security operations. Investigates a case with its multi-agent "
            "investigator, and reports what its triage agent decided about an alert."
        ),
        "supportedInterfaces": [{"url": f"{base}/api/v1/a2a", "protocolBinding": JSONRPC_BINDING, "protocolVersion": PROTOCOL_VERSION}],
        "provider": {"organization": "AiSOC", "url": "https://github.com/beenuar/AiSOC"},
        "version": version or "unknown",
        "capabilities": {"streaming": False, "pushNotifications": False, "extendedAgentCard": False},
        "securitySchemes": {
            "aisoc": {
                "httpAuthSecurityScheme": {
                    "scheme": "Bearer",
                    "description": "An AiSOC API key (aisoc_...) or session token. The key's scopes bound what each skill may do.",
                }
            }
        },
        "securityRequirements": [{"schemes": {"aisoc": {"list": []}}}],
        "defaultInputModes": ["text/plain", "application/json"],
        "defaultOutputModes": ["text/plain", "application/json"],
        "skills": [
            {
                "id": SKILL_INVESTIGATE,
                "name": "Investigate a case",
                "description": (
                    "Starts AiSOC's multi-agent investigation on one case. Send the case id as text or as "
                    '{"skill": "investigate-case", "caseId": "..."} in a data part. Returns a task; poll it with GetTask. '
                    "Needs cases:write."
                ),
                "tags": ["investigation", "incident-response", "soc"],
                "examples": ["Investigate case 3f0e2a8c-6d55-4c1f-9b0e-2a51c7d1e9a4"],
            },
            {
                "id": SKILL_VERDICT,
                "name": "Alert triage verdict",
                "description": (
                    "What AiSOC's triage agent decided about one alert: summary, confidence, recommended actions and the "
                    'analyst disposition. Send {"skill": "alert-verdict", "alertId": "..."} in a data part. Needs alerts:read.'
                ),
                "tags": ["triage", "alerts", "soc"],
                "examples": ["What was the verdict on alert 9b2d6f1e-3a4c-4e8b-8f7a-1c2d3e4f5a6b?"],
            },
        ],
    }


@dataclass(frozen=True)
class InboundRequest:
    skill: str
    target_id: str | None
    text: str
    context_id: str | None
    message_id: str


class A2aRequestError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def parse_send_params(params: Any) -> InboundRequest:
    """Read a SendMessage request's message: which skill, on what."""
    if not isinstance(params, dict) or not isinstance(params.get("message"), dict):
        raise A2aRequestError(INVALID_PARAMS, "SendMessage needs params.message")
    message = params["message"]
    parts = message.get("parts")
    if not isinstance(parts, list) or not parts:
        raise A2aRequestError(INVALID_PARAMS, "message.parts must be a non-empty list")
    texts: list[str] = []
    data: dict[str, Any] = {}
    for part in parts:
        if not isinstance(part, dict):
            continue
        if isinstance(part.get("text"), str):
            texts.append(part["text"])
        if isinstance(part.get("data"), dict):
            data.update(part["data"])
    text = "\n".join(texts)[:_MAX_TEXT]
    metadata = message.get("metadata") if isinstance(message.get("metadata"), dict) else {}
    skill = str(data.get("skill") or metadata.get("skill") or "")
    if not skill:
        skill = SKILL_VERDICT if re.search(r"\b(verdict|triage)\b", text, re.I) else SKILL_INVESTIGATE
    if skill not in SKILLS:
        raise A2aRequestError(INVALID_PARAMS, f"unknown skill {skill!r}; this agent offers {', '.join(SKILLS)}")
    key = "caseId" if skill == SKILL_INVESTIGATE else "alertId"
    target = data.get(key) or data.get("case_id" if key == "caseId" else "alert_id")
    if not target:
        found = _UUID.search(text)
        target = found.group(0) if found else None
    context = message.get("contextId")
    return InboundRequest(
        skill=skill,
        target_id=str(target) if target else None,
        text=text,
        context_id=str(context) if context else None,
        message_id=str(message.get("messageId") or uuid.uuid4()),
    )


def agent_message(
    text: str, *, data: dict[str, Any] | None = None, context_id: str | None = None, task_id: str | None = None
) -> dict[str, Any]:
    parts: list[dict[str, Any]] = [{"text": text, "mediaType": "text/plain"}]
    if data is not None:
        parts.append({"data": data, "mediaType": "application/json"})
    message: dict[str, Any] = {"messageId": str(uuid.uuid4()), "role": "ROLE_AGENT", "parts": parts}
    if context_id:
        message["contextId"] = context_id
    if task_id:
        message["taskId"] = task_id
    return message


def task_from_run(
    *, run_id: str, case_id: str, status: str, error: str | None, report: str | None, timestamp: datetime | None
) -> dict[str, Any]:
    """An investigation run as an A2A Task."""
    state = RUN_STATES.get(status, "TASK_STATE_WORKING")
    when = (timestamp or datetime.now(UTC)).astimezone(UTC)
    task_status: dict[str, Any] = {"state": state, "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"}
    if state == "TASK_STATE_FAILED" and error:
        task_status["message"] = agent_message(f"The investigation failed: {error[:2000]}", context_id=case_id, task_id=run_id)
    task: dict[str, Any] = {
        "id": run_id,
        "contextId": case_id,
        "status": task_status,
        "metadata": {"aisocCaseId": case_id, "aisocRunId": run_id},
    }
    if state == "TASK_STATE_COMPLETED":
        if report:
            task["artifacts"] = [
                {"artifactId": f"{run_id}:report", "name": "Investigation report", "parts": [{"text": report, "mediaType": "text/plain"}]}
            ]
        else:
            task["status"]["message"] = agent_message(
                "The investigation completed without writing a report.", context_id=case_id, task_id=run_id
            )
    return task


# ── outbound ──────────────────────────────────────────────────────────────


class A2aClientError(Exception):
    """A remote agent could not be used. The message is safe to show an operator."""


@dataclass(frozen=True)
class RemoteCard:
    name: str
    endpoint_url: str
    protocol_version: str
    card: dict[str, Any]


def read_card(card: Any, *, card_url: str) -> RemoteCard:
    """Pick the interface AiSOC will speak from a fetched card."""
    if not isinstance(card, dict) or not isinstance(card.get("name"), str) or not card["name"].strip():
        raise A2aClientError(f"{card_url} is not an A2A Agent Card: it has no name")
    interfaces = card.get("supportedInterfaces")
    if isinstance(interfaces, list):
        jsonrpc = [
            i for i in interfaces if isinstance(i, dict) and str(i.get("protocolBinding", "")).upper() == JSONRPC_BINDING and i.get("url")
        ]
        for wanted in ("1.", "0.3"):
            for interface in jsonrpc:
                if str(interface.get("protocolVersion", "")).startswith(wanted):
                    return RemoteCard(card["name"].strip(), str(interface["url"]), "1.0" if wanted == "1." else "0.3", card)
        raise A2aClientError(f"{card_url} offers no JSON-RPC interface at protocol 1.x or 0.3")
    # 0.3: one url, a top-level protocolVersion, and a preferredTransport.
    url = card.get("url")
    transport = str(card.get("preferredTransport") or JSONRPC_BINDING).upper()
    if isinstance(url, str) and url and transport == JSONRPC_BINDING:
        return RemoteCard(card["name"].strip(), url, "0.3", card)
    raise A2aClientError(f"{card_url} has neither supportedInterfaces nor a 0.3 JSON-RPC url")


def _guard(url: str) -> str:
    """The URL as the SSRF guard approved it, or :class:`A2aClientError`.

    The guard enforces the scheme allow-list, resolves the host and refuses
    loopback, private, link-local and cloud-metadata addresses. Callers do not
    send to its result directly: :func:`_pin` connects to the address that was
    checked, so a second DNS answer cannot redirect the request, and redirects
    are off on every client here, so no second URL reaches the wire unseen.
    """
    try:
        return validate_outbound_url(url)
    except SSRFError as exc:
        raise A2aClientError(f"refused to contact {url}: {exc}") from exc


@dataclass(frozen=True)
class _Pinned:
    """A guarded URL rewritten to connect to the address that was checked.

    The guard resolves a hostname and checks every address. Handing the
    hostname to the HTTP client would resolve it again, and DNS the remote
    party controls can answer the check with a public address and the
    connection with an internal one. So the address that passed is the one
    connected to, and the hostname travels in ``Host`` and as the TLS server
    name, so virtual hosting and certificate verification are unchanged.
    """

    url: str
    host_header: str
    sni_hostname: str | None


def _pin(url: str) -> _Pinned:
    """Resolve once, check every answer as the guard does, and pin the first."""
    safe = _guard(url)
    parts = urlsplit(safe.strip())
    host = (parts.hostname or "").lower()
    port = parts.port
    netloc_host = f"[{host}]" if ":" in host else host
    host_header = f"{netloc_host}:{port}" if port else netloc_host
    if _ssrf_coerce_ip(host) is not None:
        return _Pinned(url=safe, host_header=host_header, sni_hostname=None)
    try:
        addresses = _ssrf_resolve(host)
    except SSRFError as exc:
        raise A2aClientError(f"refused to contact {url}: {exc}") from exc
    if host not in _ssrf_allowed_hosts():
        allow_private = _ssrf_allow_private()
        for ip in addresses:
            blocked, reason = _ssrf_disallowed(ip, allow_private=allow_private)
            if blocked:
                raise A2aClientError(f"refused to contact {url}: {host!r} now resolves to a blocked address ({reason})")
    pinned_ip = str(addresses[0])
    pinned_netloc = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    if port:
        pinned_netloc = f"{pinned_netloc}:{port}"
    return _Pinned(
        url=urlunsplit((parts.scheme, pinned_netloc, parts.path, parts.query, parts.fragment)),
        host_header=host_header,
        sni_hostname=host if parts.scheme.lower() == "https" else None,
    )


def _pinned_extensions(pinned: _Pinned) -> dict[str, Any]:
    return {"sni_hostname": pinned.sni_hostname} if pinned.sni_hostname else {}


async def fetch_card(card_url: str, *, client: httpx.AsyncClient | None = None) -> RemoteCard:
    pinned = _pin(card_url)
    owns = client is None
    client = client or httpx.AsyncClient(timeout=_TIMEOUT, follow_redirects=False)
    try:
        response = await client.get(
            pinned.url,
            headers={"Accept": "application/json", "Host": pinned.host_header},
            extensions=_pinned_extensions(pinned),
        )
    except httpx.HTTPError as exc:
        raise A2aClientError(f"could not fetch {card_url}: {exc}") from exc
    finally:
        if owns:
            await client.aclose()
    if response.status_code != 200:
        raise A2aClientError(f"{card_url} answered {response.status_code}")
    if len(response.content) > _MAX_CARD_BYTES:
        raise A2aClientError(f"{card_url} returned a card over {_MAX_CARD_BYTES} bytes")
    try:
        body = response.json()
    except ValueError as exc:
        raise A2aClientError(f"{card_url} did not return JSON") from exc
    remote = read_card(body, card_url=card_url)
    _guard(remote.endpoint_url)
    return remote


def build_send(
    *, protocol_version: str, text: str, context_id: str | None, data: dict[str, Any] | None = None
) -> tuple[str, dict[str, Any]]:
    """The JSON-RPC method and params for one outgoing message."""
    message_id = str(uuid.uuid4())
    if protocol_version == "0.3":
        parts: list[dict[str, Any]] = [{"kind": "text", "text": text}]
        if data:
            parts.append({"kind": "data", "data": data})
        message: dict[str, Any] = {"kind": "message", "role": "user", "messageId": message_id, "parts": parts}
        method = "message/send"
    else:
        parts = [{"text": text, "mediaType": "text/plain"}]
        if data:
            parts.append({"data": data, "mediaType": "application/json"})
        message = {"role": "ROLE_USER", "messageId": message_id, "parts": parts}
        method = "SendMessage"
    if context_id:
        message["contextId"] = context_id
    return method, {"message": message}


@dataclass(frozen=True)
class Outcome:
    """What came back, normalised across 1.0 and 0.3."""

    kind: str  # "task" or "message"
    state: str
    task_id: str | None
    context_id: str | None
    text: str
    raw: dict[str, Any]


def _texts(parts: Any) -> list[str]:
    return [str(p["text"]) for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)] if isinstance(parts, list) else []


def read_result(result: Any) -> Outcome:
    if not isinstance(result, dict):
        raise A2aClientError("the agent's answer was not an object")
    # 1.0 wraps the payload; 0.3 returns it bare with a `kind`.
    if isinstance(result.get("task"), dict):
        task, message = result["task"], None
    elif isinstance(result.get("message"), dict):
        task, message = None, result["message"]
    elif result.get("kind") == "task" or ("status" in result and "id" in result):
        task, message = result, None
    elif result.get("kind") == "message" or "parts" in result:
        task, message = None, result
    else:
        raise A2aClientError("the agent's answer was neither a task nor a message")
    if message is not None:
        return Outcome(
            "message",
            "TASK_STATE_COMPLETED",
            message.get("taskId"),
            message.get("contextId"),
            "\n".join(_texts(message.get("parts"))),
            result,
        )
    assert task is not None
    status = task.get("status") if isinstance(task.get("status"), dict) else {}
    raw_state = str(status.get("state") or "")
    state = raw_state if raw_state.startswith("TASK_STATE_") else _V03_STATES.get(raw_state, "TASK_STATE_UNSPECIFIED")
    texts: list[str] = []
    for artifact in task.get("artifacts") or []:
        if isinstance(artifact, dict):
            texts.extend(_texts(artifact.get("parts")))
    if isinstance(status.get("message"), dict):
        texts.extend(_texts(status["message"].get("parts")))
    return Outcome("task", state, str(task.get("id")) if task.get("id") else None, task.get("contextId"), "\n".join(texts), result)


async def call(
    *,
    endpoint_url: str,
    protocol_version: str,
    token: str | None,
    method: str,
    params: dict[str, Any],
    client: httpx.AsyncClient | None = None,
) -> Any:
    """One JSON-RPC call to a remote agent; returns ``result`` or raises."""
    pinned = _pin(endpoint_url)
    headers = {"Content-Type": "application/json", "Accept": "application/json", "Host": pinned.host_header}
    if protocol_version != "0.3":
        headers["A2A-Version"] = PROTOCOL_VERSION
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": method, "params": params}
    owns = client is None
    client = client or httpx.AsyncClient(timeout=_TIMEOUT, follow_redirects=False)
    try:
        response = await client.post(pinned.url, json=body, headers=headers, extensions=_pinned_extensions(pinned))
    except httpx.HTTPError as exc:
        raise A2aClientError(f"could not reach {endpoint_url}: {exc}") from exc
    finally:
        if owns:
            await client.aclose()
    if response.status_code != 200:
        raise A2aClientError(f"{endpoint_url} answered {response.status_code}")
    try:
        payload = response.json()
    except ValueError as exc:
        raise A2aClientError(f"{endpoint_url} did not return JSON") from exc
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        err = payload["error"]
        raise A2aClientError(f"the agent refused: {err.get('message', 'no message')} (code {err.get('code')})")
    if not isinstance(payload, dict) or "result" not in payload:
        raise A2aClientError(f"{endpoint_url} did not return a JSON-RPC result")
    return payload["result"]


def get_task_method(protocol_version: str) -> str:
    return "tasks/get" if protocol_version == "0.3" else "GetTask"
