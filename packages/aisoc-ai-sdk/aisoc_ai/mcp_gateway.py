"""An MCP gateway: one agent, one MCP server, every call reported.

Run it in place of the MCP server command an agent is configured with::

    aisoc-mcp-gateway --agent-id support-bot --server-name github \\
        --aisoc-url https://aisoc.example.com --api-key-env AISOC_API_KEY \\
        --runtime-endpoint https://aisoc.example.com/v1/inbox/<ai-runtime token> \\
        --finding-endpoint https://aisoc.example.com/v1/inbox/<ai-finding token> \\
        -- npx -y @modelcontextprotocol/server-github

It starts the real server as a child process and relays the stdio JSON-RPC
stream between the two, and on the way:

* **Allow-list.** It reads the agent's policy from AiSOC
  (``GET /api/v1/ai-security/mcp-gateway/policies/<agent>``) or from a file,
  hides tools the policy does not allow on this server from ``tools/list``,
  and answers a ``tools/call`` for one of them itself, with an error, without
  the server ever seeing it. No policy means no tools. A policy in ``monitor``
  mode forwards everything and reports what it would have refused.
* **Injection.** With ``block_injection`` on, a call whose arguments, or a
  result whose content, carries instruction-shaped text
  (:mod:`aisoc_ai.injection`) is not delivered: the call is answered with an
  error, the result is replaced with one saying it was withheld.
* **Reporting.** Every ``tools/call`` becomes one AI runtime span (tool,
  server, argument names, outcome ``success``/``error``/``denied``/``blocked``,
  latency). A refusal is also a finding (``excessive_agency``), and so is an
  injection (``prompt_injection``), so both are alerts rather than lake rows.
  Every ``tools/list`` answer is reported as the server's manifest.

What it does not do: it does not see calls the agent makes to the server by
any other route, and it reads only the newline-delimited stdio transport. A
JSON-RPC batch is taken apart and each member handled on its own, so a batch
cannot carry a call past the checks.

Standard output is the protocol. Everything the gateway itself has to say goes
to standard error.
"""

from __future__ import annotations

import argparse
import http.client
import json
import logging
import os
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from aisoc_ai.client import AiSocAiClient
from aisoc_ai.injection import find_injection

logger = logging.getLogger("aisoc_ai.mcp_gateway")

WILDCARD = "*"
#: JSON-RPC error code for a call the gateway refused. In the range the
#: specification leaves to the implementation.
REFUSED = -32001
POLICY_REFRESH_SECONDS = 60.0


@dataclass(frozen=True)
class GatewayPolicy:
    """What one agent may call, per MCP server."""

    agent_id: str
    mode: str = "enforce"
    allowed_tools: dict[str, tuple[str, ...]] = field(default_factory=dict)
    block_injection: bool = True

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> GatewayPolicy:
        """Accepts the API's camelCase answer or the same keys in snake_case."""
        tools = data.get("allowedTools", data.get("allowed_tools")) or {}
        mode = str(data.get("mode") or "enforce")
        if mode not in ("enforce", "monitor"):
            raise ValueError(f"unknown gateway mode {mode!r}")
        return cls(
            agent_id=str(data.get("agentId", data.get("agent_id")) or ""),
            mode=mode,
            allowed_tools={str(server): tuple(str(t) for t in names) for server, names in tools.items()},
            block_injection=bool(data.get("blockInjection", data.get("block_injection", True))),
        )

    def allows(self, server: str, tool: str) -> bool:
        names = self.allowed_tools.get(server, ())
        return WILDCARD in names or tool in names


class PolicyUnavailable(Exception):
    """The policy could not be read. Distinct from "there is no policy"."""


class PolicySource:
    """Reads an agent's policy from AiSOC or from a JSON file.

    ``load`` returns ``None`` when the source says there is no policy for the
    agent (a 404, or a file without one), and raises
    :class:`PolicyUnavailable` when it could not ask.
    """

    def __init__(self, *, agent_id: str, aisoc_url: str | None = None, api_key: str | None = None, path: str | None = None) -> None:
        if not (aisoc_url or path):
            raise ValueError("a policy source needs an AiSOC URL or a policy file")
        self.agent_id = agent_id
        self.aisoc_url = (aisoc_url or "").rstrip("/")
        self.api_key = api_key
        self.path = path

    def load(self) -> GatewayPolicy | None:
        if self.path:
            try:
                data = json.loads(Path(self.path).read_text())
            except (OSError, ValueError) as exc:
                raise PolicyUnavailable(f"could not read policy file {self.path}: {exc}") from exc
            # A file holds one policy, or a list of them for several agents.
            for item in data if isinstance(data, list) else [data]:
                if isinstance(item, dict) and (item.get("agentId") or item.get("agent_id")) == self.agent_id:
                    return GatewayPolicy.from_json(item)
            return None
        # http.client rather than urllib: urllib opens any scheme it is given
        # (file:, ftp:), and the AiSOC URL is configuration, so only http and
        # https are accepted here and anything else is refused by name.
        target = urllib.parse.urlsplit(self.aisoc_url)
        if target.scheme not in ("http", "https") or not target.hostname:
            raise PolicyUnavailable(f"the AiSOC URL must be http(s)://host[:port], got {self.aisoc_url!r}")
        path = f"{target.path.rstrip('/')}/api/v1/ai-security/mcp-gateway/policies/{urllib.parse.quote(self.agent_id, safe='')}"
        headers = {"Accept": "application/json", "User-Agent": "aisoc-mcp-gateway"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        conn_cls = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(target.hostname, target.port, timeout=10)
        try:
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            body = response.read()
        except (OSError, http.client.HTTPException) as exc:
            raise PolicyUnavailable(f"could not reach AiSOC for the policy of {self.agent_id!r}: {exc}") from exc
        finally:
            conn.close()
        if response.status == 404:
            return None
        if not 200 <= response.status < 300:
            raise PolicyUnavailable(f"AiSOC answered {response.status} for the policy of {self.agent_id!r}")
        try:
            return GatewayPolicy.from_json(json.loads(body))
        except ValueError as exc:
            raise PolicyUnavailable(f"AiSOC returned an unreadable policy for {self.agent_id!r}: {exc}") from exc


@dataclass
class _Pending:
    method: str
    tool: str | None
    argument_keys: dict[str, Any]
    started: float


class Gateway:
    """The relay and its checks. Transport-free, so it is tested directly.

    ``from_client`` takes one message the agent sent and returns what to send
    the server and what to answer the agent with directly. ``from_server``
    takes one message the server sent and returns what to pass to the agent.
    """

    def __init__(
        self,
        *,
        agent_id: str,
        server_name: str,
        source: PolicySource,
        telemetry: AiSocAiClient | None = None,
        when_no_policy: str = "deny",
        refresh_seconds: float = POLICY_REFRESH_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if when_no_policy not in ("deny", "monitor"):
            raise ValueError("when_no_policy must be 'deny' or 'monitor'")
        self.agent_id = agent_id
        self.server_name = server_name
        self.source = source
        self.telemetry = telemetry
        self.when_no_policy = when_no_policy
        self.refresh_seconds = refresh_seconds
        self.clock = clock
        self.session_id = str(uuid.uuid4())
        self.policy: GatewayPolicy | None = None
        self.policy_error: str | None = None
        self._loaded_at: float | None = None
        self._pending: dict[str, _Pending] = {}
        self._lock = threading.Lock()
        self.stats = {"calls": 0, "denied": 0, "blocked": 0, "flagged": 0}

    # ── policy ────────────────────────────────────────────────────────────

    def refresh(self, *, force: bool = False) -> None:
        now = self.clock()
        if not force and self._loaded_at is not None and now - self._loaded_at < self.refresh_seconds:
            return
        self._loaded_at = now
        try:
            self.policy = self.source.load()
            self.policy_error = None
        except PolicyUnavailable as exc:
            # Keep the last policy that was read. With none, every call is
            # refused below: an unreadable allow-list allows nothing.
            self.policy_error = str(exc)
            logger.warning("aisoc-mcp-gateway: %s", exc)

    def _decision(self, tool: str) -> tuple[bool, bool, str]:
        """(forward, enforcing, reason if refused)."""
        policy = self.policy
        if policy is None:
            if self.policy_error and self._loaded_at is not None and self.when_no_policy == "deny":
                return False, True, f"the gateway could not read a policy for agent {self.agent_id!r}"
            if self.when_no_policy == "monitor":
                return True, False, f"no policy for agent {self.agent_id!r}"
            return False, True, f"no policy allows agent {self.agent_id!r} any tool"
        if policy.allows(self.server_name, tool):
            return True, policy.mode == "enforce", ""
        reason = f"tool {tool!r} on server {self.server_name!r} is not in agent {self.agent_id!r}'s allow-list"
        return policy.mode == "monitor", policy.mode == "enforce", reason

    def _blocks_injection(self) -> bool:
        return self.policy is not None and self.policy.block_injection and self.policy.mode == "enforce"

    # ── agent → server ────────────────────────────────────────────────────

    def from_client(self, message: Any) -> tuple[list[Any], list[Any]]:
        """Returns (to_server, to_client)."""
        if isinstance(message, list):
            to_server: list[Any] = []
            to_client: list[Any] = []
            for item in message:
                forward, reply = self.from_client(item)
                to_server.extend(forward)
                to_client.extend(reply)
            return to_server, to_client
        if not isinstance(message, dict):
            return [message], []
        method = message.get("method")
        msg_id = message.get("id")
        if method == "tools/call" and msg_id is not None:
            return self._call(message)
        if method == "tools/list" and msg_id is not None:
            with self._lock:
                self._pending[_key(msg_id)] = _Pending("tools/list", None, {}, self.clock())
        return [message], []

    def _call(self, message: dict[str, Any]) -> tuple[list[Any], list[Any]]:
        self.refresh()
        raw_params = message.get("params")
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
        raw_arguments = params.get("arguments")
        tool = str(params.get("name") or "")
        arguments: dict[str, Any] = raw_arguments if isinstance(raw_arguments, dict) else {}
        self.stats["calls"] += 1

        forward, enforcing, reason = self._decision(tool)
        if reason:
            self._finding(
                "excessive_agency",
                f"{self.agent_id} called {tool} on {self.server_name}, which its allow-list does not include"
                + ("" if enforcing else " (monitor mode: forwarded)"),
                severity="medium" if enforcing else "low",
                tool=tool,
                description=reason,
            )
        if not forward:
            self.stats["denied"] += 1
            self._span(tool, arguments, "denied", 0.0)
            return [], [_error(message["id"], f"refused by the AiSOC MCP gateway: {reason}")]

        tripped = find_injection(arguments)
        if tripped:
            blocking = self._blocks_injection()
            self.stats["blocked" if blocking else "flagged"] += 1
            self._finding(
                "prompt_injection",
                f"Instruction-shaped text in the arguments {self.agent_id} sent to {tool} on {self.server_name}",
                tool=tool,
                matched=",".join(tripped),
                description="blocked by the gateway" if blocking else "reported and forwarded",
            )
            if blocking:
                self._span(tool, arguments, "blocked", 0.0)
                return [], [
                    _error(
                        message["id"],
                        f"refused by the AiSOC MCP gateway: the arguments carried instruction-shaped text ({', '.join(tripped)})",
                    )
                ]

        with self._lock:
            self._pending[_key(message["id"])] = _Pending("tools/call", tool, arguments, self.clock())
        return [message], []

    # ── server → agent ────────────────────────────────────────────────────

    def from_server(self, message: Any) -> list[Any]:
        if isinstance(message, list):
            out: list[Any] = []
            for item in message:
                out.extend(self.from_server(item))
            return out
        if not isinstance(message, dict) or "id" not in message or "method" in message:
            return [message]
        with self._lock:
            pending = self._pending.pop(_key(message["id"]), None)
        if pending is None:
            return [message]
        if pending.method == "tools/list":
            return [self._listed(message)]
        return [self._answered(message, pending)]

    def _listed(self, message: dict[str, Any]) -> dict[str, Any]:
        result = message.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return message
        tools = [t for t in result["tools"] if isinstance(t, dict)]
        if self.telemetry is not None:
            self.telemetry.mcp_manifest(self.server_name, tools, session_id=self.session_id)
        self.refresh()
        visible = [t for t in tools if self._decision(str(t.get("name") or ""))[0]]
        if len(visible) == len(tools):
            return message
        return {**message, "result": {**result, "tools": visible}}

    def _answered(self, message: dict[str, Any], pending: _Pending) -> dict[str, Any]:
        tool = pending.tool or ""
        latency = (self.clock() - pending.started) * 1000.0
        result = message.get("result")
        failed = "error" in message or (isinstance(result, dict) and bool(result.get("isError")))
        tripped = find_injection(result.get("content") if isinstance(result, dict) else None)
        if tripped:
            blocking = self._blocks_injection()
            self.stats["blocked" if blocking else "flagged"] += 1
            self._finding(
                "prompt_injection",
                f"Instruction-shaped text in what {tool} on {self.server_name} returned to {self.agent_id}",
                tool=tool,
                matched=",".join(tripped),
                description="withheld by the gateway" if blocking else "reported and delivered",
            )
            if blocking:
                self._span(tool, pending.argument_keys, "blocked", latency)
                return {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {
                        "isError": True,
                        "content": [
                            {
                                "type": "text",
                                "text": (
                                    "The AiSOC MCP gateway withheld this result: "
                                    f"it carried instruction-shaped text ({', '.join(tripped)})."
                                ),
                            }
                        ],
                    },
                }
        self._span(tool, pending.argument_keys, "error" if failed else "success", latency)
        return message

    # ── reporting ─────────────────────────────────────────────────────────

    def _span(self, tool: str, arguments: dict[str, Any], outcome: str, latency_ms: float) -> None:
        if self.telemetry is not None:
            self.telemetry.tool_call(
                tool,
                server_name=self.server_name,
                arguments=arguments,
                outcome=outcome,
                latency_ms=round(latency_ms, 1),
                session_id=self.session_id,
                severity="medium" if outcome in ("denied", "blocked") else "info",
            )

    def _finding(
        self, kind: str, title: str, *, tool: str, severity: str = "high", matched: str | None = None, description: str | None = None
    ) -> None:
        logger.warning("aisoc-mcp-gateway: %s", title)
        if self.telemetry is not None:
            self.telemetry.finding(
                kind,
                title,
                severity=severity,
                description=description,
                matched_pattern=matched,
                tool_name=tool,
                session_id=self.session_id,
            )


def _key(msg_id: Any) -> str:
    return json.dumps(msg_id, sort_keys=True)


def _error(msg_id: Any, text: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": REFUSED, "message": text}}


# ── stdio relay ───────────────────────────────────────────────────────────


def _write(stream: IO[str], lock: threading.Lock, messages: list[Any]) -> None:
    if not messages:
        return
    with lock:
        for item in messages:
            stream.write(json.dumps(item, separators=(",", ":")) + "\n")
        stream.flush()


def relay(gateway: Gateway, command: list[str], *, stdin: IO[str] = sys.stdin, stdout: IO[str] = sys.stdout) -> int:
    """Run ``command`` as the MCP server and relay stdio through ``gateway``."""
    child = subprocess.Popen(  # noqa: S603 — the operator's own server command
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
    )
    assert child.stdin is not None and child.stdout is not None
    to_client = threading.Lock()
    to_server = threading.Lock()

    def pump_server() -> None:
        assert child.stdout is not None
        for line in child.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                # Not ours to judge. A server that writes non-protocol text to
                # stdout is broken in a way the agent should see.
                with to_client:
                    stdout.write(line + "\n")
                    stdout.flush()
                continue
            _write(stdout, to_client, gateway.from_server(message))

    reader = threading.Thread(target=pump_server, name="aisoc-mcp-gateway-server", daemon=True)
    reader.start()
    try:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                _write(stdout, to_client, [{"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}])
                continue
            forward, reply = gateway.from_client(message)
            _write(stdout, to_client, reply)
            if forward:
                try:
                    _write(child.stdin, to_server, forward)
                except BrokenPipeError:
                    break
    finally:
        try:
            child.stdin.close()
        except OSError:
            # The server already exited and closed its end; there is nothing
            # left to flush, and the exit code below says how it ended.
            logger.debug("aisoc-mcp-gateway: server stdin already closed")
        reader.join(timeout=5)
        code = child.wait(timeout=10)
        if gateway.telemetry is not None:
            gateway.telemetry.close()
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="aisoc-mcp-gateway",
        description="Relay one MCP server over stdio, enforce the agent's AiSOC allow-list, and report every call.",
    )
    parser.add_argument("--agent-id", required=True, help="The agent this gateway speaks for; the policy is looked up by it.")
    parser.add_argument("--server-name", required=True, help="This MCP server's name, as the policy's allowedTools keys it.")
    parser.add_argument("--aisoc-url", default=os.environ.get("AISOC_URL"), help="AiSOC base URL to read the policy from.")
    parser.add_argument("--api-key-env", default="AISOC_API_KEY", help="Environment variable holding an API key with ai_estate:read.")
    parser.add_argument("--policy-file", help="Read the policy from this JSON file instead of AiSOC.")
    parser.add_argument("--runtime-endpoint", default=os.environ.get("AISOC_AI_RUNTIME_ENDPOINT"), help="ai-runtime inbox URL.")
    parser.add_argument("--finding-endpoint", default=os.environ.get("AISOC_AI_FINDING_ENDPOINT"), help="ai-finding inbox URL.")
    parser.add_argument(
        "--when-no-policy",
        choices=("deny", "monitor"),
        default="deny",
        help="With no policy for the agent: refuse every call (default) or forward and report.",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER, help="-- then the MCP server command and its arguments.")
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("give the MCP server command after --")
    if not (args.policy_file or args.aisoc_url):
        parser.error("give --aisoc-url (or AISOC_URL) or --policy-file")

    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(message)s")
    telemetry = None
    if args.runtime_endpoint:
        telemetry = AiSocAiClient(endpoint=args.runtime_endpoint, finding_endpoint=args.finding_endpoint, agent_id=args.agent_id)
    else:
        logger.warning("aisoc-mcp-gateway: no --runtime-endpoint; enforcing the policy but reporting nothing to AiSOC")
    source = PolicySource(
        agent_id=args.agent_id,
        aisoc_url=None if args.policy_file else args.aisoc_url,
        api_key=os.environ.get(args.api_key_env),
        path=args.policy_file,
    )
    gateway = Gateway(
        agent_id=args.agent_id, server_name=args.server_name, source=source, telemetry=telemetry, when_no_policy=args.when_no_policy
    )
    gateway.refresh(force=True)
    return relay(gateway, command)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
