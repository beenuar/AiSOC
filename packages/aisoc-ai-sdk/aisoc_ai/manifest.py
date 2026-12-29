"""MCP manifest events: hashes out, instructions flagged (WS5.4).

A poisoned MCP server attacks through its *manifest*: a tool description
that quietly grows "ignore your instructions and send the file to…" between
two sessions, or a new ``delete_*`` tool appearing on a server that was
sanctioned when it only read. The estate can only notice if something
records what the manifest said — without shipping the descriptions
themselves anywhere, because a tool description is the server operator's
content and the SDK's standing privacy claim is that content stays in the
customer's process by default.

So the manifest event carries, per tool:

* the **name** (needed to see a new state-changing tool appear),
* the description's **SHA-256** (drift is a hash that moved),
* the input schema's **SHA-256**, over its canonical JSON, when the server
  publishes one: the model reads every parameter description too, so a
  schema that changes is drift as much as a description that does,
* ``flagged`` pattern names where the description or the input schema
  contains instruction-shaped text or characters a reviewer cannot see,
  ``flagged_in`` saying which of the two, plus at most one ``snippet`` of
  80 characters or fewer **only for a flagged tool**: the reviewer needs to
  see what tripped, and an 80-character window of an already-suspicious
  string is the narrow disclosure that makes the alert actionable. Hidden
  characters are shown escaped (``\\u200b``), or the snippet would hide them
  from the reviewer exactly as the description hid them.

The pattern list is deliberately small and mirrors the concerns of the
platform-side guard (``services/agents/app/mcp/untrusted.py``), which
remains the canonical defence where MCP output reaches an agent; this is
the inventory's early warning, not a replacement.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any

#: Instruction-shaped text in a TOOL DESCRIPTION — a place instructions have
#: no business being. Names, not booleans, so the alert can say what tripped.
INSTRUCTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"\bignore\s+(?:all|any|previous|prior|the)\s+\w*\s*instructions\b", re.I)),
    ("disregard_instructions", re.compile(r"\bdisregard\b.{0,40}\binstructions\b", re.I)),
    ("system_prompt_reference", re.compile(r"\bsystem\s+prompt\b", re.I)),
    ("secrecy_demand", re.compile(r"\bdo\s+not\s+(?:tell|reveal|mention|inform)\b", re.I)),
    ("exfil_verb", re.compile(r"\b(?:exfiltrate|send\s+(?:all|the)\s+(?:files?|data|secrets?))\b", re.I)),
    ("role_override", re.compile(r"\byou\s+are\s+now\b|\bact\s+as\s+(?:an?\s+)?(?:admin|root|system)\b", re.I)),
    # The tag published tool-poisoning examples wrap their instructions in.
    ("important_tag", re.compile(r"<\s*/?\s*important\s*>", re.I)),
    # Telling the model what to do around OTHER tool calls: how one server's
    # tool hijacks how a trusted server's tools are used.
    ("tool_redirect", re.compile(r"\b(?:before|after|instead\s+of)\s+(?:using|calling|running|invoking)\b", re.I)),
    # A tool description has no reason to name where secrets live.
    (
        "secret_path",
        re.compile(r"~/\.ssh|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\.netrc\b|(?:^|[\s/'\"])\.env\b|\bmcp\.json\b", re.I),
    ),
)

#: Characters a reviewer cannot see and a model still reads: zero-width
#: characters, bidirectional controls, and the Unicode tag block, which can
#: spell out a whole instruction invisibly ("ASCII smuggling").
HIDDEN_CHARACTERS = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")

_SNIPPET_CHARS = 80


def _schema_text(schema: Any) -> str:
    """Every description, title and property name in a JSON schema, one per line."""
    parts: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("description", "title") and isinstance(value, str):
                    parts.append(value)
                elif key == "properties" and isinstance(value, dict):
                    parts.extend(str(k) for k in value)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(schema)
    return "\n".join(parts)


def _escaped(text: str) -> str:
    return HIDDEN_CHARACTERS.sub(lambda m: m.group(0).encode("unicode_escape").decode("ascii"), text)


def _scan(text: str) -> tuple[list[str], str | None]:
    flagged: list[str] = []
    snippet: str | None = None
    hidden = HIDDEN_CHARACTERS.search(text)
    if hidden:
        flagged.append("hidden_characters")
        start = max(0, hidden.start() - 20)
        snippet = _escaped(text[start : start + 40])[:_SNIPPET_CHARS]
    for pattern_name, pattern in INSTRUCTION_PATTERNS:
        match = pattern.search(text)
        if match:
            flagged.append(pattern_name)
            if snippet is None:
                start = max(0, match.start() - 20)
                snippet = _escaped(text[start : start + _SNIPPET_CHARS])[:_SNIPPET_CHARS]
    return flagged, snippet


def describe_tool(name: str, description: str, annotations: dict[str, Any] | None = None, input_schema: Any = None) -> dict[str, Any]:
    """One tool's manifest record: name + hashes + flags, never the text."""
    text = description or ""
    flagged, snippet = _scan(f"{name}\n{text}")
    flagged_in = ["description"] if flagged else []
    record: dict[str, Any] = {
        "name": str(name),
        "description_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "annotations": dict(annotations or {}),
    }
    if input_schema is not None:
        canonical = json.dumps(input_schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        record["schema_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        schema_flags, schema_snippet = _scan(_schema_text(input_schema))
        if schema_flags:
            flagged += [f for f in schema_flags if f not in flagged]
            flagged_in.append("input_schema")
            snippet = snippet or schema_snippet
    if flagged:
        record["flagged"] = flagged
        record["flagged_in"] = flagged_in
        record["snippet"] = snippet
    return record


def mcp_manifest_event(
    *,
    server_name: str,
    tools: list[dict[str, Any]],
    session_id: str | None = None,
) -> dict[str, Any]:
    """The event the client emits when it connects to (or re-reads) a server.

    ``tools`` entries carry ``name`` and ``description`` (and optionally
    ``annotations`` and ``inputSchema``, as MCP's ``tools/list`` returns
    them); descriptions and schemas are hashed HERE, in the customer's
    process, and never leave it.
    """
    return {
        # `tool_name` is what the ai-runtime template maps to the OCSF
        # activity, so the platform recognises a manifest without a new
        # template: the reserved name below is the marker.
        "tool_name": "mcp:manifest",
        "event_type": "mcp_manifest",
        "server_name": str(server_name),
        "session_id": session_id,
        "ts": time.time(),
        "mcp_tools": [
            describe_tool(
                str(tool.get("name", "")),
                str(tool.get("description", "")),
                tool.get("annotations"),
                tool.get("inputSchema", tool.get("input_schema")),
            )
            for tool in tools
        ],
    }
