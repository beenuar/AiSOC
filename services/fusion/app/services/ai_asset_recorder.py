"""Build the observed AI estate out of the event stream.

Depth plan 6.1. This is the writer behind ``aisoc_ai_assets``, and it sits on
the fusion consumer's raw-events branch because that is the one path every
normalized event already travels on the default profile. A recorder behind a
flag, or in a service CORE does not start, is a table nothing writes and a
console page that renders "no AI estate" to a tenant that has one.

What it reads
-------------
Three shapes, each identified by what the ingest normalizer stamped on it
rather than by guessing from field presence:

* ``ai-runtime`` and ``ai-finding`` — the SDK and gateway telemetry. These
  name the agent, the model, the MCP server and the human it acted for.
  ``agentmetry`` rides the same branch: its inbox template maps the coding
  agent onto the identical slots (``agent.name`` → ``actor.process.name``,
  ``actor.id`` → ``actor.user.name``, ``host_id`` →
  ``src_endpoint.hostname``) precisely so this recorder and the graph
  projection read one shape.
* ``llm_usage`` provider audit events — these name a provider key and the
  account that minted it, and nothing about any device.
* OCSF Process Activity (class 1007) carrying a known coding-agent or MCP
  server binary — these name the device and the binary, and nothing about
  the model. Depth 6.2 widens this set; the hook is here so the two items do
  not have to touch the same file twice.

Each row records which of the three saw it, because an analyst reading an
asset with no device needs to know whether the link is missing or whether
that source could never have supplied it.

Why it buffers
--------------
A busy agent emits a span per tool call. Upserting per span would put a
write on the hot path of every AI event in the deployment to update a
``last_seen_at`` that nobody reads at that resolution. Sightings coalesce in
memory by identity and flush on size or age, the same shape the lake writer
uses, so one row is written per asset per flush interval however chatty the
agent is.

Fail-soft, in one direction
---------------------------
A Postgres outage drops the buffered sightings and logs it. It must never
wedge the consumer: an inventory is a governance surface, and losing an hour
of it is survivable in a way that stalling alert promotion is not. The drop
is counted and logged at ``warning`` so a quiet inventory is diagnosable
rather than mysterious.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog

logger = structlog.get_logger()

#: Flush when either is reached. Sized so a tenant with one agent still sees
#: its first asset inside a minute of the first span.
_MAX_PENDING = 200
_MAX_AGE_SECONDS = 30.0

#: Process names that mean a coding agent is running on a device. Matched on
#: the executable's base name, lowercased. Deliberately a small, named list
#: rather than a substring heuristic: "agent" matches half the EDR estate,
#: and a false positive here puts somebody's antivirus on an AI inventory.
CODING_AGENT_PROCESSES: dict[str, str] = {
    "claude": "Anthropic",
    "codex": "OpenAI",
    "aider": "Aider",
    "goose": "Block",
    "continue": "Continue",
    "opencode": "OpenCode",
    "gemini": "Google",
    "copilot": "GitHub",
    "copilot-language-server": "GitHub",
    "amazonq": "Amazon",
    "cline": "Cline",
}

#: Process names that mean an MCP server is running locally. Matched as a
#: prefix on the executable's base name, never as a substring anywhere: `uvx`
#: as a substring matches nothing useful and `mcp` as one matches `mcpelauncher`.
MCP_SERVER_PROCESSES: tuple[str, ...] = (
    "mcp-server",
    "mcp_server",
    "mcp-proxy",
)

#: Configuration files the popular MCP clients read, and the client each
#: belongs to. Depth plan 6.2 names these explicitly, and they are a
#: different kind of evidence from a running process: a config file says a
#: server is *wired in*, which survives a reboot and survives a `ps` that
#: happened to miss the window.
#:
#: Matched on a path suffix rather than an absolute path, because every one
#: of them sits under a per-user home directory whose shape differs across
#: macOS, Linux and Windows. Each entry was taken from the client's own
#: published configuration documentation.
MCP_CLIENT_CONFIGS: tuple[tuple[str, str], ...] = (
    ("/claude/claude_desktop_config.json", "Claude Desktop"),
    ("/.claude.json", "Claude Code"),
    ("/.cursor/mcp.json", "Cursor"),
    ("/.codeium/windsurf/mcp_config.json", "Windsurf"),
    ("/code/user/mcp.json", "VS Code"),
    ("/.vscode/mcp.json", "VS Code"),
    ("/.continue/config.json", "Continue"),
    ("/.aws/amazonq/mcp.json", "Amazon Q"),
    ("/.gemini/settings.json", "Gemini CLI"),
    ("/.codex/config.toml", "Codex CLI"),
    ("/.config/zed/settings.json", "Zed"),
)

#: Directories an editor keeps its extensions in. The path under one of these
#: carries `<publisher>.<name>-<version>`, which is where the extension's
#: identity comes from.
IDE_EXTENSION_DIRS: tuple[str, ...] = (
    "/.vscode/extensions/",
    "/.vscode-insiders/extensions/",
    "/.vscode-server/extensions/",
    "/.cursor/extensions/",
    "/.windsurf/extensions/",
)

#: Extension publishers and names that are AI assistants. Deliberately a
#: named list: an editor has hundreds of extensions and six of them are AI,
#: so listing all of them would turn the AI inventory into a package manifest
#: and make the column that matters unreadable.
AI_IDE_EXTENSIONS: dict[str, str] = {
    "github.copilot": "GitHub",
    "github.copilot-chat": "GitHub",
    "continue.continue": "Continue",
    "codeium.codeium": "Codeium",
    "amazonwebservices.amazon-q-vscode": "Amazon",
    "tabnine.tabnine-vscode": "Tabnine",
    "sourcegraph.cody-ai": "Sourcegraph",
    "google.geminicodeassist": "Google",
    "anthropic.claude-code": "Anthropic",
}

#: Command-line flags that disable an agent's permission prompts. The single
#: highest-signal attribute an endpoint source can supply, and the only place
#: it appears: an agent started this way takes no human confirmation before
#: acting.
NO_PROMPT_FLAGS: tuple[str, ...] = (
    "--dangerously-skip-permissions",
    "--yolo",
    "--auto-approve",
    "--no-confirm",
    "--yes-always",
    "--full-auto",
)

#: Connector fields that carry an executable's name or path, in the order
#: they are consulted. Read from each connector's own `normalize()` rather
#: than assumed: `windows_event` sets `process_name` and lifts `Image` out of
#: `EventData`; `auditd` emits `exe`; an osquery row's columns arrive under
#: whatever the query selected, which for `processes` is `name` and `path`.
#:
#: This list is the item. The OCSF canonical field map carries `title`,
#: `external_id` and the identity aliases and nothing else, so a reader
#: looking for `process.name` on the OCSF event finds `None` for every
#: endpoint source this product has.
PROCESS_FIELDS: tuple[str, ...] = ("process_name", "Image", "exe", "name", "path", "process")

#: Connector fields carrying a command line, same reasoning.
COMMAND_LINE_FIELDS: tuple[str, ...] = ("CommandLine", "cmdline", "cmd_line", "command_line", "argv")

#: Connector fields carrying a file path, for the config-file and extension
#: evidence. `path` doubles as a process path, which is why the file rules
#: run only when the process rules have already declined.
FILE_PATH_FIELDS: tuple[str, ...] = ("path", "file_path", "target_path", "filename")

#: Connector fields carrying the device, in order.
DEVICE_FIELDS: tuple[str, ...] = ("hostname", "host_hostname", "computer", "Computer", "device_name", "host")

#: Connector fields carrying the acting user, in order.
PRINCIPAL_FIELDS: tuple[str, ...] = ("username", "user", "actor", "TargetUserName", "SubjectUserName", "user_name")

#: The six kinds. Mirrors `app.models.ai_asset.AI_ASSET_KINDS` in the API
#: service; the two cannot import each other because both package their code
#: as a top-level ``app``, which is the same reason the capability vocabulary
#: is mirrored rather than shared.
KIND_AI_APP = "ai_app"
KIND_CODING_AGENT = "coding_agent"
KIND_MCP_SERVER = "mcp_server"
KIND_IDE_EXTENSION = "ide_extension"
KIND_PROVIDER_KEY = "provider_key"
KIND_OAUTH_GRANT = "oauth_grant"

ALL_KINDS = (
    KIND_AI_APP,
    KIND_CODING_AGENT,
    KIND_MCP_SERVER,
    KIND_IDE_EXTENSION,
    KIND_PROVIDER_KEY,
    KIND_OAUTH_GRANT,
)

#: Every discovery source a row may carry. Mirrors the CHECK constraint in
#: `105_ai_assets.sql` and `AI_ASSET_SOURCES` in the API model.
DISCOVERY_SOURCES: tuple[str, ...] = ("ai_runtime", "endpoint", "provider_audit", "oauth_audit", "declared", "network")


@dataclass(frozen=True)
class SourceCapability:
    """What one discovery source can and cannot see.

    Depth plan 6.2 asks for this in words — *record what each source can and
    cannot see* — and the second half is the half that matters. A table
    listing only what a source provides reads as complete coverage; the blind
    spots are what an analyst needs when a column on the inventory page is
    empty, because "no device" and "this source has never carried a device"
    are different facts and only one of them is a finding.
    """

    sees: tuple[str, ...]
    cannot_see: tuple[str, ...]
    connectors: tuple[str, ...]


SOURCE_CAPABILITIES: dict[str, SourceCapability] = {
    "ai_runtime": SourceCapability(
        sees=("agent identity", "model", "provider", "tool names", "the human it acted for", "prompt secret shapes"),
        cannot_see=(
            "the device, unless the app reports a hostname",
            "anything about an agent that is not instrumented",
            "a process that never called a model",
        ),
        connectors=("ai_gateway", "inbox ai-runtime template", "inbox ai-finding template"),
    ),
    "endpoint": SourceCapability(
        sees=(
            "the device",
            "the binary and its command line",
            "whether permission prompts were disabled",
            "MCP client configuration files",
            "IDE extension directories",
        ),
        cannot_see=(
            "which model was called",
            "which tools were invoked",
            "what the prompt contained",
            "an agent running somewhere with no endpoint agent",
        ),
        connectors=("fleetdm", "osctrl", "auditd", "windows_event"),
    ),
    "provider_audit": SourceCapability(
        sees=("the provider account", "who minted or used a key", "role and logging changes"),
        cannot_see=(
            "any device",
            "which application used the key",
            "anything about a key minted outside the audited organisation",
        ),
        connectors=("llm_usage",),
    ),
    "oauth_audit": SourceCapability(
        sees=("the application that was granted access", "the scopes granted", "who consented"),
        cannot_see=("any device", "what the application did with the grant", "a grant made in an unaudited directory"),
        connectors=("llm_usage", "google_workspace", "azure_entra"),
    ),
    "network": SourceCapability(
        sees=("the AI product's domain", "the internal address or device that reached it", "the user, when the gateway names one"),
        cannot_see=(
            "what was sent to the product, prompts included",
            "which model or account was used",
            "traffic that bypasses the gateway or resolver",
        ),
        connectors=("cisco_umbrella", "netskope", "zscaler", "cloudflare_zt"),
    ),
    "declared": SourceCapability(
        sees=("whatever an operator wrote down",),
        cannot_see=("anything nobody declared, which is the population this inventory exists to find",),
        connectors=("console",),
    ),
}

_UPSERT_SQL = """
INSERT INTO aisoc_ai_assets (
    tenant_id, kind, external_id, display_name, vendor, discovery_source,
    principal, device, attributes, risk_score, risk_reasons,
    first_seen_at, last_seen_at, observation_count
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11::jsonb, $12, $13, $14)
ON CONFLICT ON CONSTRAINT aisoc_ai_assets_identity DO UPDATE SET
    -- LEAST/GREATEST rather than assignment: a replayed Kafka batch or a
    -- late-arriving span must not be able to move first_seen_at forward,
    -- which would erase the one fact an inventory exists to keep.
    first_seen_at     = LEAST(aisoc_ai_assets.first_seen_at, EXCLUDED.first_seen_at),
    last_seen_at      = GREATEST(aisoc_ai_assets.last_seen_at, EXCLUDED.last_seen_at),
    observation_count = aisoc_ai_assets.observation_count + EXCLUDED.observation_count,
    display_name      = COALESCE(EXCLUDED.display_name, aisoc_ai_assets.display_name),
    vendor            = COALESCE(EXCLUDED.vendor, aisoc_ai_assets.vendor),
    -- A later sighting that did not learn the person must not erase one an
    -- earlier sighting did. COALESCE in this order keeps the newer value
    -- when there is one and the older value when there is not.
    principal         = COALESCE(EXCLUDED.principal, aisoc_ai_assets.principal),
    attributes        = aisoc_ai_assets.attributes || EXCLUDED.attributes,
    -- A judged asset's score is OWNED by the sanction route:
    -- `_score()` is sanction-blind by design ("a newly observed asset is by
    -- definition one nobody has judged yet"), so letting it overwrite a
    -- judged row silently erased ai_inventory's +30 "Reviewed and refused,
    -- and still running" and replaced the reason with the factually false
    -- "Not declared" on every re-observation. The flush refreshes an
    -- UNJUDGED asset's score (the recorder's is the only one there is) and
    -- leaves a judged one — refused and approved alike — to the route that
    -- judged it, which recomputes when the judgement changes.
    risk_score        = CASE WHEN aisoc_ai_assets.sanctioned IS NOT NULL
                             THEN aisoc_ai_assets.risk_score
                             ELSE EXCLUDED.risk_score END,
    risk_reasons      = CASE WHEN aisoc_ai_assets.sanctioned IS NOT NULL
                             THEN aisoc_ai_assets.risk_reasons
                             ELSE EXCLUDED.risk_reasons END,
    updated_at        = NOW()
-- `xmax = 0` holds only for a row this statement inserted: the first
-- sighting of an asset, which is when shadow AI is news.
RETURNING aisoc_ai_assets.sanctioned, (aisoc_ai_assets.xmax = 0) AS inserted
"""

#: A newly seen, unreviewed AI asset at or above this score is raised for
#: triage once. Being undeclared, unlinked to a person and unlinked to a
#: device add up to 45 at most, so reaching 50 takes a real risk: a broad
#: OAuth scope, prompts disabled, an unvetted install, secrets in prompts or
#: tools that change an estate. Below it the asset waits in the inventory.
SHADOW_ALERT_SCORE = 50


@dataclass
class _Sighting:
    """One asset as last seen, with everything merged in."""

    tenant_id: str
    kind: str
    external_id: str
    device: str | None
    display_name: str | None = None
    vendor: str | None = None
    discovery_source: str = "ai_runtime"
    principal: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0

    @property
    def identity(self) -> tuple[str, str, str, str]:
        # The device participates in identity, and the empty string stands in
        # for "no device" so two unlinked sightings of one provider key
        # coalesce rather than accumulating. The database agrees through
        # NULLS NOT DISTINCT on the same tuple.
        return (self.tenant_id, self.kind, self.external_id, self.device or "")

    def merge(self, other: _Sighting) -> None:
        self.count += other.count
        self.first_seen = min(self.first_seen, other.first_seen) if self.first_seen else other.first_seen
        self.last_seen = max(self.last_seen, other.last_seen)
        self.display_name = other.display_name or self.display_name
        self.vendor = other.vendor or self.vendor
        self.principal = other.principal or self.principal
        for key, value in other.attributes.items():
            if key in ("tools", "models", "prompt_secret_kinds"):
                merged = set(self.attributes.get(key, [])) | set(value or [])
                self.attributes[key] = sorted(merged)
            else:
                self.attributes[key] = value


def _nested(obj: Any, *path: str) -> Any:
    cur: Any = obj
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _text(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()[:255]
    return None


def _basename(path: str) -> str:
    stem = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return stem[:-4] if stem.endswith(".exe") else stem


#: — the shadow-AI catalog: a vendor's own documented product domain
#: per row, shipped as data with per-row provenance (`ai_app_catalog.json`).
#: Suffix-matched so `eu.api.openai.com` still matches `api.openai.com`'s
#: vendor; a miss is a miss — nothing is inferred.
_CATALOG_PATH = Path(__file__).resolve().parents[1] / "data" / "ai_app_catalog.json"

#: Connector types whose events are network-telemetry sightings: the SWG /
#: DNS / zero-trust connectors. A sighting from these sources can see the
#: DOMAIN and never the prompt, and says so.
_NETWORK_SOURCES = frozenset({"zscaler", "netskope", "cisco_umbrella", "cloudflare_zt"})


def _load_catalog() -> tuple[int, dict[str, dict[str, str]]]:
    try:
        doc = json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))
        return int(doc.get("version") or 0), {
            str(row["domain"]).lower(): {"app": str(row["app"]), "category": str(row["category"])} for row in doc.get("apps") or []
        }
    except (OSError, ValueError, KeyError, TypeError) as exc:  # pragma: no cover — a broken data file
        logger.warning("ai_asset_recorder.catalog_load_failed", error=str(exc)[:200])
        return 0, {}


_CATALOG_VERSION, _CATALOG = _load_catalog()

# ── MCP manifests — versioned, drift-detected ────────────────────────

_MANIFEST_LATEST_SQL = """
SELECT version, tools FROM aisoc_ai_mcp_manifests
WHERE tenant_id = $1 AND server_name = $2
ORDER BY version DESC LIMIT 1
"""

_MANIFEST_TOUCH_SQL = """
UPDATE aisoc_ai_mcp_manifests SET last_seen = NOW()
WHERE tenant_id = $1 AND server_name = $2 AND version = $3
"""

#: Every other server's latest manifest for the tenant: a tool name that
#: another server already provides is how a poisoned server shadows a
#: trusted one.
_MANIFEST_OTHERS_SQL = """
SELECT DISTINCT ON (server_name) server_name, tools FROM aisoc_ai_mcp_manifests
WHERE tenant_id = $1 AND server_name <> $2
ORDER BY server_name, version DESC
"""

_MANIFEST_INSERT_SQL = """
INSERT INTO aisoc_ai_mcp_manifests (tenant_id, server_name, version, tools)
VALUES ($1, $2, $3, $4::jsonb)
ON CONFLICT ON CONSTRAINT aisoc_ai_mcp_manifests_version DO NOTHING
"""

#: A newly added tool whose NAME says it changes state. Heuristic and
#: reviewable — the point is that a read-only server growing a `delete_repo`
#: tool between manifests is exactly the poisoning shape.
_STATE_CHANGING_RE = re.compile(
    r"(?:^|_|-)(?:write|delete|remove|create|update|exec|execute|run|send|post|deploy|drop|kill|push)(?:$|_|-)",
    re.I,
)


def _identity(tool: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        str(tool.get("name")),
        str(tool.get("description_sha256")),
        str(tool.get("schema_sha256")),
        json.dumps(tool.get("annotations") or {}, sort_keys=True),
    )


async def _shadowing(
    conn: Any, tenant_id: Any, server_name: str, previous: list[dict[str, Any]], current: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Tools this server newly provides that another of the tenant's servers already does."""
    new_names = {str(t.get("name")) for t in current} - {str(t.get("name")) for t in previous}
    if not new_names:
        return []
    owners: dict[str, list[str]] = {}
    for row in await conn.fetch(_MANIFEST_OTHERS_SQL, tenant_id, server_name):
        stored = row["tools"]
        tools = json.loads(stored) if isinstance(stored, str) else list(stored or [])
        for tool in tools:
            name = str(tool.get("name"))
            if name in new_names:
                owners.setdefault(name, []).append(str(row["server_name"]))
    return [{"kind": "tool_name_shadowing", "tool": name, "other_servers": sorted(servers)} for name, servers in sorted(owners.items())]


def _manifest_drift(previous: list[dict[str, Any]], current: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What changed between two manifests, as named findings.

    The shapes: a description, input-schema or annotation change on an
    existing tool (a schema is read by the model as much as a description),
    a newly added state-changing tool, and instruction-shaped text or hidden
    characters flagged in the current manifest (the SDK flags them
    client-side, in the description or the input schema; the platform
    repeats them as a finding so they reach triage even when nothing else
    drifted). Shadowing needs the other servers' manifests and is found in
    the flush.
    """
    findings: list[dict[str, Any]] = []
    prev_by_name = {str(t.get("name")): t for t in previous}
    for tool in current:
        name = str(tool.get("name"))
        before = prev_by_name.get(name)
        if before is None:
            if _STATE_CHANGING_RE.search(name):
                findings.append({"kind": "new_state_changing_tool", "tool": name})
            continue
        if str(before.get("description_sha256")) != str(tool.get("description_sha256")):
            findings.append({"kind": "description_drift", "tool": name})
        # Only when both carry a hash: an SDK that starts sending schemas is
        # not every tool's schema changing.
        if before.get("schema_sha256") and tool.get("schema_sha256") and before["schema_sha256"] != tool["schema_sha256"]:
            findings.append({"kind": "schema_drift", "tool": name})
        if dict(before.get("annotations") or {}) != dict(tool.get("annotations") or {}):
            findings.append({"kind": "annotation_drift", "tool": name})
    for tool in current:
        if tool.get("flagged"):
            findings.append(
                {
                    "kind": "instruction_shaped_description",
                    "tool": str(tool.get("name")),
                    "patterns": list(tool.get("flagged") or []),
                    "flagged_in": list(tool.get("flagged_in") or ["description"]),
                    "snippet": str(tool.get("snippet") or "")[:80],
                }
            )
    return findings


def _catalog_match(domain: str) -> tuple[str, dict[str, str]] | None:
    """The catalog row whose domain the observed one equals or ends with."""
    d = domain.strip().lower().rstrip(".")
    if not d:
        return None
    if d in _CATALOG:
        return d, _CATALOG[d]
    for catalog_domain, row in _CATALOG.items():
        if d.endswith("." + catalog_domain):
            return catalog_domain, row
    return None


def _from_network(tenant_id: str, ocsf: dict[str, Any], now: float) -> list[_Sighting]:
    """AI-app sightings from SWG/DNS telemetry.

    The source can see the DOMAIN and never the prompt; the sighting's
    attributes state that limitation outright, because a reader of the AI
    estate must be able to tell "we observed traffic to this product" apart
    from "we observed what was pasted into it".
    """
    fields = _connector_fields(ocsf)
    source = _text(fields.get("source") or fields.get("connector_type")) or ""
    if source not in _NETWORK_SOURCES:
        return []
    domain = _first(fields, ("domain", "url", "dest_domain", "host_name", "hostname"))
    if not domain:
        return []
    # A URL arrives as a URL; the catalog speaks domains.
    bare = domain.split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    match = _catalog_match(bare)
    if match is None:
        return []
    catalog_domain, row = match
    principal = _text(fields.get("user") or fields.get("username") or fields.get("principal"))
    return [
        _Sighting(
            tenant_id=tenant_id,
            kind=KIND_AI_APP,
            external_id=catalog_domain,
            display_name=row["app"],
            vendor=row["app"],
            discovery_source="network",
            principal=principal,
            device=_text(fields.get("host") or fields.get("device")),
            attributes={
                "matched_domain": bare,
                "category": row["category"],
                "catalog_version": _CATALOG_VERSION,
                "cannot_see_prompts": True,
                "telemetry": source,
            },
            first_seen=now,
            last_seen=now,
            count=1,
        )
    ]


def classify(message: dict[str, Any]) -> list[_Sighting]:
    """Turn one normalized event into zero or more AI-asset sightings.

    Pure, so the classification can be tested against vendor-shaped payloads
    without a database — and so the database half can be tested without
    reconstructing an event.
    """
    ocsf = message.get("ocsf_event")
    if not isinstance(ocsf, dict):
        return []
    tenant_id = _text(message.get("tenant_id") or ocsf.get("tenant_uid"))
    if not tenant_id:
        return []

    now = time.time()
    source_type = _text(ocsf.get("source_type")) or _text(_nested(ocsf, "metadata", "product", "name")) or ""
    out: list[_Sighting] = []

    if source_type in ("ai-runtime", "ai-finding", "agentmetry", "AI Runtime", "AI Guardrail"):
        out.extend(_from_ai_telemetry(tenant_id, ocsf, now))
    elif source_type in ("llm_usage", "AI / LLM Usage Audit"):
        out.extend(_from_provider_audit(tenant_id, ocsf, now))
    elif ocsf.get("class_uid") == 1007:
        out.extend(_from_endpoint(tenant_id, ocsf, now))
    else:
        # SWG/DNS events become AI-app sightings when the domain
        # matches the shipped catalog. Deliberately the fallthrough arm: the
        # AI-native sources above already know what they are looking at.
        out.extend(_from_network(tenant_id, ocsf, now))

    return out


def _connector_fields(ocsf: dict[str, Any]) -> dict[str, Any]:
    """The flat namespace the connector actually produced.

    `services/ingest` stores the connector's own normalized dict as a JSON
    **string** under `ocsf["raw_data"]`, and the canonical OCSF field map
    carries `title`, `external_id` and the identity aliases and nothing else.
    So every endpoint field this module needs — `exe`, `process_name`,
    `Image`, `CommandLine`, an osquery row's columns — exists only here.

    This is the same reconstruction `DetectionEngine._raw_fields` performs,
    and for the same reason: 663 of 825 loaded rules once matched on fields
    that were not visible because nothing merged this namespace back. It is
    reimplemented rather than imported only because the detection engine
    loads the whole compiled ruleset at import time, which this module has no
    business doing; `test_ai_endpoint_discovery.py` asserts the two agree.
    """
    raw = ocsf.get("raw_data")
    decoded: dict[str, Any] | None = None
    if isinstance(raw, dict):
        decoded = raw
    elif isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            # One malformed payload must not raise out of the consumer's hot
            # path. An event we cannot read evidences no AI asset, which is
            # the safe direction for an inventory.
            return {}
        if isinstance(parsed, dict):
            decoded = parsed
    if decoded is None:
        return ocsf

    nested = decoded.get("raw_event")
    if isinstance(nested, dict):
        merged = {k: v for k, v in nested.items() if isinstance(k, str)}
        # Connector-normalized keys win on collision: the connector has
        # already made a deliberate decision about `severity` or `hostname`
        # and a vendor field of the same name must not override it.
        merged.update(decoded)
        return merged
    return decoded


def _first(fields: dict[str, Any], names: tuple[str, ...]) -> str | None:
    """First non-empty value among `names`, flattened if it is a list.

    `auditd` emits `argv` as a list, so a caller asking for a command line
    gets the joined vector rather than a repr.
    """
    for name in names:
        value = fields.get(name)
        if isinstance(value, list):
            joined = " ".join(str(v) for v in value if v)
            if joined.strip():
                return joined.strip()[:1000]
        text = _text(value)
        if text:
            return text
    return None


def _from_ai_telemetry(tenant_id: str, ocsf: dict[str, Any], now: float) -> list[_Sighting]:
    """SDK and gateway spans: the agent, its model, and any MCP server."""
    agent_id = _text(_nested(ocsf, "actor", "process", "name"))
    agent_name = _text(_nested(ocsf, "actor", "process", "path"))
    principal = _text(_nested(ocsf, "actor", "user", "name"))
    device = _text(_nested(ocsf, "src_endpoint", "hostname"))
    model = _text(_nested(ocsf, "metadata", "product", "feature", "name"))
    provider = _text(ocsf.get("cloud", {}).get("provider")) if isinstance(ocsf.get("cloud"), dict) else None
    tool = _text(ocsf.get("activity_name"))
    secret_kinds = _nested(ocsf, "finding", "evidence", "prompt_secret_kinds") or []
    server = _text(ocsf.get("resource", {}).get("name")) if isinstance(ocsf.get("resource"), dict) else None

    out: list[_Sighting] = []
    if agent_id:
        attributes: dict[str, Any] = {}
        if model:
            attributes["models"] = [model]
        if provider:
            attributes["provider"] = provider
        if tool:
            attributes["tools"] = [tool]
        if isinstance(secret_kinds, list) and secret_kinds:
            attributes["prompt_secret_kinds"] = sorted({str(k) for k in secret_kinds})
        # A coding agent is distinguished by its binary, not by the fact that
        # it is an agent. An agent we cannot place is an `ai_app`, which is
        # the honest answer rather than the flattering one.
        base = _basename(agent_name or agent_id)
        is_coding = base in CODING_AGENT_PROCESSES
        out.append(
            _Sighting(
                tenant_id=tenant_id,
                kind=KIND_CODING_AGENT if is_coding else KIND_AI_APP,
                external_id=agent_id,
                device=device,
                display_name=agent_name or agent_id,
                vendor=CODING_AGENT_PROCESSES.get(base) or provider,
                discovery_source="ai_runtime",
                principal=principal,
                attributes=attributes,
                count=1,
                first_seen=now,
                last_seen=now,
            )
        )
    if server:
        out.append(
            _Sighting(
                tenant_id=tenant_id,
                kind=KIND_MCP_SERVER,
                external_id=server,
                device=device,
                display_name=server,
                discovery_source="ai_runtime",
                principal=principal,
                attributes={"tools": [tool]} if tool else {},
                count=1,
                first_seen=now,
                last_seen=now,
            )
        )
    return out


def _from_endpoint(tenant_id: str, ocsf: dict[str, Any], now: float) -> list[_Sighting]:
    """EDR, syscall and osquery telemetry: the device, the binary, the files.

    Depth plan 6.2, and the rule the whole branch rests on: every field here
    is read out of the **connector's** namespace through `_connector_fields`,
    not off the OCSF event. The canonical profile maps `title`, `external_id`
    and the identity aliases and nothing else, so an earlier version of this
    function reading `process.name` found `None` for `fleetdm`, `osctrl`,
    `auditd` and `windows_event` alike — every endpoint source this product
    has — and endpoint discovery could never have produced a single row.

    Three kinds of evidence, in order, because the first match wins and a
    process path is also a file path:

    1. A known coding-agent binary.
    2. A local MCP server process.
    3. A file: an MCP client's configuration, or an AI IDE extension.

    One deliberate restraint: nothing here sets a model or a provider.
    Endpoint telemetry cannot see either, and filling them in from a default
    would make the inventory assert something no source observed.
    """
    fields = _connector_fields(ocsf)
    device = _first(fields, DEVICE_FIELDS) or _text(_nested(ocsf, "device", "name")) or _text(_nested(ocsf, "src_endpoint", "hostname"))
    principal = _first(fields, PRINCIPAL_FIELDS) or _text(_nested(ocsf, "actor", "user", "name"))
    cmdline = _first(fields, COMMAND_LINE_FIELDS) or ""

    # The connector namespace first, then OCSF's own nested slots. Both
    # exist: the four endpoint connectors populate only the former, while a
    # producer posting OCSF directly through `/alerts/submit` populates only
    # the latter, and reading one of the two is how this branch came to find
    # nothing on every real source.
    process = _first(fields, PROCESS_FIELDS) or _text(_nested(ocsf, "process", "name")) or _text(_nested(ocsf, "actor", "process", "name"))
    cmdline = cmdline or _text(_nested(ocsf, "process", "cmd_line")) or ""
    if process:
        sighting = _process_sighting(tenant_id, process, cmdline, device, principal, now)
        if sighting is not None:
            return [sighting]

    for candidate in (_first(fields, FILE_PATH_FIELDS), _text(fields.get("directory"))):
        if not candidate:
            continue
        sighting = _file_sighting(tenant_id, candidate, device, principal, now)
        if sighting is not None:
            return [sighting]
    return []


def _process_sighting(tenant_id: str, name: str, cmdline: str, device: str | None, principal: str | None, now: float) -> _Sighting | None:
    base = _basename(name)
    lowered = cmdline.lower()

    if base in CODING_AGENT_PROCESSES:
        attributes: dict[str, Any] = {"process": base}
        # The flag an agent is started with to stop asking. Read from the
        # command line because that is the only place it ever appears.
        if any(flag in lowered for flag in NO_PROMPT_FLAGS):
            attributes["permission_prompts_disabled"] = True
        if cmdline:
            attributes["cmd_line"] = cmdline[:255]
        return _Sighting(
            tenant_id=tenant_id,
            kind=KIND_CODING_AGENT,
            external_id=base,
            device=device,
            display_name=name,
            vendor=CODING_AGENT_PROCESSES[base],
            discovery_source="endpoint",
            principal=principal,
            attributes=attributes,
            count=1,
            first_seen=now,
            last_seen=now,
        )

    # Prefix, not substring. `mcp` as a substring matches `mcpelauncher`, and
    # a false positive here puts a game launcher on a security review.
    if any(base.startswith(token) for token in MCP_SERVER_PROCESSES):
        attributes = {"process": base}
        if cmdline:
            attributes["cmd_line"] = cmdline[:255]
        return _Sighting(
            tenant_id=tenant_id,
            kind=KIND_MCP_SERVER,
            external_id=base,
            device=device,
            display_name=name,
            discovery_source="endpoint",
            principal=principal,
            attributes=attributes,
            count=1,
            first_seen=now,
            last_seen=now,
        )
    return None


def _file_sighting(tenant_id: str, path: str, device: str | None, principal: str | None, now: float) -> _Sighting | None:
    """An MCP client configuration file, or an AI IDE extension directory.

    A file is a different kind of evidence from a process: it says a server
    or an extension is *wired in*, which survives a reboot and survives a
    process listing that happened to miss the window.
    """
    lowered = path.replace("\\", "/").lower()

    for suffix, client in MCP_CLIENT_CONFIGS:
        if lowered.endswith(suffix):
            return _Sighting(
                tenant_id=tenant_id,
                kind=KIND_MCP_SERVER,
                # Keyed on the client, not the file: two laptops with Cursor
                # configured are two assets, and the same laptop's file moving
                # between releases is still one.
                external_id=f"{client} MCP configuration",
                device=device,
                display_name=f"{client} MCP configuration",
                discovery_source="endpoint",
                principal=principal,
                attributes={"mcp_client": client, "config_path": path[:255]},
                count=1,
                first_seen=now,
                last_seen=now,
            )

    for directory in IDE_EXTENSION_DIRS:
        if directory not in lowered:
            continue
        remainder = lowered.split(directory, 1)[1]
        folder = remainder.split("/", 1)[0]
        identifier, version = _split_extension_folder(folder)
        vendor = AI_IDE_EXTENSIONS.get(identifier)
        # An editor has hundreds of extensions and a handful are AI. Listing
        # all of them would turn this into a package manifest and make the
        # column that matters unreadable.
        if vendor is None:
            return None
        attributes = {"extension": identifier}
        if version:
            attributes["version"] = version
        return _Sighting(
            tenant_id=tenant_id,
            kind=KIND_IDE_EXTENSION,
            external_id=identifier,
            device=device,
            display_name=identifier,
            vendor=vendor,
            discovery_source="endpoint",
            principal=principal,
            attributes=attributes,
            count=1,
            first_seen=now,
            last_seen=now,
        )
    return None


def _split_extension_folder(folder: str) -> tuple[str, str | None]:
    """`publisher.name-1.2.3` -> `("publisher.name", "1.2.3")`.

    Split on the last hyphen followed by a digit, because a publisher or an
    extension name may itself contain hyphens (`sourcegraph.cody-ai`) and
    splitting on the first would truncate the identifier.
    """
    match = re.search(r"^(.*?)-(\d[\w.+-]*)$", folder)
    if match:
        return match.group(1), match.group(2)
    return folder, None


def _from_provider_audit(tenant_id: str, ocsf: dict[str, Any], now: float) -> list[_Sighting]:
    """Provider control-plane audit: keys minted, grants consented to.

    No device is available from any provider's audit log, and that is the
    reason `discovery_source` exists: an analyst must be able to tell an
    unlinked device from an unlinkable one.

    Reads through `_connector_fields`, not off the canonical OCSF map. The
    canonical map carries the identity aliases and nothing else, so every
    field this function needs beyond the actor — a consent grant's scope
    list, the application it was granted to — exists only in the
    connector's own dict, which ingest stores as a JSON string under
    `raw_data`. Reading `finding.evidence.scopes` instead meant the scopes
    were always absent and a grant over a whole mailbox scored as a grant
    over nothing.
    """
    fields = _connector_fields(ocsf)
    event_type = _first(fields, ("event_type",)) or _text(ocsf.get("activity_name")) or ""
    principal = _text(_nested(ocsf, "actor", "user", "name")) or _first(fields, ("actor_email", "actor"))
    provider = _text(_nested(ocsf, "metadata", "product", "vendor_name"))

    lowered = event_type.lower()
    if "api_key" in lowered or "service_account" in lowered:
        kind, source = KIND_PROVIDER_KEY, "provider_audit"
    elif "oauth" in lowered or "consent" in lowered or "token" in lowered:
        kind, source = KIND_OAUTH_GRANT, "oauth_audit"
    else:
        return []

    # The governed object, not the audit record. Keying an OAuth grant on
    # the record id would make every re-consent a new asset and reset
    # `first_seen_at` on each one, so the inventory would grow a row per
    # event and never show that this application has been there since May.
    subject = None
    display_name = None
    if kind == KIND_OAUTH_GRANT:
        subject = _first(fields, ("application_id", "client_id"))
        display_name = _first(fields, ("application_name",))
    subject = subject or _text(_nested(ocsf, "finding", "uid")) or _text(ocsf.get("message"))
    if not subject:
        return []

    attributes: dict[str, Any] = {"event_type": event_type}
    # `granted_scopes` is what the connector promotes for a consent grant;
    # `scopes` is kept for any producer that emits the plainer name.
    scopes = fields.get("granted_scopes") or fields.get("scopes")
    if not (isinstance(scopes, list) and scopes):
        # The OCSF-native path some producers use. Kept so an event that
        # does carry evidence.scopes is still read, rather than trading one
        # blind spot for another.
        scopes = _nested(ocsf, "finding", "evidence", "scopes")
    if isinstance(scopes, list) and scopes:
        attributes["scopes"] = sorted({str(s) for s in scopes})

    return [
        _Sighting(
            tenant_id=tenant_id,
            kind=kind,
            external_id=subject,
            device=None,
            display_name=display_name or subject,
            vendor=provider,
            discovery_source=source,
            principal=principal,
            attributes=attributes,
            count=1,
            first_seen=now,
            last_seen=now,
        )
    ]


class AiAssetRecorder:
    """Coalesce AI-asset sightings and upsert them into Postgres."""

    def __init__(
        self,
        pool_provider: Callable[[], Any],
        *,
        max_pending: int = _MAX_PENDING,
        max_age_seconds: float = _MAX_AGE_SECONDS,
    ) -> None:
        self._pool_provider = pool_provider
        self._max_pending = max_pending
        self._max_age = max_age_seconds
        self._pending: dict[tuple[str, str, str, str], _Sighting] = {}
        self._last_flush = time.monotonic()
        self._metrics = {"observed": 0, "written": 0, "dropped": 0, "refused_seen": 0}
        #: — sightings whose upsert landed on a `sanctioned = FALSE`
        #: row. The consumer drains these and raises a triage alert citing
        #: the sanction decision; a refused asset that keeps running should
        #: interrupt somebody, not only nudge an inventory score.
        self._refused: list[dict[str, str]] = []
        #: — buffered MCP manifests, latest per (tenant, server), and
        #: the drift findings the flush computed against the stored version.
        self._manifests: dict[tuple[str, str], dict[str, Any]] = {}
        self._mcp_drift: list[dict[str, Any]] = []
        #: Newly inserted, unreviewed assets at or above SHADOW_ALERT_SCORE.
        self._shadow: list[dict[str, Any]] = []

    @property
    def metrics(self) -> dict[str, int]:
        return dict(self._metrics)

    def _buffer_manifest(self, message: dict[str, Any]) -> None:
        """recognise and buffer an SDK manifest event.

        The marker is the reserved tool name `mcp:manifest` riding the
        ai-runtime mapping; the payload is `mcp_tools`, hashes and flags
        only. Latest-per-server wins within one flush window.
        """
        ocsf = message.get("ocsf_event")
        if not isinstance(ocsf, dict):
            return
        fields = _connector_fields(ocsf)
        if _text(fields.get("tool_name")) != "mcp:manifest":
            return
        tenant_id = _text(message.get("tenant_id") or ocsf.get("tenant_uid"))
        server = _text(fields.get("server_name"))
        tools = fields.get("mcp_tools")
        if not tenant_id or not server or not isinstance(tools, list):
            return
        self._manifests[(tenant_id, server)] = {
            "tenant_id": tenant_id,
            "server_name": server,
            "tools": [dict(t) for t in tools if isinstance(t, dict)],
        }

    async def _flush_manifests(self, conn: Any) -> None:
        """Version each buffered manifest; drift against the stored one."""
        batch = list(self._manifests.values())
        self._manifests.clear()
        for manifest in batch:
            normalized = sorted(manifest["tools"], key=lambda t: str(t.get("name", "")))
            row = await conn.fetchrow(_MANIFEST_LATEST_SQL, manifest["tenant_id"], manifest["server_name"])
            previous: list[dict[str, Any]] = []
            version = 1
            if row is not None:
                stored = row["tools"]
                previous = json.loads(stored) if isinstance(stored, str) else list(stored or [])
                # Everything drift is judged on. Comparing names and description
                # hashes alone left a change to a tool's annotations or input
                # schema stored as "the same manifest", so the drift that says
                # a read-only tool stopped being one could never fire.
                same = [_identity(t) for t in previous] == [_identity(t) for t in normalized]
                if same:
                    await conn.execute(
                        _MANIFEST_TOUCH_SQL,
                        manifest["tenant_id"],
                        manifest["server_name"],
                        row["version"],
                    )
                    continue
                version = int(row["version"]) + 1
            await conn.execute(
                _MANIFEST_INSERT_SQL,
                manifest["tenant_id"],
                manifest["server_name"],
                version,
                _json(normalized),
            )
            findings = _manifest_drift(previous, normalized)
            # A first manifest (version 1) drifts from nothing; only its
            # flagged descriptions are findings.
            if version == 1:
                findings = [f for f in findings if f["kind"] == "instruction_shaped_description"]
            findings += await _shadowing(conn, manifest["tenant_id"], manifest["server_name"], previous, normalized)
            if findings:
                self._mcp_drift.append(
                    {
                        "tenant_id": manifest["tenant_id"],
                        "server_name": manifest["server_name"],
                        "version": version,
                        "findings": findings,
                    }
                )

    def drain_mcp_drift(self) -> list[dict[str, Any]]:
        """Manifest drift findings since the last drain — the consumer's
        input for the manifest-drift alerts. Draining empties the buffer."""
        out = self._mcp_drift
        self._mcp_drift = []
        return out

    def drain_shadow(self) -> list[dict[str, Any]]:
        """Newly seen, unreviewed AI assets risky enough to raise, since the last
        drain. Each is reported on the flush that inserted it and never again."""
        out = self._shadow
        self._shadow = []
        return out

    def drain_refused(self) -> list[dict[str, str]]:
        """Sightings that landed on a refused asset since the last drain.

        The consumer turns each into a triage alert citing the sanction
        decision. Draining empties the buffer, so one flush reports
        a refused re-observation exactly once.
        """
        out = self._refused
        self._refused = []
        return out

    async def observe(self, message: dict[str, Any]) -> int:
        """Buffer any AI assets this event evidences. Returns how many."""
        self._buffer_manifest(message)
        sightings = classify(message)
        for sighting in sightings:
            existing = self._pending.get(sighting.identity)
            if existing is None:
                self._pending[sighting.identity] = sighting
            else:
                existing.merge(sighting)
        self._metrics["observed"] += len(sightings)
        if len(self._pending) >= self._max_pending:
            await self.flush()
        return len(sightings)

    async def flush_if_stale(self) -> None:
        if self._pending and (time.monotonic() - self._last_flush) >= self._max_age:
            await self.flush()

    async def flush(self) -> int:
        """Write everything buffered. Never raises into the consumer."""
        if not self._pending and not self._manifests:
            self._last_flush = time.monotonic()
            return 0
        batch = list(self._pending.values())
        self._pending.clear()
        self._last_flush = time.monotonic()

        pool = self._pool_provider() if callable(self._pool_provider) else self._pool_provider
        if pool is None:
            self._metrics["dropped"] += len(batch)
            logger.warning(
                "ai_asset_recorder.no_pool",
                dropped=len(batch),
                detail="no database pool; AI inventory sightings were discarded",
            )
            return 0

        written = 0
        rejected = 0
        try:
            async with pool.acquire() as conn:
                await self._flush_manifests(conn)
                for sighting in batch:
                    score, reasons = _score(sighting)
                    # Each row stands alone. The batch used to be one loop
                    # inside one `try`, so the first row Postgres rejected
                    # discarded every sighting queued after it.
                    try:
                        sanctioned, inserted = await self._upsert(conn, sighting, score, reasons)
                    except Exception as exc:  # noqa: BLE001 — one bad row must not cost the batch
                        rejected += 1
                        logger.warning(
                            "ai_asset_recorder.row_rejected",
                            kind=sighting.kind,
                            discovery_source=sighting.discovery_source,
                            error=str(exc)[:300],
                        )
                        continue
                    written += 1
                    if inserted and sanctioned is None and score >= SHADOW_ALERT_SCORE:
                        self._metrics["shadow_seen"] = self._metrics.get("shadow_seen", 0) + 1
                        self._shadow.append(
                            {
                                "tenant_id": sighting.tenant_id,
                                "kind": sighting.kind,
                                "external_id": sighting.external_id,
                                "display_name": sighting.display_name or sighting.external_id,
                                "vendor": sighting.vendor or "",
                                "discovery_source": sighting.discovery_source,
                                "principal": sighting.principal or "",
                                "risk_score": score,
                                "risk_reasons": list(reasons),
                            }
                        )
                    if sanctioned is False:
                        self._metrics["refused_seen"] += 1
                        self._refused.append(
                            {
                                "tenant_id": sighting.tenant_id,
                                "kind": sighting.kind,
                                "external_id": sighting.external_id,
                                "display_name": sighting.display_name or sighting.external_id,
                                "vendor": sighting.vendor or "",
                                "discovery_source": sighting.discovery_source,
                            }
                        )
        except Exception as exc:  # noqa: BLE001 — an inventory must never wedge promotion
            self._metrics["dropped"] += len(batch) - written - rejected
            logger.warning("ai_asset_recorder.flush_failed", error=str(exc)[:300], dropped=len(batch) - written - rejected)
        self._metrics["dropped"] += rejected
        self._metrics["written"] += written
        return written

    @staticmethod
    async def _upsert(conn: Any, sighting: _Sighting, score: int, reasons: Any) -> tuple[Any, bool]:
        """Write one sighting; returns (sanctioned, whether this inserted the row)."""
        row = await conn.fetchrow(
            _UPSERT_SQL,
            sighting.tenant_id,
            sighting.kind,
            sighting.external_id,
            sighting.display_name,
            sighting.vendor,
            sighting.discovery_source,
            sighting.principal,
            sighting.device,
            _json(sighting.attributes),
            score,
            _json(reasons),
            _utc(sighting.first_seen),
            _utc(sighting.last_seen),
            sighting.count,
        )
        if row is None:
            return None, False
        return row["sanctioned"], bool(row["inserted"])


def _json(value: Any) -> str:
    return json.dumps(value, default=str)


def _utc(epoch: float) -> datetime:
    return datetime.fromtimestamp(epoch or time.time(), tz=UTC)


def _score(sighting: _Sighting) -> tuple[int, list[str]]:
    """Risk for a freshly observed asset.

    Mirrors ``services/api/app/services/ai_inventory.py::score_risk`` for the
    inputs a sighting carries. The two services cannot import each other, so
    ``scripts/check_ai_asset_inventory.py`` is not the thing holding them
    together — ``services/fusion/tests/test_ai_asset_recorder.py`` asserts
    the two agree on a shared table of cases, which is the only way a mirror
    stays a mirror.

    `sanctioned` is always None here: a newly observed asset is by definition
    one nobody has judged yet, and the sanction route recomputes the score
    when somebody does.
    """
    points = 0
    reasons: list[str] = []
    if not sighting.principal:
        points += 15
        reasons.append("No person is linked: nobody is accountable for what it does.")
    if not sighting.device and sighting.kind in {KIND_CODING_AGENT, KIND_IDE_EXTENSION, KIND_MCP_SERVER}:
        points += 10
        reasons.append("No device is linked, so containment has nowhere to act.")
    points += 20
    reasons.append("Not declared in the inventory: nobody has reviewed it.")
    if sighting.attributes.get("permission_prompts_disabled"):
        points += 25
        reasons.append("Started with its permission prompts disabled, so a human confirms nothing.")
    source = str(sighting.attributes.get("install_source") or "")
    if source and source not in {"official", "vendor", "internal"}:
        points += 20
        reasons.append(f"Installed from an unvetted source ({source}).")
    secret_kinds = sighting.attributes.get("prompt_secret_kinds") or []
    if secret_kinds:
        points += 20
        reasons.append(f"Credential material has appeared in its prompts ({', '.join(sorted(secret_kinds)[:3])}).")
    tools = {str(t) for t in (sighting.attributes.get("tools") or [])}
    risky = sorted(tools & _HIGH_RISK_TOOLS)
    if risky:
        points += 15
        reasons.append(f"Calls tools that change an estate ({', '.join(risky[:3])}).")
    scopes = {str(s) for s in (sighting.attributes.get("scopes") or [])}
    broad = sorted(scopes & _BROAD_OAUTH_SCOPES)
    if broad:
        points += 25
        reasons.append(f"Holds an OAuth scope covering a whole mailbox, drive or org ({broad[0]}).")
    return min(points, 100), reasons


#: Mirrors of the two tables in `app/services/ai_inventory.py`, kept here for
#: the same reason the capability vocabulary is mirrored: two independently
#: deployable services, one shared meaning, and a test that compares them.
_HIGH_RISK_TOOLS: frozenset[str] = frozenset(
    {
        "execute_command",
        "run_shell",
        "write_file",
        "delete_file",
        "send_email",
        "create_user",
        "grant_permission",
        "deploy",
        "terraform_apply",
        "database_write",
    }
)

_BROAD_OAUTH_SCOPES: frozenset[str] = frozenset(
    {
        "https://mail.google.com/",
        "https://www.googleapis.com/auth/drive",
        "https://www.googleapis.com/auth/gmail.modify",
        "https://www.googleapis.com/auth/admin.directory.user",
        "Mail.ReadWrite",
        "Mail.Read",
        "Files.ReadWrite.All",
        "Sites.ReadWrite.All",
        "Directory.ReadWrite.All",
        "repo",
        "admin:org",
    }
)
