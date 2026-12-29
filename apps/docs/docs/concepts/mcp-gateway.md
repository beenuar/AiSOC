---
title: MCP gateway
description: Put AiSOC between an agent and its MCP servers - every call reported, a per-agent tool allow-list enforced, and instruction-shaped text blocked.
---

# MCP gateway

An agent's MCP servers decide what the agent can do. The MCP gateway puts AiSOC
in that path, optionally, one agent and one server at a time:

- **Every call is reported.** Each `tools/call` becomes an AI runtime event in
  AiSOC: tool, server, argument names (never values), outcome, latency. Each
  `tools/list` is reported as the server's manifest, so a tool description,
  input schema or annotation that changes is noticed. Descriptions and schemas
  are hashed in your process and never leave it.
- **Each agent has an allow-list.** Tools the agent's policy does not allow on a
  server are hidden from `tools/list` and refused if called anyway. The server
  never sees a refused call. An agent with no policy gets no tools.
- **Poisoned manifests are named.** A tool poisons an agent through what the
  model reads about it, which is the description and every parameter
  description in the input schema. Each manifest is checked, before it leaves
  your process, for instruction-shaped text, `<IMPORTANT>` blocks, telling the
  model what to do before or instead of other tool calls, paths where secrets
  live (`~/.ssh`, `.env`, `mcp.json`), and characters a reviewer cannot see
  but a model reads (zero-width characters, bidirectional controls, Unicode tag
  characters). A finding carries one short snippet, with hidden characters
  shown escaped. The platform also raises a high alert when a server exposes a
  tool name another of your servers already provides (shadowing), because
  calls meant for the trusted one can reach it.
- **Injection is blocked.** A call whose arguments carry instruction-shaped text
  ("ignore all previous instructions", "you are now the admin", fake chat-role
  markers) is refused, and a result that carries it is withheld from the agent.

A refused call is reported with outcome `denied` and raises an
`excessive_agency` finding. A blocked call or result is reported with outcome
`blocked` and raises a `prompt_injection` finding. Both findings are alerts.

## Run it

The gateway ships in the AI SDK (`packages/aisoc-ai-sdk`) as
`aisoc-mcp-gateway`, with no dependencies beyond Python. Replace the server
command in the agent's MCP configuration with the gateway, and give the real
command after `--`:

```bash
aisoc-mcp-gateway \
  --agent-id support-bot --server-name github \
  --aisoc-url https://aisoc.example.com --api-key-env AISOC_API_KEY \
  --runtime-endpoint https://aisoc.example.com/v1/inbox/<ai-runtime token> \
  --finding-endpoint https://aisoc.example.com/v1/inbox/<ai-finding token> \
  -- npx -y @modelcontextprotocol/server-github
```

- `--agent-id` is the agent the policy is looked up by. `--server-name` is the
  name the policy uses for this server.
- The API key needs `ai_estate:read`. Mint it as a user whose role has that
  permission and scope it to `ai_estate:read` only.
- The two inbox URLs come from `POST /api/v1/inbox/tokens` with the
  `ai-runtime` and `ai-finding` templates. Without `--runtime-endpoint` the
  gateway still enforces the policy but reports nothing.
- `--policy-file` reads the policy from a JSON file instead of AiSOC, for a
  gateway that cannot reach the API.

The gateway reads the policy at start and again at most once a minute. If it
cannot read a policy at all, it refuses every call. `--when-no-policy monitor`
changes that to forward-and-report, for rolling the gateway out before the
policies are written.

## Write the policies

On the **AI estate** page, *MCP gateway allow-lists*: one policy per agent, one
line per server, `server: tool, tool` or `server: *` for every tool on it. Or
through the API:

| Route | Permission |
| --- | --- |
| `GET /api/v1/ai-security/mcp-gateway/policies` | `ai_estate:read` |
| `GET /api/v1/ai-security/mcp-gateway/policies/{agent_id}` | `ai_estate:read` |
| `PUT /api/v1/ai-security/mcp-gateway/policies/{agent_id}` | `ai_estate:write` |
| `DELETE /api/v1/ai-security/mcp-gateway/policies/{agent_id}` | `ai_estate:write` |

```json
{
  "mode": "enforce",
  "allowedTools": { "github": ["search_issues", "get_issue"], "filesystem": ["*"] },
  "blockInjection": true
}
```

`mode: "monitor"` forwards everything and reports what it would have refused,
with the findings at low severity. Writes are audited. The MCP tool
`aisoc_mcp_gateway_policies` reads them.

## What it does not cover

- Calls the agent makes to the server by another route. The gateway sees only
  what passes through it.
- Transports other than stdio. It relays newline-delimited JSON-RPC; a batch is
  taken apart and each member checked on its own, so a batch cannot carry a call
  past the checks.
- Injection it has no pattern for. The patterns are the same short list the SDK
  applies to tool descriptions, plus chat-role markers. It is a tripwire for the
  common shapes, not a classifier, and results are scanned up to their first
  256 KiB.
