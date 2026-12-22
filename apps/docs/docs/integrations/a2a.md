---
title: Agent-to-Agent (A2A)
description: Other agents can ask AiSOC to investigate a case or report a triage verdict over A2A, and AiSOC can hand work to outside agents.
---

# Agent-to-Agent (A2A)

AiSOC speaks the Agent2Agent (A2A) protocol, version 1.0, in both directions.

## AiSOC as an agent

AiSOC publishes an Agent Card at `/.well-known/agent-card.json` on the console's
origin (the console forwards it to the API), and answers the A2A 1.0 JSON-RPC
binding at `/api/v1/a2a`.

| Skill | What it does | Permission |
| --- | --- | --- |
| `investigate-case` | Starts the multi-agent investigation on a case and returns a task. | `cases:write` |
| `alert-verdict` | Returns what the triage agent decided about an alert, as a message. Says so when nothing has triaged it. | `alerts:read` |

Name the skill and its target in a data part, for example
`{"skill": "investigate-case", "caseId": "..."}`, or send plain text with the
id in it. Callers authenticate with an AiSOC API key (`Authorization: Bearer
aisoc_...`). Each skill checks its permission, so a key scoped to
`alerts:read` can ask for verdicts and cannot start investigations.

The task for an investigation **is** the investigation run: its id is the run
id and its context is the case. `GetTask` reads the run, so the task moves from
working to completed or failed with the run, and a completed task carries the
investigation report as its artifact. `CancelTask` answers that an
investigation cannot be canceled once started. Streaming, push notifications
and `ListTasks` are answered as unsupported.

Every message received is audited.

## AiSOC delegating to other agents

On the **Agent-to-Agent** page, or through the API, register an outside agent by
the URL of its Agent Card. AiSOC fetches the card, picks its JSON-RPC interface
(protocol 1.x, or 0.3 for agents that have not moved yet), and keeps the card
as it read it. A bearer token for the agent is stored encrypted and never shown
again.

Then send it a message, optionally on behalf of a case. AiSOC records the task
or reply that comes back, and **Refresh** asks the agent where the task stands.
A delegation that fails is recorded as failed with the reason, not dropped.

| Route | Permission |
| --- | --- |
| `GET /api/v1/a2a/remote-agents` | `cases:read` |
| `POST /api/v1/a2a/remote-agents` | `settings:write` |
| `DELETE /api/v1/a2a/remote-agents/{id}` | `settings:write` |
| `POST /api/v1/a2a/remote-agents/{id}/delegations` | `cases:write` |
| `GET /api/v1/a2a/delegations?case_id=` | `cases:read` |
| `POST /api/v1/a2a/delegations/{id}/refresh` | `cases:write` |

The MCP tool `aisoc_agent_delegations` lists the registered agents and the
delegated work.

Outbound requests go through the same address guard as webhooks: private,
link-local and metadata addresses are refused, and loopback is refused unless
named in `AISOC_SSRF_ALLOW_HOSTS`. Every registration, delegation and refresh
is audited.
