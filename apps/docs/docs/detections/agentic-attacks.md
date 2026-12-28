---
id: agentic-attacks
title: AI attack agents
sidebar_label: AI attack agents
---

# AI attack agents

An agentic offensive framework gives an AI model a goal and a set of ordinary
attack tools, and lets it plan, act, read the result and plan again. The
techniques are the familiar ones: scanning, injection, credential abuse, web
shells. What changes is the tempo, and AiSOC measures the tempo.

The **AI Attack Agents** page (Threat Operations, AI Attack Agents) lists every
source whose requests fusion has measured, agentic first, with the signals
behind each classification and every alert the source caused. The same data
is at `GET /api/v1/agentic/actors` (permission `alerts:read`, optional
`hours=1..720` and `mode=agentic|automated|unknown`) and
`GET /api/v1/agentic/actors/{actor_key}/alerts`, in both SDKs
(`client.agentic`), and through the MCP tools `aisoc_list_agentic_actors` and
`aisoc_agentic_actor_alerts`.

## What fusion measures

Fusion keeps a short window of state for every source of web requests it
sees, from WAF, CDN and web access-log telemetry (for example the Cloudflare
WAF, Imperva and Zeek HTTP connectors). Per source it records:

| Signal | What it means | Weight |
| --- | --- | --- |
| Blocked, then mutated | A request the WAF or server refused came back within a minute, to the same path, with a payload that means the same thing once decoding, comments, string concatenation, case and padding are removed. This is an agent working around a control. | 2.4 |
| Burst and think cycles | Three or more bursts of requests separated by pauses of 2 to 90 seconds: the model reading a result and choosing its next action. | 2.0 |
| Rotating addresses | Three or more source addresses behind one TLS fingerprint. | 1.2 |
| API fallback | A turn to API paths after three or more blocked requests. | 0.9 |
| Path breadth | Forty or more distinct paths in the window. | 0.6 |
| Anonymizing egress | The address is a known VPN, proxy or TOR exit. | 0.5 |
| Machine rate | Sixty or more requests at a median gap under a second. | 0.4 |

A source is called an **AI agent** only when it shows one of the first two
signals, the ones that show adaptation, and its score reaches 2.0. A source
that is only fast, however fast, is **automated**. A test in the tree holds
that no non-adaptive signal can reach the threshold alone, so a scanner can
never be called an agent. A source with neither is **not classified**.

The first time a source is called an AI agent in a window, fusion raises one
alert, `AI attack agent tempo` (rule `agentic-tempo`): high when a blocked
payload was retried in a new form, medium otherwise, mapped to ATT&CK T1595,
plus T1190 for an evasion attempt and T1090 for rotation or anonymizing
egress. It names every signal and its evidence.

## One actor behind rotating addresses

Without a TLS fingerprint, nothing on a request ties two addresses together,
so the address is the actor. When the source carries a JA4 or JA3
fingerprint, the actor is keyed on the fingerprint, the user-agent family and
the target host, so an operator rotating residential proxies or TOR exits
stays one actor. Turning fingerprints on in your WAF or CDN logs is the
single biggest improvement to this page.

## Every alert from the actor carries it

Fusion stamps the actor onto every alert from one of its addresses, whatever
raised it, under `enrichment_data.agentic_actor`. A SQL injection rule firing
on one request becomes one request from a source running an agent's loop,
and the triage agent reads it.

The attack story that alert joins records, under
`enrichment_data.attack_chain`:

* `actor_mode`: `automated` for a source fusion called an AI agent or
  automated, from the timing of its own requests. Before this, every story
  said `unknown`.
* `machine_speed`: the story crossed three or more kill-chain stages inside
  fifteen minutes of event time (`AISOC_MACHINE_SPEED_STORY_SECONDS`), and
  `stage_seconds` says how long it took. A story whose escalation this
  explains says so in its reason.
* `parallel_chains`: how many stories this actor is part of at once.

The **Campaigns** page marks a story **AI agent** and **Machine speed** from
the same fields.

## Time is the event's

Connectors poll in batches, so the moment an event reaches fusion says
nothing about when the request was made. Every timing above uses the
vendor's own timestamp from the connector's record, never the time fusion
saw it and never the OCSF time ingest fills when it cannot parse the
vendor's. An event with no time it can parse contributes no timing at all,
and a story with such a member has no measured velocity.

## Settings

| Variable | Default | What it does |
| --- | --- | --- |
| `AISOC_AGENTIC_TEMPO_ENABLED` | `true` | Turns the tracker off. |
| `AISOC_AGENTIC_WINDOW_SECONDS` | `900` | The window of event time a source's requests are considered in. |
| `AISOC_AGENTIC_THINK_MIN_SECONDS`, `AISOC_AGENTIC_THINK_MAX_SECONDS` | `2`, `90` | The pause that counts as a model thinking. |
| `AISOC_AGENTIC_MUTATION_WINDOW_SECONDS` | `60` | How soon after a block a re-encoded payload counts. |
| `AISOC_MACHINE_SPEED_STORY_SECONDS` | `900` | The story velocity that counts as machine speed. |

The tracker keeps its state in the Redis fusion already uses, and reads only
events that are web requests.
