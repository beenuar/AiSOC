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
| Client switch | A plain client (curl, a scripting library, a browser) and a headless browser or automation framework from one address. | 0.6 |
| Machine-generated marker names | Three or more probe files or parameter names that look generated (letters and digits switching at least three times, high entropy, not hexadecimal), with the detail noting when the naming style drifts. | 0.5 |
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

## After the front door

Once an agent reaches a host or an identity, the reports describe it doing
ordinary things in an unusual order. Fusion keeps that order, and the AI
Attack Agents page lists each behaviour with its count and recent alerts
(`GET /api/v1/agentic/behaviours`, `client.agentic.behaviours()`, MCP
`aisoc_list_agentic_behaviours`).

| Behaviour | Rule | What raises it | Telemetry |
| --- | --- | --- | --- |
| Web shell upgrade chain | `agentic-web-shell-chain` | On one host and in event-time order: a web server process writes a server-side script, the server starts a shell or interpreter, then a download or install follows. Two stages raise it at high, three at critical. A shell before any script, or a script and an install with no shell between, is not a chain. | Sysmon, through the Windows event connector |
| Tooling installed by a web server | `det-endpoint-297` (`win-web-server-installs-tooling`) | A web server's worker process runs a package manager or downloader. A corpus rule, proven through the real Windows event connector. | Sysmon |
| Rotating webhook and callback endpoints | `agentic-callback-rotation` | One source reaches three or more different capture or out-of-band endpoints (request bins, webhook relays, tunnels, interaction hosts) within fifteen minutes. A chat workspace's incoming webhooks are not counted. | Web proxy and DNS |
| First call to a model API | `agentic-llm-egress-first` | A source fusion has watched for at least a day reaches a model provider's API it has not called in the ninety days fusion keeps. A source fusion has only just met is not reported, and a chat web front end is not an API call. | Web proxy and DNS |
| Credentials and privileges in a burst | `weak-signal-credential-and-privilege` | One identity mints or resets credentials and grants privileges within the hour, across AWS, Google Cloud, Entra ID, Okta and Google Workspace audit events. | Cloud and identity audit |

Each fires once per subject per window and uses the event's own time.

## ATT&CK techniques on every alert

Each signal and behaviour names the techniques it is evidence of, and the
alert carries the union: a blocked payload retried in a new form is
`T1190`; rotating addresses behind one fingerprint is `T1090.002` and
`T1090.003`; broad, fast path walking is `T1595.003` and `T1594`; the web
shell chain is `T1505.003`, `T1059` and `T1105`; callback rotation is
`T1567.004` and `T1102`; a first model-API call is `T1102` and `T1071.001`;
the credential and privilege burst is `T1098`, `T1098.001` and `T1098.003`.
The tactic follows: reconnaissance always, initial access when `T1190` is
present, command and control when a proxy technique is.

## Coverage of agent frameworks

The page's **Coverage of agent frameworks** section takes each agentic
offensive framework that has an ATT&CK software entry and shows, technique by
technique, whether something AiSOC loads names it:

- **Covered**: a rule in the loaded corpora, or one of the fusion detections
  above, names the technique.
- **Parent technique only**: nothing names the sub-technique, but rules name
  its parent.
- **Gap**: nothing loaded names it or its parent.

Covered is a statement about what is loaded, not a claim that every use of
the technique is caught. The first framework mapped is
[ARTEX (S9069)](https://attack.mitre.org/software/S9069/), with its
techniques transcribed from that page on the date the section shows. The map
is built by `scripts/build_agentic_coverage.py`, which CI runs with `--check`
so it cannot drift from the corpora or the fusion tables. The same data is
`GET /api/v1/agentic/coverage` (`rules:read`), `client.agentic.coverage()` and
the MCP tool `aisoc_agentic_framework_coverage`.

## Known infrastructure, and adding to it

An actor whose address is already in your indicator store, as an exact
address or inside a CIDR, shows what matched: the source, the framework or
actor it is attributed to, and its confidence. When the indicator is tagged
`agentic-offensive-framework`, or its malware family names a framework in the
coverage map, the actor is marked **Known agent infrastructure** and counted
in the page's totals.

**Add addresses to indicators** on an actor records the addresses it attacked
from, and nothing else, in your indicator store. They are tagged
`agentic-offensive-framework`, `agentic-mode:<mode>` and `observed-by-aisoc`,
at confidence 80 for an agent and 50 for an automated source; a source
nobody could classify cannot be added. An address already in the store keeps
its higher confidence and gains the tags. The indicators and an audit entry
are written in one transaction. It needs `threat_intel:write`
(`POST /api/v1/agentic/actors/{actor_key}/indicators`,
`client.agentic.promote()`, or the MCP tool
`aisoc_promote_agentic_actor_indicators`, which a second person approves
before it runs). Nothing is blocked: containment stays a governed response
action.

Indicators tagged this way are published over TAXII with an
`x_aisoc_agentic` property saying whether an agent operated it, how AiSOC
classified it, the framework where known, and whether AiSOC observed it
itself, so a sharing partner can tell an agent's infrastructure from the rest.

## Content pack

`packages/aisoc-packs/packs/agentic-intrusion.json` bundles the
detections above with the corpus rules for the techniques agents use next
(Kerberoasting, password spraying, DCSync, scanner user agents, web shell
uploads), the correlations that make one agent one story, an investigation
plan, the web application attack playbook and the tests that prove it. The
pack gate resolves the fusion detections against the modules the fusion
worker actually imports, so a pack cannot name one that never runs.

## Settings

| Variable | Default | What it does |
| --- | --- | --- |
| `AISOC_AGENTIC_TEMPO_ENABLED` | `true` | Turns the tracker off. |
| `AISOC_AGENTIC_WINDOW_SECONDS` | `900` | The window of event time a source's requests are considered in. |
| `AISOC_AGENTIC_THINK_MIN_SECONDS`, `AISOC_AGENTIC_THINK_MAX_SECONDS` | `2`, `90` | The pause that counts as a model thinking. |
| `AISOC_AGENTIC_MUTATION_WINDOW_SECONDS` | `60` | How soon after a block a re-encoded payload counts. |
| `AISOC_MACHINE_SPEED_STORY_SECONDS` | `900` | The story velocity that counts as machine speed. |
| `AISOC_AGENTIC_BEHAVIOURS_ENABLED` | `true` | Turns the three post-entry watches off. |
| `AISOC_WEB_SHELL_CHAIN_WINDOW_SECONDS` | `21600` | How far apart the stages of a web shell chain may be. |
| `AISOC_CALLBACK_WINDOW_SECONDS`, `AISOC_MIN_CALLBACK_ENDPOINTS` | `900`, `3` | The callback rotation window and count. |
| `AISOC_LLM_EGRESS_ESTABLISHED_SECONDS` | `86400` | How long fusion must have watched a source before its first model-API call is reported. |

The tracker keeps its state in the Redis fusion already uses, and reads only
events that are web requests.
