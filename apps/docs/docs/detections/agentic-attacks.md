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
| Burst and think cycles | Three or more bursts of requests separated by pauses of 2 to 90 seconds, where each burst asks for at least two routes the source has not asked for before: the model reading a result and choosing its next action. A route is a path with its identifiers removed and its parameter names without values, so a person opening one product page after another asks one question, not many. Requests for stylesheets, scripts, images and fonts are left out: a browser fetches them by itself. | 2.0 |
| Rotating addresses | Three or more source addresses behind one TLS fingerprint. | 1.2 |
| API fallback | A turn to API paths after three or more blocked requests. | 0.9 |
| Path breadth | Forty or more distinct paths in the window, static assets not counted. | 0.6 |
| Client switch | A plain client (curl, a scripting library, a browser) and a headless browser or automation framework from one address. | 0.6 |
| Machine-generated marker names | Three or more probe files or parameter names that look generated (letters and digits switching at least three times, high entropy, not hexadecimal), with the detail noting when the naming style drifts. | 0.5 |
| Anonymizing egress | The address is a known VPN, proxy or TOR exit. | 0.5 |
| Machine rate | Sixty or more requests at a median gap under a second and a mean gap of two seconds or less, so a person's clicks bunched minutes apart do not count. | 0.4 |

A source is called an **AI agent** only when it shows one of the first two
signals, the ones that show adaptation, and its score reaches 2.0. A source
that is only fast, however fast, is **automated**. A test in the tree holds
that no non-adaptive signal can reach the threshold alone, so a scanner can
never be called an agent. A source with neither is **not classified**.

The first time a source is called an AI agent in a window, fusion raises one
alert, `AI attack agent tempo` (rule `agentic-tempo`): high when a blocked
payload was retried in a new form, medium otherwise, with the ATT&CK techniques of the signals present (see
below). It names every signal and its evidence.

## How well it separates agents from people

`scripts/benchmark_agentic_tempo.py` runs the real tracker, on a
real Redis, over 210 labelled actors whose request traces are generated from
a fixed seed, and the result is published on the [trust page](../trust.mdx).
The traces are synthetic. They model agents probing in bursts with and
without re-encoded retries, agents that think for longer than the 90-second
ceiling, wordlist and rate-limited scanners, and people on a server-rendered
site and a single-page app with every asset request logged. The current
result: 60 of 60 agents within the think ceiling are called agents, the 15
slower ones are not, and none of 90 people or 45 scanners is.

Read that as a statement about the behaviours the tracker was designed
around, not about any deployment's traffic. It is also not a held-out test:
its first run called 80 of 90 people agents, because a page and its assets
followed by reading looked like a burst and a pause, and the asset and new
route rules above were added in response. An agent driving a real browser
that loads assets, or one that pauses longer than the ceiling and is never
blocked, will not be called an agent by tempo alone. CI reruns the
benchmark on every change to fusion and fails when any figure moves.

## One actor behind rotating addresses

Without a TLS fingerprint, nothing on a request ties two addresses together,
so the address is the actor. When the source carries a JA4 or JA3
fingerprint, the actor is keyed on the fingerprint, the user-agent family and
the target host, so an operator rotating residential proxies or TOR exits
stays one actor. Turning fingerprints on in your WAF or CDN logs is the
single biggest improvement to this page.

## Is this an AI agent?

Every actor, and every alert, answers the question an analyst is asked
first, with its working shown. The answer is one of:

| Answer | When |
| --- | --- |
| **Yes, an AI agent** | It changed what it did because of what it saw: a blocked payload came back in a different form, or its requests came in bursts separated by model-length pauses. High confidence when machine-speed stories, rotating addresses or agentic-framework intelligence agree; medium otherwise. |
| **Probably an AI agent** | No reasoning seen yet, but an indicator in your store tags one of its addresses as agentic attack framework infrastructure. |
| **A machine, not shown to reason** | Machine rate, breadth, rotation or machine-speed stories, and nothing that shows it adapting. A scanner looks exactly like this. |
| **Cannot tell** | Too little traffic, or an alert that did not come from the WAF, CDN or edge logs the agent scorer reads. The answer says what to send. |
| **Your own authorised test** | A signed, active authorised test holds its source and what it touched. A test whose signature no longer verifies covers nothing. |

Each answer lists the evidence for and against it, each line marked strong,
supporting or weak, and what would change it. Tempo alone never makes an
actor an AI agent; the same line the scorer holds.

`GET /api/v1/agentic/actors/{actor_key}/verdict` and
`GET /api/v1/agentic/alerts/{alert_id}/verdict` (`alerts:read`),
`client.agentic.verdict()` and `alert_verdict()` / `alertVerdict()`, MCP
`aisoc_agentic_verdict`. The console shows it on the actor and on every alert.

## How ready are we?

The agents page opens with readiness against AI attack agents, measured from
what is configured and observed rather than from a questionnaire. Seven
dimensions, each at a level from 0 to 3 with the evidence that put it there
and the step that would raise it:

| Dimension | Measured from |
| --- | --- |
| See AI agents | Edge connectors (Cloudflare, Imperva, Zeek HTTP) enabled, healthy and synced in the last hour, and sources scored in 30 days |
| Detect their techniques | The share of AI attack frameworks' techniques with a detection, from the coverage artefact |
| Deceive them | Decoys planted and the share of important assets they cover |
| Contain at machine speed | Containment off, preview or live per scenario, and whether live runs contained within fifteen minutes |
| Shrink what they reach | Exposed assets scored, the attacker's-eye view on, and no critical exposure left |
| Govern our own AI | AI tools nobody reviewed, or refused and still running |
| Practise | People working the training lab and authorised tests run |

The score is out of 100 over the dimensions that could be measured, and says
how many that was. An empty AI inventory cannot be told apart from no
discovery source, so it reads "not measured" and is left out rather than
scored as zero. The executive briefing carries the score and the next steps.

`GET /api/v1/agentic/maturity` (`alerts:read`), `client.agentic.maturity()`,
MCP `aisoc_agentic_maturity`.

## Training lab

`/agentic/lab` holds drills on AI attack agents: a scanner that never adapts,
an agent that rewrites its payload after each block, your own red team inside
a signed test window, a test window edited after it was signed, a web shell
chain, an assistant acting beyond its person, a decoy key used, too little to
tell, and infrastructure intelligence has seen before. Each asks for the
verdict, the containment scenario, the first action and the deciding evidence,
then shows the answer and why. The drills are synthetic and labelled so; see
[training mode](../concepts/training-mode.md#ai-attack-agent-drills).

## The executive briefing

`/agentic/briefing` is one page for leadership, for the last 7, 30 or 90
days, answering the four questions a board asks about AI-driven attacks:

1. **Were we attacked by AI agents?** How many, how many were confirmed by
   their behaviour and how many are likely from intelligence, how many were
   only automated, and how many were your own authorised tests.
2. **Did we stop them, and how fast?** Contained, contained but kept acting,
   not contained, the furthest an uncontained agent got, the median time to
   contain, and how often containment was faster than the attacker's own
   pace.
3. **What would an AI agent reach first?** The exposure score's critical and
   high assets, by name.
4. **Are our own AI tools a way in?** AI tools nobody reviewed, refused tools
   still running, and alerts that tried to instruct the triage agent.

Then the decisions the facts support, and only those: there is no "turn on
containment" ask unless an AI agent went uncontained in a scenario whose
containment is off, and an empty period with no scored sources asks you to
check the edge logs are connected before reading it as quiet. Anything that
could not be measured says "Not measured", never zero. The page prints, and
copies or downloads as markdown.

`GET /api/v1/agentic/briefing?days=` (`alerts:read`), `client.agentic.briefing()`,
MCP `aisoc_agentic_briefing`.

## One agent across an MSSP's customers

An agent run against a provider's customers does not stop at the first one.
On the managed-portfolio page, an operator sees each AI attack agent that has
reached more than one of their customers: which customers, in the order it
reached them, how long it took to spread, and the customers in their scope it
has **not reached yet**, which are the ones to warn and harden now.

Actors in different customers are one agent when they share a TLS
fingerprint or a source address, and the link is transitive: an agent that
changed fingerprint in one customer but reused an address from another is
still one agent. Only the operator's own portfolio is read, under the same
rules as every portfolio view: a customer of another provider is never named,
counted or used to link, an operator granted some customers sees only those,
and seeded demo rows never join a real cluster.

`GET /api/v1/mssp/portfolio/agentic-clusters?hours=&min_tenants=`,
`client.agentic.portfolio_clusters()` / `portfolioClusters()`, MCP
`aisoc_agentic_portfolio_clusters`.

## The agent and our response, on one clock

Opening an actor shows its timeline: every alert it caused, at the time it
acted (the vendor's clock, not when fusion promoted the alert), interleaved
with what we did about it. That covers each live containment run, each block
released when its time was up, each edge rule placed on its TLS fingerprint,
and each decoy it touched from one of its addresses. The summary says when it
first acted, how long until it was first contained, how far along the kill
chain it had got by then, and whether it kept acting afterwards: **contained**,
**contained, but it kept acting**, or **not contained**. A timeline with
nothing on our side is reported as not contained, not left as an empty
section.

`GET /api/v1/agentic/actors/{actor_key}/timeline?hours=` (`alerts:read`),
`client.agentic.timeline()`, MCP `aisoc_agentic_actor_timeline`.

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
| An agent doing for a person what the person never does | `agentic-delegated-action-unprecedented` | An AI agent (ingest's `activity.actor.kind`, read from the vendor's own field) takes an action the event catalogue rates high or critical, with a person's delegated access, and that person has not taken the action themselves in the history fusion keeps. Either something other than the person told the agent to, or its access is wider than what the person uses it for. High. | SaaS and cloud audit logs that say an agent acted |
| An agent's sensitive action for nobody | `agentic-unattributed-sensitive-action` | An AI agent takes a high- or critical-sensitivity action and the record names no person it acted for, so nobody is accountable for it. Medium. | SaaS and cloud audit logs that say an agent acted |
| Credentials and privileges in a burst | `weak-signal-credential-and-privilege` | One identity mints or resets credentials and grants privileges within the hour, across AWS, Google Cloud, Entra ID, Okta and Google Workspace audit events. | Cloud and identity audit |

Each fires once per subject per window and uses the event's own time. The
delegation findings fire once per agent, person and action per day.

What an agent, app, token or service account does for a person is judged
against what the person does and is no longer counted as theirs. Before, an
agent's twentieth policy change made policy changes "normal for the person"
and silenced every rule that asks whether a person normally does something.
Where the agent runs and with which client describe the agent, so those
rarities are neither read nor counted for the person.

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

## Decoys

Decoys planted on your own sites (an environment file, an admin login, an
API description, an upload) turn an agent's first look into an alert, tell
it that it has won, and slow it down. See
[Decoys for AI attack agents](./agent-decoys.md).

## Hunts for what agents leave behind

Three hunts in the corpus look back over the event lake for traces of an
agent that tempo did not see, on the hunt schedule:

| Hunt | What it looks for |
| --- | --- |
| `hunt-agentic-web-server-writes-script` | A web server's worker process writing a file a web server would execute (`.aspx`, `.jsp`, `.php` and the like). |
| `hunt-agentic-oast-callback` | A known host reaching an interaction, request-capture or tunnel service, from the same host list the callback-rotation watch uses. |
| `hunt-agentic-model-api-from-script` | A script interpreter or shell tool (Python, Node, PowerShell, curl and similar) connecting to a model provider's API, from the provider list the first-model-call watch uses. |

Each matches the lake's own column names, and a test feeds them rows shaped
the way the lake returns them. A test also holds their host lists equal to
fusion's.

When a tenant has hunt campaigns turned on, new intelligence about an agent
framework is a reason to run one: indicators tagged
`agentic-offensive-framework`, or whose malware family names a framework in
the coverage map, that arrived since the last such campaign select one
campaign, with the indicators and the post-entry behaviours above in its
hypothesis and the reason recorded in the investigation ledger. An
`intel_cursor` on the tenant's campaign policy stops the same indicators
selecting a second campaign. The first selection after campaigns are turned
on reads the last seven days only.

## Settings

| Variable | Default | What it does |
| --- | --- | --- |
| `AISOC_AGENTIC_TEMPO_ENABLED` | `true` | Turns the tracker off. |
| `AISOC_AGENTIC_WINDOW_SECONDS` | `900` | The window of event time a source's requests are considered in. |
| `AISOC_AGENTIC_THINK_MIN_SECONDS`, `AISOC_AGENTIC_THINK_MAX_SECONDS` | `2`, `90` | The pause that counts as a model thinking. |
| `AISOC_AGENTIC_MUTATION_WINDOW_SECONDS` | `60` | How soon after a block a re-encoded payload counts. |
| `AISOC_AGENTIC_MIN_NOVEL_ROUTES` | `2` | New routes a burst must ask for before the pause after it counts as thinking. |
| `AISOC_AGENTIC_MACHINE_RATE_MAX_MEAN_GAP_SECONDS` | `2` | The mean gap at or under which a machine rate counts. |
| `AISOC_MACHINE_SPEED_STORY_SECONDS` | `900` | The story velocity that counts as machine speed. |
| `AISOC_AGENTIC_BEHAVIOURS_ENABLED` | `true` | Turns the post-entry watches off. |
| `AISOC_WEB_SHELL_CHAIN_WINDOW_SECONDS` | `21600` | How far apart the stages of a web shell chain may be. |
| `AISOC_CALLBACK_WINDOW_SECONDS`, `AISOC_MIN_CALLBACK_ENDPOINTS` | `900`, `3` | The callback rotation window and count. |
| `AISOC_LLM_EGRESS_ESTABLISHED_SECONDS` | `86400` | How long fusion must have watched a source before its first model-API call is reported. |
| `AISOC_DELEGATION_REALERT_SECONDS` | `86400` | How long before the same agent, person and action can raise a delegation finding again. |

The tracker keeps its state in the Redis fusion already uses, and reads only
events that are web requests.
