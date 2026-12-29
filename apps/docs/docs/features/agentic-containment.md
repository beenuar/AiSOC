---
id: agentic-containment
title: Containment for AI attack agents
sidebar_label: Agentic containment
---

# Containment for AI attack agents

An AI attack agent moves from one stage of an intrusion to the next in
minutes. A response that waits for someone to read the alert, open a ticket
and then revoke a session arrives after the agent has moved on. AiSOC can
answer an agentic intrusion at the same speed, and it does so only where you
chose that, for that kind of intrusion.

The controls are on the **Agentic actors** page, under **Containment at
machine speed**, and in the API under `/api/v1/agentic/containment`.

## Scenarios

Each kind of agentic intrusion that AiSOC detects is a scenario. A scenario
has a fixed set of actions it may take. You choose which of them to use.

| Scenario | Detected by | Actions it may take |
| --- | --- | --- |
| An AI agent's tempo against your services | `agentic-tempo` | Block the source address |
| Web shell upgrade chain | `agentic-web-shell-chain`, `det-endpoint-297` | Isolate the host, block the source |
| Credentials and privileges changed in a burst | `weak-signal-credential-and-privilege` | Revoke sessions, disable the identity |
| Rotating webhook and callback endpoints | `agentic-callback-rotation` | Block the source, isolate the host |
| First model API call from a host | `agentic-llm-egress-first` | Isolate the host |
| A decoy's credentials or hostname used | `agentic-decoy-marker-used` | Block the source, isolate the host |
| An AI agent acting beyond its person, or for nobody | `agentic-delegated-action-unprecedented`, `agentic-unattributed-sensitive-action` | Revoke the agent's sessions, disable the agent's identity (never the person it acted for) |

The actions are checked against this table whenever a policy is saved and
whenever it is read. A credential burst cannot isolate a host, even if
someone edits the stored row.

## Off, preview, live

Every scenario starts **off**, and nothing runs.

- **Preview** runs the shipped `agentic-intrusion-containment-v1` playbook
  as a dry run. Its plan, with each step it would have taken, is attached
  to the alert. Nothing is touched.
- **Live** runs the actions you ticked.

The deployment's switch for alert-triggered playbooks
(`AISOC_ALERT_PLAYBOOKS_ENABLED`) must also be on. Each action is still
dispatched through the governed path and graded against its capability
contract, exactly as any other response action is.

For this playbook, the scenario's mode replaces the deployment's
`AISOC_ALERT_PLAYBOOKS_LIVE` list. The tenant's policy is stored, audited
and changed in the console, so a change takes effect on the next alert
without a redeploy.

If the policy cannot be read (the API is unreachable or answers with an
error), nothing is contained. The alert says why.

## The approval

A live scenario can require an approval before it acts, and does so by
default.

- **Approval waits** sets how long the approval stays open. An approval
  nobody answers stays paused and does not act.
- **Escalate to admins after** puts an unanswered approval in front of the
  tenant's active tenant admins and SOC leads, as a push to the responder
  app, once. It must be shorter than the wait. An approval that was decided
  before the escalation time is not escalated.

## Blocks that end

An AI attack agent rotates addresses within minutes, and the addresses it
leaves behind are reassigned within weeks. A block that never ends turns an
incident's automation into a permanent outage for whoever gets the address
next. For a scenario that can block, **Release blocks after** sets how long
a containment block stands, from 5 minutes to 30 days. Leave it empty and
blocks stand until someone removes them.

When the time is up, AiSOC releases the block through the same governed
dispatch every response action takes: `allow_ip` on the vendor that placed
the block, addressed by the vendor's own handle for it (the rule id, tag or
address group it reported when it blocked). Releases are supported for
Cloudflare, PAN-OS, FortiGate and AWS security groups. Governance still
decides:

- if the tenant does not let playbooks execute, the release is a preview,
  shown as **previewed only**;
- if the capability contract holds removing a block for an analyst, the
  release **waits for an analyst**;
- if the vendor refuses, the release is **failed**, with the vendor's
  reason;
- if the vendor reported nothing a release can address, the block is shown
  as **must be removed by hand**, and AiSOC does not guess.

Each run in the **Faster than the attacker?** table lists its blocks and
where each release stands. The API sweeps due releases once a minute
(`AGENTIC_BLOCK_EXPIRY_ENABLED`, on by default, and
`AGENTIC_BLOCK_EXPIRY_INTERVAL_SECONDS`).

## At the edge: fingerprint blocks and virtual patches

An AI attack agent rotates its addresses and keeps its client. When an agent
was keyed on its TLS fingerprint, its row on the **AI Attack Agents** page
offers **Block this client's JA4 at the edge** (or JA3). Under **At the edge**,
**Close this path** places a virtual patch: it closes one path prefix on one
host, for the methods you name or for all of them, while the fix is written.

Both are Cloudflare custom rules in the zone's `http_request_firewall_custom`
phase:

- A fingerprint block matches `cf.bot_management.ja4` or
  `cf.bot_management.ja3_hash`, both of which need Cloudflare Bot Management
  on an Enterprise plan.
- A virtual patch matches `http.host`, a path prefix and, if you name them,
  the methods.

The fingerprint, host and path are checked before any expression is built.
A fingerprint must have the JA4 or JA3 shape, a host must be a hostname, and
a path must be a plain path. A patch on `/`, which would close the whole site,
is refused.

Each rule goes through the same governed dispatch as any response action.
Both kinds are high impact and need an analyst, so a rule may show as
**waiting for an analyst** before anything is placed. After the rule is
added, the executor reads it back from the zone and reports **verified** or
**failed**. Each placed rule keeps the id Cloudflare returned for it, so
**Remove**, or the end time you gave it, removes exactly that rule.

A fingerprint names a client build, not one person. That is why the block is
offered only for a source classified as an agent and keyed on its
fingerprint, never for one seen from people.

## Exposed secrets an agent can find

An agent's first minutes in an estate go on reading what is public: a
repository, a leaked `.env`, a CI log. **Exposed secrets an agent can find**
reads your GitHub organisation's open secret-scanning alerts through the
governed, read-only `get_secret_scanning_alerts` verb. GitHub is asked not to
send the secrets themselves (`hide_secret`), so no secret reaches AiSOC.

The alerts an agent can reach come first: those GitHub found **leaked in
public**, and those the provider **still accepts** (`validity: active`, where
validity checks are enabled). Each alert names the verb that takes that kind
of credential away, and what the verb needs:

| Secret type | Verb | Vendor | You supply |
| --- | --- | --- | --- |
| `aws_access_key_id` | `deactivate_access_key` | AWS | the access key id, and the IAM user |
| `anthropic_api_key` | `revoke_token` (deactivates) | Anthropic | the API key's id |
| `openai_api_key` | `revoke_token` (deletes; cannot be undone) | OpenAI | the API key's id, and the project |
| `github_personal_access_token`, `github_oauth_access_token`, `github_app_installation_access_token`, `github_refresh_token` | `revoke_token` (cannot be undone) | GitHub | the token itself |

AiSOC cannot see the secret, so it never guesses a key id. Taking a
credential away goes through governed dispatch: the tenant's execution switch
and the verb's capability contract still decide whether it runs. The audit
log keeps only the last four characters of what you supplied. A read that
could not happen, for example with no GitHub integration, says so and is
never shown as an empty list.

## What an agent gets from reaching you

An attack agent does not choose targets the way a person does. It sweeps the
whole external surface in minutes and spends its time where a service answers
without a login, takes a guessed password, or carries a vulnerability that is
already being exploited. **What an agent gets from reaching you** scores every
asset attack-surface discovery found on that basis, so the top of the list is
the thing to close first.

| Factor | Points | What earns it |
| --- | --- | --- |
| Internet-facing | 1 | Found by attack-surface discovery |
| AI service with no login by default | 4 | Ollama (11434), Jupyter (8888), Ray dashboard (8265), Gradio (7860), ComfyUI (8188), Qdrant (6333) |
| Service with no login by default | 4 | Docker API (2375), etcd (2379), kubelet (10250, and its read-only port 10255), Redis (6379), Elasticsearch (9200), MongoDB (27017), Memcached (11211), CouchDB (5984) |
| Remote access | 3 | SSH, Telnet, RDP, VNC, WinRM |
| Database listener | 2 | MySQL, PostgreSQL, SQL Server, Oracle |
| Web or API | 2 | A web service or API endpoint, or 80, 443, 8080, 8443 |
| Exploited vulnerability | 5 each, up to 3 | An unremediated finding marked exploited, which the CISA KEV sweep sets |
| Critical CVSS | 3 each, up to 3 | An unremediated finding at CVSS 9.0 or above |
| EPSS 0.5 or more | 2 each, up to 3 | An unremediated finding likely to be exploited |
| Asset criticality | 3, 2 or 1 | Critical, high or medium in the asset inventory |

The vulnerability and criticality factors need the external asset to match an
inventory asset by address, FQDN or name. Bands are critical (12 or more),
high (7 to 11), medium (3 to 6) and low. Every point carries its reason, and
the reasons add up to the score.

Ports are judged by what normally answers on them; the score does not claim
the service was fingerprinted, and says "by default" for that reason. With no
vulnerability findings loaded the panel says the scores cover only what each
asset answers on. With no attack-surface inventory there is nothing to rank,
and the panel says how to get one rather than showing an empty list. It is an
order to work in, not a probability of compromise.

### Services that answer without a login

The by-default factors are a guess about what listens on a port. The
missing-login sweep replaces the guess with an answer. For each port discovery
found open where a service with no login by default listens, it asks one
read-only question without a credential. A service moved off its default port
is asked by the name discovery recorded for that port (Censys reports one per
service); a port with no name, or a name the sweep has no question for, is
asked by what usually listens there.

| Service | Port | Question |
| --- | --- | --- |
| Redis | 6379 | `PING` |
| Memcached | 11211 | `stats` |
| Elasticsearch | 9200 | `GET /` |
| CouchDB | 5984 | `GET /_all_dbs` |
| Docker API | 2375 | `GET /version` |
| kubelet (read-only port) | 10255 | `GET /pods` |
| Jupyter | 8888 | `GET /api/kernels` |
| Ollama | 11434 | `GET /api/tags` |
| Ray dashboard | 8265 | `GET /api/version` |
| Qdrant | 6333 | `GET /collections` |
| ComfyUI | 8188 | `GET /system_stats` |

The kubelet's authenticated port (10250) is not asked: it is HTTPS with a
certificate nothing here can verify, and the sweep does not turn certificate
checks off to ask a question. It stays scored by what usually listens there.

Each answer is recorded as answers without a login, asks for a login, did not
answer, answered as something else, or not probed. A service that answered
without a login earns **confirmed open** (6 points) in place of the
by-default factor. A port that asked for a login earns nothing for being open
by default. A port that did not answer is still scored by what usually
listens there.

The sweep never tries a password, never scans (it asks only ports discovery
already found open), and never probes a private, loopback, link-local,
metadata or reserved address. Each target is resolved first and the request
goes to the address that was checked. Air-gapped mode refuses every public
target. It runs only when the deployment allows active probing
(`AISOC_EASM_ACTIVE_SCAN_ENABLED`, off by default) and an operator with
`settings:write` asks; each run is audited. `AISOC_EASM_ALLOW_PRIVATE_TARGETS`
lets a lab sweep private addresses and is off by default.

## What an agent would find, re-read on a schedule

An agent re-reads its target's surface continuously, so the day a service
starts answering without a login is the day it is found. **What an agent would
find, re-read on a schedule** re-reads the same surface for a tenant that turns
it on:

- assets the exposure score puts in the critical or high band,
- services the missing-login sweep found answering without a login (the sweep
  is re-run first when the deployment allows active probing), and
- undeclared API endpoints an AI agent asked for, or that are sensitive paths.

Each run is a snapshot. An item that was not in the previous snapshot raises
one alert (`agentic-attacker-view:<kind>`; critical for a service open without
a login, high otherwise), so what changed is what reaches the queue. The first
snapshot is the baseline and raises nothing. An item that goes away is
reported gone; if it comes back it raises again. A view that could not be read
(no lake, for example) carries its items over from the previous snapshot, so
an outage neither raises nor clears anything. The last 30 snapshots are kept.

It is off until a tenant turns it on, and runs every 1 to 168 hours (24 by
default). A snapshot can also be taken on demand. It reads and asks; it never
attacks.

## API endpoints nobody declared

An agent finds the endpoints a team forgot: an old version left running beside
the new one, a debug route, an internal API that answers from the internet, an
`/actuator` or `/.env` a framework exposed by default. It finds them by asking,
thousands of times a minute, so they show up in the request logs long before
anyone writes them down.

**API endpoints nobody declared** reads the request URLs your WAF, CDN, load
balancer and API gateway connectors put in the event lake over the last week.
It folds each path into a template (numbers, UUIDs, long hex and tokens become
`{id}`, `{uuid}`, `{hash}` and `{token}`) and compares the API-shaped ones with
your API inventory. Each endpoint shows its requests, how many were refused,
how many distinct sources asked, and how many requests came from an address
the agentic actor view says ran an AI attack agent's loop. Paths an agent asks
for by name (`/.env`, `/.git`, `/actuator`, `/swagger`, debug, internal and
admin routes) are flagged as sensitive whether declared or not. Undeclared
endpoints an agent asked for come first.

The inventory is the list of endpoints you say you serve, one host and one
path template per row, where a segment in braces matches any single segment.
Fill it by importing an OpenAPI 3 or Swagger 2 document (its `servers`, or
`host` and `basePath`, give the host and prefix; name the host when the
document has none) or by declaring an endpoint from its row. An empty
inventory makes every endpoint read as undeclared, and the panel says so.

From an undeclared endpoint's row you can also close it at the edge for 24
hours. That places a virtual patch on the literal path before the first
variable segment (`/api/v1/orders` for `/api/v1/orders/{id}`), through the same
governed dispatch as any edge rule.

With no lake, or no request URLs in it, the panel says the surface was not
measured and what fixes it. It never shows that as "no shadow APIs".

## Authorised tests

A red-team or purple-team exercise looks exactly like the intrusion it
rehearses. Register it under **Authorised tests** with:

- the networks it runs from,
- the targets it may touch (hostnames, domains or addresses; `*` and `?`
  wildcards are allowed, but a pattern that matches everything is not), and
- its window, at most 31 days long.

Containment stands down for an alert from inside those networks against one
of those targets during that window. The decision records which test stood
it down.

The scope is signed when the test is registered. A test edited in the
database afterwards no longer verifies, stands nothing down, and shows as
**edited after signing**. A test can be ended early, and that is audited.

An alert that names no source address, or no target, is never treated as
inside a test.

## Faster than the attacker?

Each live containment run is recorded when it ends, straight away when no
approval is required and after the approval when one is. The console's
**Faster than the attacker?** table, and
`GET /api/v1/agentic/containment/tempo`, set each run against two clocks:

- **Contained in**: from when the activity behind the alert happened (its
  event time) to when the run's actions finished.
- **Attacker per stage**: the median time the attacker took to move from one
  stage of its attack story to the next, read from the stages the story's
  alerts reached.

A run is **ahead** when it contained faster than the attacker moves between
stages, and **behind** when it did not. A run whose story reached fewer than
two stages is **pace not measured**, because one stage has no pace. A run
whose actions were all held for an analyst, or had no integration to act
through, is **ran, touched nothing**, whatever its timing. A preview is a
dry run and is never recorded.

## API

| Method and path | Permission | What it does |
| --- | --- | --- |
| `GET /api/v1/agentic/containment` | `settings:read` | Every scenario, its mode, actions and approval timing |
| `PUT /api/v1/agentic/containment/{scenario}` | `settings:write` | Sets one scenario; audited |
| `POST /api/v1/agentic/containment/decide` | `alerts:read` | What containment may do about one alert, and why |
| `GET /api/v1/agentic/containment/tempo` | `alerts:read` | Each live run beside the attacker's pace, and how often containment was ahead |
| `POST /api/v1/playbook-steps/containment-records` | the playbook engine's service token | Records what a live run did; a session cannot write one |
| `GET /api/v1/agentic/authorised-tests` | `settings:read` | Registered tests, with state and whether each still verifies |
| `POST /api/v1/agentic/authorised-tests` | `settings:write` | Registers a signed test window; audited |
| `DELETE /api/v1/agentic/authorised-tests/{id}` | `settings:write` | Ends a test early; audited |
| `GET /api/v1/agentic/edge-rules` | `alerts:read` | Fingerprint blocks and virtual patches, and where each stands |
| `POST /api/v1/agentic/edge-rules` | `actions:execute` | Blocks a fingerprint or closes a path, through governed dispatch; audited |
| `DELETE /api/v1/agentic/edge-rules/{id}` | `actions:execute` | Removes a rule by the id Cloudflare returned; audited |
| `GET /api/v1/agentic/exposure?limit=` | `alerts:read` | Internet-facing assets ranked by what an agent gets from reaching them, with every point's reason |
| `GET /api/v1/agentic/attacker-view` | `alerts:read` | The schedule and the latest attacker's-eye snapshot |
| `PUT /api/v1/agentic/attacker-view/settings` | `settings:write` | Turns the schedule on or off and sets its interval; audited |
| `POST /api/v1/agentic/attacker-view/run` | `settings:write` | Takes a snapshot now, raising an alert for each new item; audited |
| `GET /api/v1/agentic/auth-sweep` | `alerts:read` | What the missing-login sweep last saw on each exposed service |
| `POST /api/v1/agentic/auth-sweep` | `settings:write` | Runs the sweep, when the deployment allows active probing; audited |
| `GET /api/v1/agentic/shadow-apis?days=` | `alerts:read` | API endpoints the lake saw traffic on, undeclared ones first, with agent requests and sensitive paths |
| `GET /api/v1/agentic/api-inventory` | `alerts:read` | The endpoints this tenant says it serves |
| `POST /api/v1/agentic/api-inventory` | `settings:write` | Declares one endpoint; audited |
| `POST /api/v1/agentic/api-inventory/openapi` | `settings:write` | Imports every path of an OpenAPI document; audited |
| `DELETE /api/v1/agentic/api-inventory/{id}` | `settings:write` | Removes one endpoint; audited |
| `GET /api/v1/agentic/exposed-secrets?org=` | `alerts:read` | Open secret-scanning alerts, reachable ones first, with the verb for each |
| `POST /api/v1/agentic/exposed-secrets/contain` | `actions:execute` | Takes one credential away through governed dispatch; audited |
| `POST /api/v1/approvals/{id}/escalate` | `approvals:write` | Escalates an unanswered approval once (called by the playbook sweeper) |

Both SDKs expose these calls as `agentic.containment`, `agentic.containment_tempo`
/ `containmentTempo`, `agentic.set_containment`
/ `setContainment`, `agentic.authorised_tests` / `authorisedTests`,
`agentic.register_test` / `registerTest`, `agentic.end_test` / `endTest`,
`agentic.exposure` / `exposure`, `agentic.attacker_view` / `attackerView`,
`agentic.set_attacker_view` / `setAttackerView`, `agentic.run_attacker_view` / `runAttackerView`,
`agentic.auth_sweep` / `authSweep`,
`agentic.run_auth_sweep` / `runAuthSweep`, `agentic.shadow_apis` / `shadowApis`,
`agentic.api_inventory` / `apiInventory`, `agentic.declare_api` / `declareApi` and
`agentic.import_openapi` / `importOpenApi`.
The MCP server's `aisoc_agentic_containment` tool reads the policies, the
tests and the last 30 days of containment speed. It cannot change either: turning containment on, or standing it down,
is an operator's decision. The `aisoc_agentic_exposure` tool reads the exposure
ranking with the sweep's findings and the latest snapshot, and `aisoc_shadow_apis` reads the undeclared endpoints.
