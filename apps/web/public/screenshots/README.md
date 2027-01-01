# `apps/web/public/screenshots/` — real console captures

Every image here is a screenshot of a running AiSOC deployment. None is a
mockup, a design comp, or a demo-mode capture.

**Nothing in this directory was taken with `make demo`.** The synthetic demo
dataset exists and is legitimate, but a screenshot of it presented as the
product working on real data would be the exact thing this repository has a
standing rule against. If a capture is ever added from demo mode, it must say
so in the table below and in every caption that uses it.

## How these were produced

```bash
cp .env.example .env
make up          # CORE: 16 long-running services, no credentials of any kind
make smoke       # one real event through the real spine
```

The console was then driven with Playwright at 1440×900
(`apps/web/e2e/screenshots/readme-visuals.spec.ts`, signed in through the
real login form), and the security events were loaded through the setup
wizard's **Load sample data**, which pushes them through the same documented
ingest endpoint a real connector uses rather than inserting rows. The console
attributes every resulting alert to `aisoc_sample`, which is visible in the
captures themselves — that label is the point, not decoration.

What is real in these images, stated precisely:

- **The deployment.** The full pipeline on a single host, the images pulled
  from `ghcr.io/beenuar/*` and built from this repository,
  Postgres/Kafka/Qdrant/Ollama running locally. The single attack-graph tile
  that needs Neo4j was captured with the `full`-profile Neo4j running, noted
  in its row below.
- **The pipeline.** Normalization, detection, promotion, correlation,
  entity-risk rollup and alerting were all performed by the running services.
  No row was seeded into the database.
- **The threat intelligence.** CISA Known Exploited Vulnerabilities entries,
  fetched live from the public catalogue by the threat-intel service — 1,814
  indicators in the store at the 2026-12-04 capture, and the count is in the
  image. Not ours, not synthetic, unmodified.
- **The AI verdicts.** Produced by the bundled local
  `llama3.2:3b-instruct-q4_K_M` through the LiteLLM gateway, with real token
  counts and latency in the ledger — measured at 1,039–1,201 prompt / 89–119
  completion tokens and 191–218 s per triage on the shared, heavily loaded
  capture host (the same model measured ~25 s per triage on an otherwise idle
  CPU for the v23.5.0 set; the spread is the machine, not the model). Four of
  the five alerts carry a live model verdict; the fifth carries the
  deterministic fallback, and the rail's verbatim rendering is what lets a
  reader tell which path answered. Not a hosted provider — no key was
  configured, and none has ever been exercised here.
- **The cases.** The two open cases were created from their alerts through
  the console's own case-creation flow — not inserted rows.
- **The empty and degraded states.** Genuinely empty and genuinely degraded.
  They are as much of the product as the populated ones.

What is *authored* rather than observed: the security events themselves. They
are the labelled `aisoc_sample` set, written to be representative and pushed
through the ingest API. They are not a real intrusion and no caption may imply
they are.

## The captures

Three capture generations live in this table — a row not marked otherwise
is from the first, and the three v23.9.0 configuration captures carry their
own section at the bottom:

- **2026-11-18, v23.5.0** — the original set, captured from a `make up` stack
  on that release; the console footer in those images reads `v23.5.0`. That
  stack also carried the two fixes shipped in the same pull request as that
  refresh (the generated threat-intel service token reaching both ends, and
  the `?status=open` case filter).
- **2026-12-04, v24.1.x** — five rows refreshed while closing issue #2172,
  from a long-running full-pipeline stack on `ghcr.io` `latest` images built
  2026-12-04 (web `sha256:632b9309…`, api `sha256:9a67e6d5…`; the console
  footer in those images reads `v24.1.0`, and the schema carried migrations
  through 184). The five `aisoc_sample` scenarios were pushed through
  `POST /api/v1/onboarding/sample-data` — the setup wizard's **Load sample
  data**, the same documented ingest path a connector uses — and everything
  downstream (detection, fusion, entity-risk scoring, local-model triage) is
  the running services' own work. The session signed in as a capture-only
  administrator created for the occasion and removed afterwards; no demo
  seeder ran, and demo mode was off.
- **2026-12-31, v25.2.0**: four rows for the v25.2.0 release: the AI attack
  agent pages and the Microsoft Teams notifications panel. These come from the
  API service run from this tree against a freshly migrated Postgres
  (migrations through 216), with the console built for production from the
  same tree, driven at 1440×900 through the real login form as an
  administrator created by `app.scripts.bootstrap_admin`. No telemetry source
  was connected and nothing was seeded, so every count in them is a real zero
  and every "not measured" is genuine; they show what a new install sees and
  the guidance it gives. The panel capture is of the panel alone.

| File | Surface | What is worth seeing |
|---|---|---|
| `ai-attack-agents.png` | `/agentic` | **New in v25.2.0.** The AI Attack Agents page with no web request source connected: five zero counters, the steps to fill it (a WAF, CDN or web access-log connector, with JA4 or JA3 where available), and the after-the-front-door detections, each reading *None in this window*. |
| `ai-attack-agents-briefing.png` | `/agentic/briefing` | **New in v25.2.0.** The executive briefing on the same tenant. Time to contain and "faster than the attacker" read *Not measured*, not `0`, and the readiness line scores only the dimensions it could measure (6 of 7). |
| `ai-attack-agents-lab.png` | `/agentic/lab` | **New in v25.2.0.** The training lab's drills. The scenarios are synthetic and the page says so; none has been tried. |
| `teams-notifications.png` | `/settings?tab=notifications` | **New in v25.2.0.** The Microsoft Teams notifications panel before anything is saved: off, minimum severity *Critical only*, optional rule and connector filters, and the test button disabled until a webhook is saved. |
| `about-components.png` | `/settings?tab=about` | **New in v25.4.0.** Settings > About with the component list and the support bundle button. Captured with only the API and Postgres running, so the API, the console and the database schema read current and the four other services read Unreachable with the connection error, and no version is filled in for them. |
| `queue-hindi.png` | `/queue` | **New in v25.4.0.** The investigation queue and sidebar in Hindi. The account has no alerts, so the queue explains why it is empty and where to look instead. |
| `console-languages.png` | `/settings?tab=appearance` | **New in v25.3.0.** The language panel with the console switched to Japanese: twelve languages by their own names, each with how many of the catalogue's strings it covers (Arabic leaves its settings labels in English on purpose), and the list of translated surfaces. |
| `console-japanese.png` | `/mssp` | **New in v25.3.0.** The MSSP portfolio page and sidebar in Japanese. The account manages no tenants, so the page explains why it is empty. Product names (SOC Insights, MITRE) stay as written. |
| `update-check.png` | `/settings?tab=about` | **New in v25.3.0.** Settings > About with no release feed named: the update check says it is off and how to turn it on, rather than claiming the install is up to date. |
| `byok-vertex.png` | `/settings?tab=deployment` | **New in v23.9.0.** The provider picker on **Google Vertex AI**, one of ten families. Its guidance is Vertex's own — a separate Model Garden API, `project_id` in settings — not another vendor's, which it was for one release. |
| `byok-bedrock.png` | `/settings?tab=deployment` | **New in v23.9.0.** The same picker on **AWS Bedrock**, with its own reason for not being listable: foundation models are enumerated on the control plane under different credentials from the runtime call. |
| `onboarding-model.png` | `/onboarding` | **New in v23.9.0.** The setup wizard's *Choose where the AI runs* step with the BYOK form open **inline**. It previously linked out to Settings; the same component now renders in place. The step is `done` out of the box because a local model ships and runs. |
| `dashboard.png` | `/dashboard` | Operations funnel over real counts. `MTTD` and `MTTR` read *not measured* rather than `0`; signal/noise is a real 80%. |
| `alerts-queue.png` | `/alerts` → Alerts tab | **2026-12-04, v24.1.x.** The five alerts the pipeline produced from the sample scenarios, each attributed to the `aisoc_sample` source that fed it, every one `triaged` — with the Investigation Rail open on the critical encoded-PowerShell alert (risk 80), its Progression honestly reporting that no ATT&CK tactic is mapped. |
| `entity-risk-queue.png` | `/alerts` → Entities tab | **2026-12-04, v24.1.x.** The risk-based queue the fusion service scored in-stream from those alerts: 10 active entities, 22 contributing alerts in the decay window, `WS-FINANCE-04` and `j.doe@example.com` at risk 79 (HIGH), and under every row the hosts that entity was *seen on* — `sso-gateway-01` carrying four alerts. This surface requires the real pipeline: the seeded demo stack cannot produce it, which is why the console-visuals workflow does not refresh it. |
| `investigation-rail.png` | `/alerts` → row | The rail's Story view beside the queue. Evidence counts (`aisoc_sample`, Connector, Host, Rule, User) and a fusion confidence of `56/100`; Progression says *No ATT&CK tactic is mapped … a gap in the detection's metadata rather than a statement about the activity.* (2026-11-18, v23.5.0.) |
| `ai-triage-verdict.png` | `/alerts` → row → rail Details tab | **2026-12-04, v24.1.x.** A real local-model verdict rendered verbatim: `true positive`, confidence 80/100, groundedness *not assessed* — and the model's own rationale naming the encoded PowerShell, the hostname IOC (`WS-FINANCE-04`) and why it judged the detection legitimate. 1,0xx prompt tokens and its latency are in the ledger; see "The AI verdicts" above. |
| `threat-intel-kev.png` | `/threat-intel` | **2026-12-04, v24.1.x.** 1,814 real KEV indicators fetched live from CISA's public catalogue by the threat-intel service at capture time; the page distinguishes the store size from the hundred rows it is showing. |
| `soc-operations.png` | `/dashboards/operations` | **2026-12-04, v24.1.x.** The live funnel over the capture run — 5 events of interest → 5 alerts, signal/noise 75%, `MTTO` reading *not measured* rather than `0` — with the connector fleet honestly empty (`No connectors configured`) and `Nothing rejected` over the window. *"Every panel is driven by a live API response; a panel with no data says so rather than showing a placeholder."* |
| `connector-wizard.png` | `/connectors` | The connector surface with nothing connected: counters at zero rather than hidden, and `Universal capture (push)` offered for vendors with no connector of their own. |
| `cases.png` | `/cases` | A real caseload: four cases, two open and two closed, counted by status, each with its linked alert count. |
| `case-related-cases.png` | `/cases/{id}` → Overview | **New in v23.5.0.** The related-cases panel surfaces the sibling investigation that shares an alert — ranked by shared alerts then observables — beside the case's own timeline, linked alert and tasks. |
| `attack-graph.png` | `/graph` | **Captured under `make up-full` on the v23.5.0 release**, Neo4j live: the entity graph over real ingested telemetry — users, hosts, IPs and network paths, colour-coded by type, auto-refreshing as events arrive. The populated view needs the `full` profile, which is also why the console-visuals workflow does not refresh it. Deliberately kept at v23.5.0 in the 2026-12-04 refresh: the sample-scenario run produced real nodes but no session edges, and a sparser real capture would have replaced a richer real one. |
| `attack-graph-core-degraded.png` | `/graph` | The same page in CORE, where Neo4j is not running: it names the failure (*not part of this deployment … bring it up with `make up-full`*, `HTTP 503`) instead of drawing an invented graph. |
| `federated-search.png` | `/federated-search` | Honest empty state — no SIEM connected, and it says which it would query. |
| `playbooks.png` | `/playbooks` | The playbook library: 64 playbooks, split into 52 shipped pack entries and 12 custom, filterable by MITRE tactic and integration. |
| `playbook-editor.png` | `/playbooks/{id}` | A shipped pack open in the editor — its steps as an ordered list and as the graph that runs, including the `Wait for human approval` durable pause. |
| `detection-rules.png` | `/detection` | The rule surface, reporting the catalogue figure (3,045 loaded by the engine) and `0 authored here` — the catalogue is a different measurement from the executable-rule count the README quotes. |
| `hunt.png` | `/hunt` | The hunt workbench: plain English turned into runnable ES\|QL by the HuntAgent, with an honest *the event lake runs in the `full` profile* note where CORE has no ClickHouse to execute it against. |

## Refreshing them

`.github/workflows/console-visuals.yml` regenerates a **subset** of these
tiles monthly — `alerts-queue`, `soc-operations`, `ai-triage-verdict` and
`threat-intel-kev` — by booting the seeded demo stack with the `visuals`
compose profile and running `readme-visuals.spec.ts`. It opens a PR; it never
pushes to main. Two honesty rules bind that path:

- Three of those four surfaces show the **seeded demo dataset** when captured
  there (threat-intel is the exception — the `visuals` profile's threat-intel
  service fetches the live CISA KEV catalogue, so those rows are real on any
  stack). Merging such a PR means updating each replaced row above to say
  what the image now shows. The rows as written describe hand captures from a
  real pipeline stack; do not leave that text under a demo-stack image.
- `entity-risk-queue` and `attack-graph` are **deliberately outside** the
  workflow's reach: they need fusion scoring real events and the ingest graph
  writer, and on the demo stack they render honest-but-empty panels that must
  never replace populated real captures. They are refreshed by hand — boot a
  full-profile stack, load sample data, and run the same
  `readme-visuals.spec.ts` with `AISOC_SCREENCAST_URL` (and the
  `AISOC_SCREENCAST_EMAIL` / `AISOC_SCREENCAST_PASSWORD` overrides) pointed
  at it, which is how the 2026-12-04 generation above was made.

Two things to do in the same commit as a refresh, because both have already
been missed once:

1. **Re-read the captions.** The v20.1.0 refresh replaced the images under
   captions written for the previous ones, leaving the technical guide
   claiming twelve alerts over a picture of five and a "step palette" over a
   picture of a playbook. A screenshot and the sentence under it are one
   claim.
2. **Run `make papers`.** `apps/web/content/papers/` embeds these files, so a
   refresh leaves every committed PDF showing the old console.
   `scripts/render_white_paper.py --check` now digests each paper's markdown
   *and the figures it embeds*, so it will tell you — it could not before, and
   that is how a published PDF kept showing a console two releases old.

## The v23.9.0 additions

Three captures were added for v23.9.0 and were taken differently from the rest,
which is recorded here rather than left for a reader to infer.

They were driven by [`apps/web/e2e/capture-model-families.mjs`](../../e2e/capture-model-families.mjs)
— Playwright at 1440x900, signed in as the administrator, against a console
built from this tree and running against the live API, Postgres, Kafka and
Ollama of a `make up` stack. The script prints the provider list and the
guidance paragraph it finds on each page, so the captions above were written
from what the page said rather than from the source.

**The console footer in all three reads `v23.8.0`**, and that is not an error:
they were taken from a stack built from this tree *before* the version-bump
commit that carries the v23.9.0 tag, so the running code is the code v23.9.0
ships while the version string had not yet moved. Said here rather than left
for a reader to spot and misread as a back-level capture.

**What is not claimed.** These three show *configuration surfaces*, not a model
answering. No Google or AWS credential exists on this machine, so no Vertex,
Gemini or Bedrock endpoint was contacted and none of these images shows one
of those providers serving a request. The LLM-provider card visible above the
form reports the pod's real state at capture time: `Local LiteLLM`, model
`aisoc-summary`, and *"No LLM call has been observed by this pod recently, so
whether the provider answers is unmeasured."* That sentence is the product
being honest, and it is in the screenshot.

No credential was saved during capture; the card read *"No tenant override
configured"* before and after.
