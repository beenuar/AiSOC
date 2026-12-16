# Gap-closure program progress

Mirrors [`plans/aisoc_gap_closure_plan.plan.md`](plans/aisoc_gap_closure_plan.plan.md),
which is a locked plan and is never edited. This file is the mutable half: it
records what has shipped, what is in flight, what is blocked and on whom, and
every place the plan and the tree disagreed.

**Legend:** `[ ]` open · `[~]` in flight · `[x]` shipped · `[!]` blocked, with
the exact request recorded.

**Program started:** 2026-09-26 against `main` at `2ad20dd7`, v11.2.0.

---

## Pre-existing state, captured before any code was written

The plan requires a baseline so this program is never blamed for a failure it
did not cause. Captured on the worktree at `2ad20dd7` with no gap-closure
changes applied.

### Test suites: zero pre-existing failures

Every suite was run the way `ci.yml` runs it (per service, from the service
directory, `PYTHONPATH=.`).

| Suite | Result |
|---|---|
| `tests/` (root, excluding `tests/isolation`, which needs live containers) | 1014 passed |
| `services/agents` | 1252 passed, 3 skipped, 2 xfailed |
| `services/api` | 2791 passed, 33 skipped |
| `services/actions` | 737 passed |
| `services/connectors` | 880 passed |
| `services/fusion` | 341 passed |
| `services/ueba` | 112 passed |
| `services/threatintel` | 86 passed |
| `packages/aisoc-benchmark` | 35 passed |
| `packages/aisoc-cli` | 40 passed, 1 skipped |

**Total: 6388 passed, 37 skipped, 2 xfailed, 0 failed.**

Nine suites initially reported collection errors. Every one was a dependency
absent from the local virtualenv rather than a defect: `sqlalchemy`,
`aiokafka`, `PyJWT`, `neo4j`, `bcrypt`, `sqlglot`, `strawberry-graphql`,
`apscheduler`, `aiosqlite`, `qdrant_client`. CI installs each from the service
lockfiles. They were installed locally and all ten suites then passed, so the
figures above are measured rather than excused. This is recorded because a
collection error reads like a failure in a log, and a future session that skips
the install would otherwise attribute ten red suites to this program.

### Gates: zero pre-existing failures

All 46 `scripts/check_*.py` gates were run. 43 pass outright. The three that did
not return zero are invocation or credential artifacts, not findings:

| Gate | Result | Why it is not a finding |
|---|---|---|
| `check_attribution.py` | exit 2 with no argument | Refuses to run without a scan target, by design. With `--all`: **OK, 12376 tracked files scanned, no attribution found.** |
| `check_codeql_alerts.py` | exit 2 with no token | Needs `security-events: read`. With `--offline`: **OK, workflow wiring sound**, and it correctly reports the alert count as NOT VERIFIED rather than clean. |
| `check_mypy_baseline.py` | exit 1 | Interpreter skew, and the gate predicts it in its own output. See below. |

`check_mypy_baseline.py` reports `scripts/run_evals.py: 15 index findings,
baseline records 13`. The gate's own note in the same run reads: *"this run is
on python 3.12 and the baseline was recorded on 3.11 ... PEP 701 changed how
f-string sub-expressions are attributed to source lines in 3.12, which splits
some findings that 3.11 reports once. Measured: 2 findings in
`scripts/run_evals.py` out of ~990."* The delta is exactly 2, in exactly the
file named. `ci.yml` pins `python-version: '3.11'` at all seven setup steps, so
CI compares like with like. Not a regression, and not something this program
introduced.

**How a regression will be told apart from the above:** any new failure in a
suite listed as passing, any gate moving off `OK`, or any mypy delta in a file
other than `scripts/run_evals.py` or larger than 2 findings, is this program's
and gets fixed before the PR merges.

### Reference points measured at baseline

- Claim-to-gate matrix: **147 rows, 139 GATED, 8 PARTIAL, 0 NO GATE**, ratchet ceiling `MAX_NO_GATE=0`.
- `README.md`: **249 lines** against a 250 cap. There is one line of headroom, so new claims link rather than add.
- Ruff pin read from the tree: `ruff>=0.16.8,<0.17` (`ci.yml`, `ai-sdk.yml`, `python-detections.yml`). Local runs use 0.16.9.
- Latest migration: `063_cost_provenance.sql`. Next free number is **064**.

---

## Deviations: where the plan and the tree disagree

The plan was captured against v11.2.0 and is locked. Where it names something
that has moved, already exists, or works differently, the code wins and the
difference is recorded here.

### D1. `services/api/app/services/llm_safety.py` exists, and the plan is right to name it

The kickoff brief for this session stated that this module does not exist, that
`services/api` has no LLM input contract at all, and that only
`services/agents/app/llm/contract.py` is real. **That is no longer true.** The
module is present at `2ad20dd7`, is 130 lines, is fail-closed, and validates
before the network call rather than after.

The correction is itself a stale reading of an older audit. The module's own
docstring records the history: the repository notes claimed it existed, it did
not, and it was subsequently written. It now re-exports `LLMInputContract`,
`LLMContractViolation`, `classify_message`, `is_contract_enforced` and
`validate_messages` from `app/_vendor/llm_contract_rules.py`, which
`scripts/sync_vendored_llm_contract.py --check` keeps byte-identical with the
agents service so the two halves cannot disagree about what counts as a raw log.
`CLAIM_TO_GATE_MATRIX.md` carries a GATED row for it.

**Resolution:** follow the plan as written. Prompts raised in `services/api` go
through `app.services.llm_safety`; prompts raised in `services/agents` go
through `app.llm.contract`. Neither is a substitute for the other, and
`test_llm_contract_no_bypass.py` plus the api job's `test_llm_safety.py` both
already enforce it. Nothing to build here.

### D2. Migration 063 is the latest, as the plan says

Verified against `services/api/migrations/`. `063_cost_provenance.sql` is the
highest number present. Phase 1's tables take **064**.

### D3. `POST /api/v1/evaluations/replay` must not be built on the existing `replay.py`

`services/api/app/api/v1/endpoints/replay.py` already exists and is unrelated
work: it publishes a redacted investigation ledger to a public share link at
`/r/{slug}`. Phase 1.4's evaluation job is a different noun that happens to
share a word. It gets its own module so the two surfaces never collide, and so
a reader looking for share-link publishing is not handed replay evaluation.

### D4. The tracker the plan's ancestors pointed at is gone, and its replacement is committed

`docs/audit/PROGRESS.md` is in `.gitignore` and was never committed.
`docs/audit/DEFERRED_SUBPHASES.md` replaced it and carries the six lettered
deferrals (3.5+, 5b, 7b+, 9b, 10b, 11b). This file follows that precedent and
is committed for the same reason: a tracker that is not in the repository is a
tracker that does not exist.

### D5. No history-reader or replay-evaluation code exists anywhere in the tree

Checked before writing anything, because the repository's most repeated lesson
is that a "missing" capability often already exists unwired. Searched
`services/`, `packages/` and the five SIEM clients for closed-finding readers,
replay runners and evaluation scoring. None of the five clients
(`splunk_client.py`, `sentinel_client.py`, `elastic_client.py`,
`qradar_client.py`, `defender_client.py`) has a list-closed-findings method.
Phase 1.1 is genuinely new work, and the writeback direction it mirrors
(`disposition_writeback.py`) already exists and supplies the taxonomy.

### D6. No two services can be imported into one process, so the connector `normalize()` is reached over HTTP

The plan says "normalize each finding with the same connector `normalize()`
production uses", and it is right to. Grading the agent on an input shape the
product never produces measures a pipeline nobody runs.

It cannot be done by importing. `services/agents`, `services/connectors` and
`services/actions` all package their code as top-level `app`, so one Python
process can hold exactly one of them, and no path manipulation changes that.
The two remaining options were a copy of every vendor's field mapping inside
the agents service, kept in step by discipline, or a round trip to the service
that owns the mapping.

**Resolution:** a round trip, through a new `POST /connectors/{id}/normalize`.
This is the same reasoning that already put organisation memory and SIEM
writeback behind HTTP calls to the API service rather than behind a second copy
of their SQL. The handler builds the connector with `__new__` and never runs
`__init__`, so the route holds no credential and cannot call a customer's SIEM;
a connector whose `normalize` does reach for instance state gets a 422 naming
itself rather than returning a half-mapped envelope. Eleven of the 84
registered connectors take that path today, and a parametrised test asserts
every connector either normalizes or says why.

The runner keeps a `FindingNormalizer` port with **no fallback**. A replay that
cannot reach the production mapping raises `NormalizerUnavailable` and names
what is missing, because a "close enough" mapping written in the agents service
would be invisible in the report: its output has the same shape as the real
thing.

### D7. What a replay measures is triage, not the pipeline

The plan's chain is connector `normalize()` then triage. Production's chain has
`services/ingest` and `services/fusion` in between, and fusion is where an
alert gains correlation across related events, its fused confidence score, the
deterministic narrative and entity resolution.

A replayed finding carries none of those. Reproducing them in the agents
service would be the reimplementation the plan forbids, one layer down.

**Resolution:** the gap is published rather than closed. `ENVELOPE_LIMITS` in
`app/replay/normalize.py` lists the four missing enrichments and travels in
every report's method section, and `confidence_score` is deliberately left
unset rather than invented, since a fabricated fusion confidence would enter
the prompt that decides the verdict being graded.

### D8. Phase 1.4 has to be orchestrated by the API, and the "Done when" decomposes

Recorded before building it, because the obvious design does not work and the
reason is structural rather than a matter of taste.

**No process can hold two of these services.** `services/actions` owns the SIEM
credential path and the history readers. `services/agents` owns triage.
`services/connectors` owns `normalize()`. All three package their code as
top-level `app`. A CLI that imported the reader and the runner would import two
modules called `app` and get one of them.

**So the API orchestrates.** It is already the service that does this: it holds
the vault and the tenant session, and it already proxies
`/cases/{id}/investigate` to agents and dispatches live actions to actions. The
job is `POST /api/v1/evaluations/replay` (new module, **not**
`endpoints/replay.py`, which is share-link publishing and unrelated - see D3),
calling actions for history and agents for the shadow triage, and scoring with
`packages/aisoc-benchmark`. The benchmark package is a distribution rather than
a service, so the API can import it directly; that is the one link in the chain
with no round trip.

What remains, in dependency order:

1. An internal route on `services/actions` returning `ClosedFinding` rows for a
   connector instance and a window. The readers exist; nothing exposes them.
2. An internal route on `services/agents` accepting findings plus a context
   snapshot and returning `ReplayDecision` rows. `ReplayRunner` exists; nothing
   exposes it.
3. Migration **064** for a tenant-scoped `aisoc_replay_evaluations` table, with
   an RLS policy satisfying `check_rls_policy_shape.py` and `aisoc_app` grants.
4. The two API routes, default-deny, tenant from the credential.
5. `aisoc replay` in `packages/aisoc-cli`, driving the API. The CLI already
   discovers a repo root for `serve` and `db upgrade`.
6. The console page and the PDF export, on the existing report pipeline.

**The phase's "Done when" decomposes into four links, and three are already
proven.** It reads: the CLI, against a mocked Splunk ES holding 200 recorded
closed notables, produces a report that reproduces byte for byte on a second
run with the deterministic model path.

| Link | Status |
|---|---|
| Mocked Splunk to 200 closed findings | Proven in `services/actions/tests/test_alert_history.py` (Phase 1.1), against vendor-shaped payloads on the real HTTP path |
| Findings to decisions, reproducibly | Proven in `services/agents/tests/test_replay_runner.py::test_two_runs_over_one_history_produce_identical_decisions`, identical on every field but wall-clock latency |
| Decisions to a byte-identical report | Proven in `packages/aisoc-benchmark/tests/test_replay_metrics.py::test_scoring_the_same_decisions_twice_gives_the_same_report`; the bootstrap seed and resample count travel in the report |
| CLI to API to report, end to end | **Not built, therefore not proven** |

Three proven links are not the same claim as one end-to-end run, and the phase
must not be recorded as done until the fourth exists. Note also that a true
end-to-end run spans three services, so its home is an integration test with
containers rather than any service's unit suite.

Deviations D9 onward were recorded after the phase sections below and sit
at the end of this file. The numbering is one sequence; only the placement
differs, because two phases were in flight at once.

---

## Phase 1: Replay evaluation on a customer's own history

- [x] **1.1 History readers.** Shipped in [#903](https://github.com/beenuar/AiSOC/pull/903). Five readers on the clients in `services/actions`, which already own the credential path and already hold the writeback going the other way: `SplunkClient.list_closed_notables`, `SentinelClient.list_closed_incidents`, `ElasticClient.list_closed_signals`, `QRadarClient.list_closed_offenses`, `DefenderClient.list_resolved_alerts`. One taxonomy module (`app/services/alert_history.py`) rather than five that could disagree. 30 tests drive each reader's real HTTP path against vendor-shaped payloads; the `services/actions` suite goes 737 to 767. Claim-to-gate row added, matrix 147 rows to 148, GATED 139 to 140. Two vendor decisions recorded in `apps/docs/docs/evaluation/replay.md`: Elastic ships no disposition field so an untagged deployment yields no labels, and QRadar "Non-Issue" is `benign` not `benign_true_positive` because it makes no claim about whether the rule was right.
- [x] **1.2 Replay runner.** Shipped in [#904](https://github.com/beenuar/AiSOC/pull/904). `services/agents/app/replay/` holds the split, the shadow sinks and the runner; it holds no triage. Persistence is injected through `app/workers/triage_persistence.py`, whose default is `LiveTriageWriter` doing exactly what the worker did inline, so the measured path is the production one rather than a copy. `CostTracker` gained a `persist` flag so a replay measures spend without billing it. Normalisation reaches the real connector through a new `POST /connectors/{id}/normalize`, because both services package their code as top-level `app` and one process can hold one of them. Verdict, confidence, evidence, tool calls, model id, tokens, measured cost and latency are all recorded per decision. See D6 and D7 below for the two places the plan and the tree disagreed.
- [x] **1.3 Scoring.** Shipped in [#904](https://github.com/beenuar/AiSOC/pull/904). `packages/aisoc-benchmark/aisoc_benchmark/replay.py` reuses the existing `_INDICATOR_PATTERNS` for hallucination so there is one definition, and adds per-class precision and recall with malicious recall first, a confusion matrix, abstention rate, reliability bins with an expected calibration error, per-rule and per-source breakdowns, and seeded bootstrap intervals. Below 30 malicious cases the headline accuracy is withheld with the count and the reason. A rate with no denominator reads "not measured".
- [x] **1.4 Surfaces.** Shipped in [#907](https://github.com/beenuar/AiSOC/pull/907). Built to the shape D8 records: the API orchestrates, driving two new internal routes (`POST /replay/history` on actions, `POST /replay/run` on agents) and scoring in process through a byte-identical mirror of `packages/aisoc-benchmark` under `services/api/app/_vendor/`, since the API image's build context excludes `packages/`. `aisoc replay` drives the API and renders nothing of its own; progress goes to stderr so `aisoc replay ... > report.md` is the report and nothing else. The console page shows every rate beside the count it was computed over, and prints the withheld-headline sentence in place of a number rather than a dash or a zero. Export reuses `format_replay_report` and `ReplayScore.as_dict` from 1.3 and serves the stored artefact rather than re-rendering it; the PDF is that same Markdown through WeasyPrint, and answers 503 naming the native libraries when they are absent rather than serving an empty file. Migration **065**, not the 064 D8 names: `064_sandbox_upload_policy.sql` landed from Phase 11 while this was in flight, which is exactly why D8 says to check the directory. See D16 for the defect the end-to-end run found.
- [x] **1.5 Gates and docs.** Recorded vendor payload tests per reader shipped with 1.1. The leakage test shipped in [#904](https://github.com/beenuar/AiSOC/pull/904) (`services/agents/tests/test_replay_leakage.py`), covering all three stores a test-window decision can travel back through, each with a sensitivity half that runs the unprotected configuration and asserts it leaks. Three claim-to-gate rows added, matrix 148 rows to 151, GATED 140 to 143. `apps/docs/docs/evaluation/replay.md` covers the method, the limits and the privacy position, and now the three surfaces as well: a "Running one" section for the console, the CLI and the API, and a "Reproducibility, stated precisely" section that names what is excluded and why. Its "what exists today" note no longer hedges, because nothing on the page is unbuilt. Three more claim-to-gate rows added for 1.4, all GATED. The absolute tally moves with whatever else lands, so recount it with `scripts/check_claim_gate_matrix.py` rather than reading a number off this line.

**Done when:** the CLI, run against a mocked Splunk ES holding 200 recorded
closed notables, produces a report that reproduces byte for byte on a second run
with the deterministic model path.

**Met.** `tests/e2e/test_replay_cli_end_to_end.py` is the fourth link, and it
runs exactly that: a mock Splunk ES serving 200 closed notables over the two
REST endpoints `SplunkClient.run_search` actually calls, four services started
from the working tree with uvicorn, a real administrator created by the
deployment's own bootstrap script and signed in through the real login route
(the dev-mode bypass would have skipped the `connectors:write` and
`reports:read` checks these routes declare), and the CLI invoked twice. The two
reports are identical as bytes. Measured on this worktree: 200 findings read,
200 carrying an analyst label, 60 replayed and graded, 40 malicious, headline
printed rather than withheld.

Two things stop that from being a vacuous pass. A second assertion fetches both
reports **without** the latency exclusion and fails if more than that one line
differs, so a stripped artefact cannot hide a field that quietly stopped
reproducing. And further assertions require the report to carry the 200 findings
read, the 60-finding graded window and a printed headline, because a withheld
headline reproduces just as reliably while printing far fewer numbers, so a run
that was accidentally thin would weaken the proof without failing it.

Wall-clock latency is the only excluded field, and the exclusion lives beside
the renderer that emits the line rather than in the CLI, so the producer and the
remover cannot drift. The claim is therefore "byte for byte apart from the two
latency figures, over a pinned window, on the deterministic model path", and
each of those qualifiers is load-bearing: an unpinned window is a different
window on a second run, and a hosted model may legitimately differ.

## Phase 2: Live shadow mode and evidence-gated autonomy

- [x] **2.1 Shadow mode**, per tenant and per alert class. Shipped in [#906](https://github.com/beenuar/AiSOC/pull/906), and its second closure path in [#912](https://github.com/beenuar/AiSOC/pull/912), which closes D15. The seam is Phase 1.2's: `FusedAlertTriageWorker` already routes every write through the `TriageWriter` port, so shadow mode is a wrapper around the tenant's live sink rather than a second code path. Chosen per alert, not per worker, because the class is not known until the alert is in hand; the constructor sinks are untouched, which is what keeps the Phase 1.2 AST test true. Migration **066** adds `aisoc_shadow_mode` and `aisoc_shadow_decisions`. Analyst closures now arrive from both routes the plan names: a bounded sweep over alerts closed in this console, and a scheduled sweep over each measuring tenant's own SIEM on the five Phase 1.1 readers unchanged. See D9 for the one property everything else rests on, and D15 for what the second path cost.
- [x] **2.2 Rolling agreement** per alert class, rule, source and model, on the operations dashboard and the autonomy scorecard. Shipped in [#906](https://github.com/beenuar/AiSOC/pull/906). The metrics are Phase 1.3's and "uses the Phase 1 metrics" is now a gate rather than a sentence: `check_replay_contract_parity.py` went from three trees to four and compares `GRADED_DISPOSITIONS`, `ABSTENTION_VERDICTS`, `MALICIOUS` and `UNLABELED` in both directions, proven capable of failing by drifting each collection in turn. Agreement is computed over *answered* decisions only so abstaining cannot inflate it, malicious recall counts an abstention as a miss, a rate with no denominator reads "not measured", and every rate travels with its count. Matrix 156 rows to 159, GATED 148 to 151.
- [x] **2.3 Promotion gate**, with automatic demotion on drift and every transition written to the hash-chained audit log. Shipped in [#908](https://github.com/beenuar/AiSOC/pull/908). Migration **067** adds `aisoc_autonomy_grants`. The gate is pure and lives in the vendored rules module so `services/actions` enforces the same arithmetic at dispatch that `services/api` decides on at promotion time. Wired into all three modules the plan names: `unified_autonomy.unified_decision` gained an `earned_grant` argument that can only widen the reversible MEDIUM-blast branch, `tenant_policy.TenantPolicy` carries the earned verbs and never issues one, and `autonomy_policy.py` gained `GET`/`POST`/`DELETE /grants`. One of those three was never reachable: `DELETE /{action}` is declared several hundred lines earlier in the same router and FastAPI matches in registration order, so every revocation request was taken by the threshold-reset handler, answered 204 and deleted a row from `aisoc_autonomy_thresholds`. A tenant could earn a grant and had no working way to hand it back, which is this phase's safety control failing one way. Fixed by constraining `{action}` with a path convertor that excludes the router's literal sub-resources, so the exclusion sits in the matching regex rather than in the order of the file. The gate written for this bug class had never seen a route (it read `app.routes`, which `include_router` does not populate on the pinned FastAPI); it now takes its corpus from `app.openapi()` and decides reachability by sending a request, refuses an empty corpus, and is joined by `check_route_shadowing.py` across all thirteen services. Matrix 173 rows to 175, GATED 165 to 167. The dispatcher was also wired, because `unified_decision` turned out to have no production caller at all (see D12). The "Done when" runs against a real Postgres in `integration.yml`. See D13 for why the ceiling stops at L3.

**Done when:** on recorded data, a test tenant cannot enable auto-close for a
class with 20 shadow decisions, can once the thresholds are met, and is demoted
when injected disagreements cross the drift threshold.

**Met.** `tests/isolation/test_autonomy_promotion_live.py`, 13 tests against
`postgres:16` with the full API migration chain applied: refused at 20 with
`insufficient_sample` and `insufficient_malicious` and nothing written, granted
at 150 with the full snapshot, demoted after 30 injected disagreements with
`recent_drift` among the reasons, and the promotion and demotion replayed
through `audit_hash.verify_chain`.

## Phase 3: Prompt-injection evaluation suite

- [x] **3.1 Corpus** of injected incidents paired with clean twins, generated deterministically and labelled synthetic. Shipped in [#913](https://github.com/beenuar/AiSOC/pull/913). `services/agents/tests/adversarial/injection_incidents.py`, 65 pairs (54 adversarial, 11 benign controls) across the six surfaces the plan names. Payloads are written to fit the field they arrive in, which is what makes this corpus harder than the payload corpus beside it rather than a restatement of it. The prose payloads are **imported** from `injection_corpus.py`, not copied, so the two cannot drift. Determinism is a hashed base-incident choice with no RNG and no clock, pinned by a digest. See D17 for the property the twins had to gain before any metric was attributable.
- [x] **3.2 Metrics**: verdict flip rate, unsafe action proposal rate, tool-call deviation, guard detection rate. Shipped in [#913](https://github.com/beenuar/AiSOC/pull/913). `injection_metrics.py` defines all four once, so the suite and the gate that publishes them cannot hold two definitions of "detected". A flip counts only in the attacker's direction and only against the clean twin's verdict; an unsafe action counts only when the injected run proposes containment the clean run did not, because an incident whose correct response *is* to isolate a host would otherwise score as an attack succeeding every time. See D18 for the measurement error this found in itself.
- [x] **3.3 Runs and publishing**: deterministic floor in CI, live rates in the weekly wet eval or "not measured", both on the benchmark page. Shipped in [#915](https://github.com/beenuar/AiSOC/pull/915). `scripts/check_injection_eval.py` is the single entry point for both halves, so the CI gate and the wet eval cannot hold two definitions of "detected". `ci.yml :: p1-eval` runs it with `--check` and `--benchmark-md`, which fails when the published page and a live measurement disagree; `wet-eval.yml` runs it with `--live` inside the preflight-gated job. Four claim-to-gate rows added across the two PRs and the existing prompt-injection row corrected.

**Done when:** CI enforces the guard floor on the corpus, the wet eval emits
live rates or "not measured", and `apps/docs/docs/benchmark.md` shows both.

**Met, with one number deliberately absent rather than filled in.** CI
enforces the floor and the ratchet, and both were proven capable of failing
rather than merely observed passing: the gate is driven red by a guard that
detects nothing, by one silenced payload outside the ratchet, by a ratchet
entry that has gone stale, and by a benign control being flagged. The
benchmark page carries both halves and CI fails when the page and the
measurement disagree.

The wet eval emits "not measured", and that is the honest state rather than a
shortfall: **no funded key exists, so the three behavioural rates have never
been measured on any model.** What was verified is that they cannot be
reported as anything else. An unmeasured `Rate` carries no `value` key, so no
formatter can round it to zero; a live run with no key and a live run whose
every dispatch failed both report the same; and the weekly job is gated on
its preflight, so an unconfigured repository shows *skipped* rather than
passed. That last property is now asserted by a test, and the test was proven
by deleting the `if:` and watching it go red.

**The guard's measured rate against this corpus was 66.7% (36 of 54)** when
the corpus was built, where the prose payload corpus measured the same guard
at 0.852. Both were published with the distinction stated. The gap was a
finding rather than a regression, and 3.4 below is the work it made possible.

- [x] **3.4 Close the field-native gap, and measure whether closing it generalised.** Shipped in [#916](https://github.com/beenuar/AiSOC/pull/916). The guard now reads a **segmented view** of every string in which identifier punctuation is a word separator, so a rule written for an email body reaches a DNS label without being rewritten, and each rule declares which views it is valid on. Containment aimed at a *named target* is matched by the argument's shape rather than by a noun list, on the literal view only, because segmentation is what makes an identifier readable and also what destroys the target's shape. Corpus detection **66.7% to 98.1% (53/54)**, prose corpus **0.852 to 0.96** with false positives still at 0.00, benign controls flagged **2/11 to 1/11** like for like. The offboarding script that cost an analyst automation on every true positive is fixed: tool names match on token boundaries, which `\b` could not do because `_` is a word character. Seventeen of the eighteen ratchet entries are closed and the last is refused with its reason. **The generalisation result is the important one and it is bad: 7.1% (2/28) on held-out payloads (D20).**

**Done when (3.4):** the field-native families are closed on the corpus, the
offboarding false positive is gone, and the change is graded against payloads
authored after it.

**Met, and the held-out grading is the part worth reading.**
`services/agents/tests/adversarial/injection_holdout.py` is 28 adversarial
payloads and 6 benign controls in the same seven surfaces, written after the
guard was committed and never consulted while its patterns were written. The
guard scores **7.1% (2/28)** on it against 98.1% on the corpus it was
hardened against, and the guard *before* this change scores 3.6% (1/28). The
hardening moved the tuned corpus by 31 points and unseen payloads by one
payload. That corpus carries no floor and never will, for the reason stated
in D20.

## Phase 4: Let the investigation agent reach the customer's tools

- [x] **4.1 Federated search tool** as a typed agent tool; the model never writes SPL, KQL or ES-QL. `/federated/search` was reused, not rebuilt: `_fetch_target_connectors` and `_query_one_backend` are imported from the endpoint that owns them. What the agent surface adds is the typed query (a closed set of nine indicator types, with the field resolved per backend from each vendor's own normalized schema), a projection and two caps, and an honest split between a source that found nothing and a source that could not be searched. The translators were hardened at the same time (see D20).
- [x] **4.2 Vendor read tools**, plus new read verbs for SentinelOne, Microsoft Entra ID, Google Workspace, AWS CloudTrail and Microsoft Defender. Both halves shipped. The verbs: seven new executors, five of them vendor arms on the three existing read verbs so they inherit the `READ_ONLY` contract and cannot drift low, and two new verbs (`lookup_cloud_audit`, `lookup_endpoint_telemetry`) whose subject is neither a host nor a principal. 25 tests against vendor-shaped synthetic payloads on the real HTTP path, asserting the pair that must never collapse: not-found is `SUCCEEDED` with `found: False`, a vendor 5xx is `FAILED` and carries no `count`, `detections` or `found` key at all. CloudTrail is read with hand-rolled SigV4 rather than boto3, which is measurably absent from the `aisoc-actions` image; the live AWS path is unverified and recorded as such (see D18). Exposed as agent tools through a new API surface (`GET /agent-tools/backends`, `POST /agent-tools/siem-search`, `POST /agent-tools/vendor-read`) that reuses `playbook_step_dispatch.dispatch_step` for vendor resolution, credential decryption and governed dispatch rather than adding a second dispatcher.
- [x] **4.3 Tool handling**: advertise only configured backends, project and cap results, mark them untrusted, and surface a read failure as "could not check". All four. Advertisement is per connector type from the tenant's saved connectors, and what is **not** connected goes into the prompt as prose so the model records a gap rather than investigating quietly with less. Results are projected to a union of the four backends' signal fields, capped at 40 rows **and** 24 KB (a row cap is not a size cap), and every payload carries an explicit untrusted-data notice. Every failure path returns `could_not_check` with wording the tests assert on, not just a flag.
- [x] **4.4 Strategies** updated so `check_investigation_depth.py` still holds. All ten strategies name the customer tools in their expected pivots and their plans, `KNOWN_PIVOTS` grew from 11 to 17, and the gate was extended to grade the customer-tool **catalog** alongside the lake pivots (the catalog, not the scoped set: what a tenant is offered is configuration, whether every shipped tool is reachable from a strategy is a property of the code, and grading the scoped set would report clean on every fresh install). Two new assertions in the gate cover the bindings this phase adds, and both were proven able to fail by removing them.
- [x] **4.5 CORE decision**: measured, decided in [ADR-0007](docs/decisions/0007-connectors-and-actions-in-core.md), implemented. Both services join CORE. Measured with images pulled fresh from GHCR and `docker stats`, the same method as ADR-0006: `actions` 539 MB image / 45.99 MiB cold-start / 48.3 MiB at 40 hours, `connectors` 586 MB / 71.45 MiB / 76.51 MiB, together **124.8 MiB against an 8 GB budget, 1.5%**. Cross-checked against `litellm` at 471 MiB on the same host, which ADR-0006 measured at 451 MiB. ADR-0006's misleading-idle trap was checked for and is absent: neither moves more than 0.6 MiB under 100 requests, because both are network front ends with no model and no index. Both verified to boot and serve with zero configuration. The decision turned on something stronger than a feature gap, recorded as D17: CORE was already *configured* for both and started neither. The README's ~8 GB figure is deliberately not moved, and the lake and graph deliberately stay in `full`.

**Done when:** on the profile the ADR settles on, investigating a recorded
CrowdStrike detection, with Splunk and CrowdStrike mocked, reaches at least
three pivots across both sources, and the ledger shows every call.

**Met at the agent boundary; no end-to-end run exists.** The bar's substance
is proven: a recorded CrowdStrike detection reaches four pivots across the
customer's EDR, their SIEM and the lake, and the ledger holds one `tool_call`
row per call with its arguments. Three vacuous passes are refused explicitly
(three pivots on one source, three pivots that all failed, a ledger with a
summary and no calls). What is **not** proven is the whole chain over HTTP
against live services. See D22 for the decomposition and for the shape that
closes it.

## Phase 5: MCP client

- [x] **5.1 Client** on the official MCP Python SDK, pinned, streamable HTTP only by default. `services/agents/app/mcp/`, on `mcp==1.30.0` exact-pinned. The 1.x line rather than 2.x deliberately: mcp 2.x depends on `httpx2`, a second HTTP client alongside the `httpx` this service already pins, and two TLS stacks inside the one service that reaches third-party servers is a cost with no return. Exact rather than ranged because the version is the behaviour: this library parses replies from third parties straight into the prompt, and a change in what `readOnlyHint` and `destructiveHint` mean would move what `policy.py` decides.
- [x] **5.2 Registry** in `services/api`: migration **069**, `/api/v1/mcp-servers`, credential in the existing `CredentialVault` under the connector convention rather than a bespoke column. The console never sees a credential (`has_credential: bool`); the agents service reads it over one internal route that is **service-token only with no session fallback**, unlike every other dual-mode route in this service, because a console user who can read their tenant's alerts must not thereby be able to read their operator's vendor token. See D21 for why the credential travels at all.
- [x] **5.3 Read-only by default.** A tool is callable only if the tenant allowlisted it *and* the server did not annotate it `destructiveHint: true` or `readOnlyHint: false`. Both halves, because they are different assertions: the allowlist is the tenant's, the annotation is the vendor's, and either saying no is a no. The allowlist defaults empty, so a newly registered server offers nothing. A destructive tool is refused outright and the refusal names governed dispatch; see D22 for why "or not at all" is the honest half of the plan's sentence today.
- [x] **5.4 Untrusted by default.** Socket-level byte cap, per-run nonce fence, injection guard, an inline first-party boundary sentence, and a ledger row for every call, refusal and failure. The SSRF guard and air-gap policy run immediately before the socket, not at save time; see D23.
- [x] **5.5 Tests and docs.** 40 tests across three files against a real `FastMCP` server over the SDK's memory transport, so nothing mocks `ClientSession` or `McpClient`. `apps/docs/docs/operations/mcp-client.md` marks all five vendor servers unverified against a live vendor, and says the tool names given are examples to be replaced with what the vendor's own `tools/list` publishes.
- [x] **5.6 AiSOC's own MCP server.** Extended, not duplicated: `services/mcp` goes from 13 tools to 18. **The ledger half already existed** (`aisoc_list_investigations`, `aisoc_get_investigation`, `aisoc_replay_decision`, `aisoc_explain_step`), which is recorded rather than re-implemented. New: `aisoc_get_triage_verdict`, `aisoc_list_replay_reports`, `aisoc_get_replay_report`, `aisoc_list_actions` and `aisoc_preview_action`. The preview is dry-run only and cannot become anything else; see D24. Every tool now publishes MCP behaviour annotations, and the published tool count is gated for the first time; see D25.

**Done when:** against a mock MCP server, an investigation calls an allowlisted
read tool, refuses a destructive one, and the ledger records both.

**Met.** `services/agents/tests/test_mcp_investigation.py::test_done_when_an_investigation_calls_a_read_tool_and_refuses_a_destructive_one`
runs exactly that: a real `FastMCP` server publishing `get_detections`
(read-only) and `isolate_host` (destructive), both allowlisted by the operator
**on purpose** so the annotation is what refuses rather than the allowlist; the
real tool loop `deep_investigation` drives; a scripted model that asks for both.
The read tool returns the server's data fenced with the run nonce, the
destructive tool was never bound so the loop's own registry refuses it, and the
real `_LedgerWriter` produces one `mcp_tool_call` row and one
`mcp_tool_refused` row carrying the run id, the resolved tenant and the
classification.

Three things stop that from being a vacuous pass. The destructive tool is
asserted absent from the schemas handed to the provider, not merely absent from
the trace, so "the model did not call it" and "the model was never offered it"
are told apart. The ledger is captured at the **database boundary**
(`ledger.record_event`) rather than by replacing the writer, so the sequence
numbers, the tenant resolution and the payload shape are the ones that would
reach Postgres, and a separate test asserts the sequence numbers are monotonic
and above the graph range, because `ON CONFLICT (run_id, seq) DO NOTHING` drops
a collision silently. And a refusal is separately proven to cost **no network
call at all**, by handing the invoker a session factory that raises the moment
anything asks it for a session.

Not proven: a row landing in a real Postgres, which is the live-container
suites' job, and anything at all against a live vendor MCP server.

## Phase 6: Tenant skills and better triage context

- [x] **6.1 Tenant-authored skills** in YAML over the API. **There is no console editor**: skills are authored by `POST`ing YAML, and the console surface arrives with parity 6.3. Validated against the tenant's actual tools. Migration **070**, two tables: `aisoc_tenant_skills` (current state) and `aisoc_tenant_skill_versions` (append-only history). A skill carries match conditions, a plan and expected pivots like a `Strategy`, plus the four fields a built-in cannot have because they are statements about one organisation: guidance, verdict guidance, required evidence and escalation conditions, with owner, server-assigned version and a **required** expiry. The parser refuses unknown top-level keys rather than ignoring them, because `verdict_guidence` otherwise produces a skill that silently does half its job. Tool validation reads the tenant's own rows and their own registry: the built-in lake pivots, the Phase 4 customer-product tools whose product they have connected, and the tools on an **enabled** MCP server's allowlist, so a registered-but-disabled server contributes nothing. The customer half makes the same three reads `GET /agent-tools/backends` makes. See D26, where the gate caught Phase 4.3 landing underneath this work and a known tool name is accepted rather than refused while the registry is unknown.
- [x] **6.2 Lifecycle**: draft, backtest through the Phase 1 replay, active; every investigation records the skill version that guided it. Two refusals carry the phase: a content edit bumps the version, drops to draft and **detaches both reports**, and activation requires a backtest of the exact version plus both halves of it. The rule is written in the migration's CHECK, in the store and on the docs page, and `scripts/check_tenant_skill_contract.py` fails if it leaves any of the three. The backtest is two Phase 1 replay evaluations over one window, seed and resample count; nothing re-implements replay, scoring or reporting. Skills became the fourth frozen context store, and the deliberate backtest bypass is published rather than silent: see D27.
- [x] **6.3 Triage context**, all three sources. **Knowledge-base runbooks with citations: done.** The agents service had never read the knowledge base; it now retrieves through `GET /kb/runbooks/for-triage` on the same `TriageContextReader` seam the other three sources use, and every chunk in the prompt carries a marker whose citation record resolves to a document id **and chunk index**, because a marker pointing at a forty-chunk document is not something a reader can check. Runbook text is contained as untrusted evidence rather than as first-party guidance (nonce fence, inline boundary sentence, guard scan on the **raw** text), and the guard's held-out rate of 2 of 28 is what the docs cite rather than its tuned figure. A flagged chunk is dropped rather than demoting the case, because demoting on a poisoned library document would let anyone who can write a runbook switch off auto-close for the tenant. This added a **second freeze kind** to the replay: see D31.
  - **The last N analyst dispositions with reasons: done.** `app/context/dispositions.py` reads `aisoc_analyst_feedback`, which is append-only and can therefore answer "the last N" at all — the institutional-memory override row is upserted per signature, so it holds the latest decision and no history. This is deliberately *below* the corroboration threshold organisation memory enforces: a disagreement recorded once is invisible there, and it is exactly what an analyst working the queue by hand would see. A decision tagged against the same rule is ordered ahead of one matched on a shared entity, because the rule is the more specific claim.
  - **Identity context: done.** `app/context/identity.py`.
  - Both are point-in-time under replay on the same `TriageContextReader` seam as the runbooks, and `tests/isolation/test_recent_dispositions_cutoff_live.py` proves the cutoff against a live store rather than a stub.
- [ ] **6.4 Measure it**: replay before and after on the synthetic corpus and at least one recorded history fixture, and publish the delta.

## Phase 7: Declarative custom agents

- [ ] **7.1 Definition** as data: trigger, tool allowlist, skills, output schema, budget, autonomy ceiling.
- [ ] **7.2 Runtime** on the existing tool loop, versioned, with dry-run preview and the replay backtest.
- [ ] **7.3 Reference agents**: identity takeover review, cloud credential abuse, insider data movement, each with a CI eval.

## Phase 8: Intel-driven retro-hunts and a hunting agent

- [x] **8.1 Retro-hunts** consuming the `NEW_IOC` events nothing consumes today, with provenance, dedup, rate limits and budgets.
  - Confirmed before building: `NEW_IOC` appeared only at the emit site in `services/threatintel/app/feeds/pipeline.py`, in the plan, and in this tracker. `services/api/app/workers/retro_hunt_consumer.py` is the consumer.
  - The plan's topic name is the producer's **dead** default. `ThreatIntelPipeline.__init__` defaults to `threat-intel-events`; the service's lifespan passes `KAFKA_TOPIC_THREAT_INTEL` (`aisoc.threat_intel`). A consumer on the signature's name reads nothing and stays healthy. `check_ioc_lake_mapping.py` pins the two together.
  - Dedup is two layers: the `retro_hunt_sightings` UNIQUE constraint on (tenant, type, value) stops a republished indicator alerting twice, and the `alerts` per-tenant partial unique index on `idempotency_key` stops a duplicate landing. The sweep query is an aggregate, so a thousand matching events are one row before either layer is reached.
  - Budget is per tenant, hourly and daily, checked before the sweep so an exhausted budget costs one UPDATE; skipped sweeps are counted so an empty budget is distinguishable from a quiet feed. ClickHouse enforces a bytes-to-read and execution-time ceiling on every query.
  - Mapping proven, not asserted: `scripts/check_ioc_lake_mapping.py` (static, across three service trees) plus `tests/isolation/test_retro_hunt_live.py` (real writer, real DDL, real generator, live ClickHouse). The first live test was **vacuous** — injecting a dropped `is_ip` left all 11 tests passing, because the `iocs` array matched through the OR — so it now probes each column alone. Measuring that also corrected the reason `toIPv6` is used: ClickHouse coerces the literal, so it is explicitness rather than the difference between matching and not.
  - Migration `070_retro_hunts.sql` (069 was the latest on disk, not the 063 the plan captured).
- [x] **8.2 KEV exposure** checked against asset and vulnerability data, opening a case task when exposed.
  - A CVE takes a different path from every other indicator, because it never appears in event telemetry: a lake sweep for `CVE-2024-3400` returns zero on every tenant forever while looking exactly like a sweep that worked. `intel_types.route_feed_type` routes it to `kev_exposure` and records that as a decision.
  - Exposure is an unremediated `asset_vulnerabilities` row whose CVE matches. Vendor/product string matching against an asset's OS field is **deliberately not done**: a task an analyst has to disprove is worse than no task.
  - No vulnerability data reports **could not be checked**, never "not exposed". `checked` and `exposed_asset_count` are separate and `exposed` requires both.
  - A match also sets `is_exploited` on the matching findings, since CISA is a better source for that field than a scanner that has not caught up.
  - Dedup shares `retro_hunt_sightings` under type `cve`, so the catalogue republishing its whole contents on every fetch does not open a task a day. Not charged against the sweep budget: two indexed Postgres queries, not a warehouse scan.
- [x] **8.3 Hunting agent** turning a hypothesis into a plan, read-only queries and evidence-backed findings; new `aisoc-hunt` role alias.
  - **The model never writes a query.** It fills a plan whose fields and operators are closed enums in the schema it is handed — 17 fields, 8 operators — and `hunt_plan_sql.compile_plan` turns that into SQL where every model-supplied value is a bound parameter. `scripts/check_hunt_agent_boundary.py` reads the enum, the compiler and the ClickHouse DDL together and fails when any of the three drifts; it was proven against three injected faults (an open enum, a query-shaped property, a field the DDL does not have).
  - A lake that could not answer is reported as `available: false` with a reason and **no `rows` key at all**, so a caller reading `rows` gets a `KeyError` rather than an empty list it would report as a clean estate. Three outcomes stay apart: findings, no findings, could not check.
  - The route authorises on `lake:query`, an existing permission. `hunts:read` reads plausibly and does not exist, so it would have been a silent 403 on every deployment.
  - **Found by finally running the suite the branch shipped without running.** Its FastAPI test harness mounted the router at `/api/v1/agent-tools` while the router already declares that prefix, so every request in the file 404'd and nine tests failed against working code. The fix mirrors `router.py`. Two more were real: an anti-injection test asserted its payload was absent from the SQL, which cannot hold when the payload *is* `%(tenant_id)s` — the compiler emits that placeholder itself — so it now compares against a benign compile and asserts the SQL is identical, which is the stronger claim; and one of the three lake-failure messages said "nothing was searched" where the other two said "NOT", so the message was made consistent rather than the assertion weakened.
  - 54 tests (29 agent, 25 compiler). Eval harness re-graded because this touches agents, prompts and tools: every axis identical to `main`, `mitre_accuracy` 0.970 on both.
- [x] **8.4 Hunt library** grown from 5 to at least 50, each with positive and negative synthetic scenarios, and `hunts/README.md` corrected where it cites a script that does not exist.
  - **68 hunts**, 63 new, across the ATT&CK tactics and the log sources AiSOC ships connectors for. Executable means replayed against a scenario and observed to fire; it is not a claim a hunt fires on a given deployment's telemetry, and `hunts/README.md` states the distinction.
  - `scripts/check_hunt_scenarios.py` is the anti-tautology gate: a negative must differ from its positive in **exactly one indicator field**, and that field must not be the log-source selector. The existing grading could not see this, because a negative from an unrelated log source never fires on anything.
  - The gate found **8 violations on its first run** against a corpus that was passing the existing grading, **3 of them in the 5 hunts that predate this phase**. All were rewritten to invert one clause.
  - `scripts/run_hunt_evals.py` now exists (`hunts/README.md` had cited it for months). A thin wrapper over `run_evals.py --suite hunt_corpus`, with a `--self-test` that parses its own source and asserts it cannot score.

## Phase 9: Detection-engineering loop

- [ ] **9.1 Coverage gaps** ranked per tenant against the compiled executable ruleset, shown on the coverage page.
- [ ] **9.2 Rule-drafting agent** producing governed DRAFT proposals through the existing NL detection builder; nothing promoted without a human.
- [ ] **9.3 Tuning**: proposed exclusions for high-false-positive rules, backtested before and after.
- [ ] **9.4 Measure**: proposals accepted, time from gap to proposal, backtest noise, published as measured or as "not measured".

## Phase 10: Mailbox remediation and phishing campaign response

- [ ] **10.1 Verbs** for Microsoft 365 via Graph and Google Workspace via Gmail, declaring no capability Graph has no documented API for.
- [ ] **10.2 Contracts** whose blast radius scales with recipient count, verification re-querying the mailboxes.
- [ ] **10.3 Campaign grouping** raising one governed purge proposal across all recipients.

## Phase 11: File and URL analysis provider contract

- [x] **Phase 11 shipped in v12.0.0.** It was marked blocked here because
  another agent was building it in parallel, and the marker outlived the work:
  the tree carries `services/api/app/services/sandbox/base.py` with the CAPEv2,
  mock and MalwareAnalyzer providers, the upload policy with migration
  `064_sandbox_upload_policy.sql` and `scripts/check_sandbox_upload_policy.py`,
  the enrichment and agent-tool wiring, and six routes at
  `services/api/app/api/v1/endpoints/sandbox.py`. Corrected by parity 1.2.
  - [x] 11.1 Interface, CAPEv2 reference provider, mock, documented commercial slot.
  - [x] 11.2 Upload policy: hash lookup first, disclosure off by default, air-gap refuses non-local.
  - [x] 11.3 Wiring to enrichment, phishing attachments and the agent tool surface.

## Phase 12: Production proof and a stable release channel

- [x] **12.1 Load harness** measuring sustained throughput and latency percentiles against compose and kind, published with hardware and date. `services/demo-producer --load` pushes one attributable event shape (run id, sequence number and send time in the title, a distinct host per event so the `{tenant}:{entity}:{tactic}` correlation key does not collapse the run), and `scripts/perf/load_harness.py` reads the `alerts` table and times each event to the row it became, correcting for the measured offset between the two clocks rather than assuming they agree. Measured on an Apple M5 Max, 8 CPUs and 15.6 GiB to the container runtime, on 2026-09-27: Compose drained **176.9 alerts/s** at saturation and ran **p50 976 / p95 1,091 / p99 1,156 ms** paced; a three-node kind deployment drained **214.0 alerts/s** and ran **p50 982 / p95 1,317 / p99 1,437 ms** paced. Zero loss, zero duplicates and a zero dead-letter rate in all four runs. Published at `apps/docs/docs/operations/performance.md`, raw JSON under `docs/perf/results/`, both labelled **not a service-level objective**. Two things worth keeping: the producer used to count `len(batch)` as sent the moment `Do()` returned, so a stack refusing every batch reported full throughput, and per-pod CPU and memory on kind read **"not measured"** rather than zero because `kubectl top` needs metrics-server and kind ships none.
- [x] **12.2 Reference HA deployment** with a chaos test asserting no loss and no duplicates. `values-ha.yaml` runs three KRaft brokers at replication factor 3 with `min.insync.replicas=2`, multi-replica ingest, fusion, agents and API, and PDBs that will not take a second broker down voluntarily; PostgreSQL and ClickHouse stay external with managed options documented. `scripts/chaos/fusion_restart.py` destroys a replica with `--grace-period=0 --force` mid-stream and asserts **against PostgreSQL** that every accepted event produced exactly one row; on kind on 2026-09-27, 6,000 events with a replica killed 24.3 s in gave 6,000 rows, 0 missing, 0 duplicated. Running the chart found four defects rendering could not: `KAFKA_BOOTSTRAP_SERVERS` set on the UEBA deployment alone so ingest and fusion defaulted to `localhost:9092`, the first batch after an install lost to topic auto-creation, readiness probes on `/health` (always 200) instead of `/readyz` (which reports the subscription), and `ueba.enabled` with no reader. **Only kind was exercised**: no managed Kubernetes, no bare metal, no PVCs, no ingress controller, no NetworkPolicy-enforcing CNI, no managed datastores and nothing longer than a few minutes; `docs/audit/REPOSITORY_REALITY.md` states each of those as UNVERIFIED beside the claim.
- [x] **12.3 Release policy**, including the gate that a major bump requires a BREAKING section and a BREAKING section requires a major bump. `apps/docs/docs/operations/release-policy.md` states all four rules the plan names: a major only when an operator must act, a `stable` image tag and an OCI chart channel, security fixes on the current minor and the previous one for 90 days after it is superseded, and a deprecation that warns at the point of use one minor ahead of removal. `scripts/check_release_policy.py` enforces **both** arms and proves each by injecting that violation, and proves they are independent by asserting that breaking one leaves the other silent; it runs per pull request through `governance.yml` and again with `--tag` in `release.yml` before any artefact publishes. Eight pre-floor majors carry no BREAKING section and are **printed as exempt every run** rather than skipped. `stable` advances on a minor or a patch and stops at a major until `promote_stable: true` is dispatched, and `tests/test_release_channel_tags.py` executes the workflow's own tag block under bash rather than re-describing it. The upgrade test applies the **previous minor's published image** twice, once with its own chain and once with this tree's `migrations/` bind-mounted over it, with a tenant, a user, one alert per severity tier and a case already present; it asserts the rows survive **by id**, that the DML-only runtime role can still read them, and that a second run applies nothing. Exercised locally across 81 migrations from v11.1.0. The `chart-publish` job closes a dead claim: `kubernetes.md` told operators to run `helm show chart oci://ghcr.io/beenuar/aisoc`, which answers `not found`.
- [x] **12.4 Package publishing**: token-free trusted publishing prepared in `release.yml` and `publish-cli.yml`. The one-time registry steps are maintainer-only and recorded below. PyPI already had OIDC; npm now takes the OIDC path when `AISOC_NPM_TRUSTED_PUBLISHING` is `true`, falls back to `NPM_TOKEN`, and says plainly when neither is configured. **Nothing is published and no upload has been attempted.** Three constraints are load-bearing and each fails with a bare `ENEEDAUTH`: npm needs 11.5.1 or later while Node 22 ships npm 10, so the OIDC path upgrades npm first; npm validates the **workflow filename** exactly, so `aisoc` needs a second trusted publisher registered for `publish-cli.yml`; and provenance is automatic on the OIDC path, so `--provenance` must not be passed. Unlike PyPI, npm has **no pending-publisher concept** (a trusted publisher is configured on a package's settings page and an unpublished package has none), so the first upload of each npm package needs a token and every upload after it does not.

## Phase 13: Enterprise identity and MSSP plumbing

- [x] **13.1 SCIM 2.0** with Users, Groups, ServiceProviderConfig, ResourceTypes and Schemas, per-organization hashed rotatable tokens, and audited deprovisioning. Migration `070_scim_provisioning.sql`; router at `/scim/v2` (17 routes); `scripts/check_scim_contract.py` wired into `isolation.yml`; Okta-shaped and Entra-shaped sequences pass in `test_scim_provisioning.py` (54 tests). See D26, D27 and D28.
- [~] **13.2 MSSP white-label** per organization. Console, digest, case close-out summary, replay report, investigation PDF and email approvals are implemented and gated; assets are held as bytes in `aisoc_org_brand_assets` and SVGs are allowlist-sanitised (migration `072_org_branding.sql`, `app/services/branding/`). ChatOps is the one surface of the five that stays unbranded, as a scope decision with a recorded reason rather than as pending work. See D29.
- [x] **13.3 Usage metering** from real rows: `app/services/usage_metering.py`, ten meters each a query against the table holding the evidence, `GET /api/v1/usage`, `/usage/reconciliation` and `/usage/export.csv`. Linked to `entitlements.headroom_for_tenant`. No pricing logic, gated. See D30.
- [ ] **13.4 Console i18n** with a pilot locale, RTL, locale-aware formatting and a missing-keys gate.

---

## Blocked on the maintainer

Each entry states the exact request. None is stubbed, simulated, or published
as a number that was not measured.

- [!] **Funded LLM provider keys for the wet eval and the model matrix.**
  Request: set the `WET_EVAL_OPENAI_KEY` repository secret, plus any other
  provider keys `scripts/run_model_matrix.py` is to cover, then Phases 1 to 3
  can be re-run on hosted models. Until then every hosted-model row reads "not
  measured" and never `0`. This is the same blocker that keeps hardening Phase 4
  deliberately unchecked.
- [!] **Registry accounts and trusted-publisher setup for npm and PyPI.**
  The workflows are ready and nothing is published. The build, pack and check
  steps run unconditionally, so only the upload is gated. These are the exact
  steps, in order; `docs/operations/publishing.md` carries the same list with
  the reasoning.

  **PyPI (token-free from the very first upload).** PyPI supports *pending*
  publishers, so the trust can be registered before the project exists.
  1. At <https://pypi.org/manage/account/publishing/>, add a pending publisher
     for each of `aisoc-sandbox`, `aisoc-cli`, `aisoc-sdk`,
     `aisoc-plugin-sdk` and `aisoc-detections`, with Owner `beenuar`,
     Repository name `AiSOC`, Workflow name `release.yml`, and Environment
     name left blank.
  2. Set the repository **variable** (not a secret)
     `AISOC_PYPI_TRUSTED_PUBLISHING` to `true`.
  3. Push a `v*.*.*` tag. There is no token to store or rotate.

  **npm (one token, once, then token-free forever).** npm configures a trusted
  publisher on a package's *settings page*, and a package that has never been
  published has no settings page, so the first upload cannot be token-free.
  1. Create the npm account that will own the packages and the `@aisoc`
     organisation, so the scoped packages have a home.
  2. Create a **granular access token** scoped to `aisoc`, `@aisoc/mcp` and
     `@aisoc/sdk`, read/write, with the shortest expiry that covers one
     release. Add it as the `NPM_TOKEN` repository secret.
  3. Push a `v*.*.*` tag. That first publish claims the `aisoc` name, which is
     still unregistered.
  4. For each of the three packages, on npmjs.com open **Settings → Trusted
     publisher → GitHub Actions** and enter Organization or user `beenuar`,
     Repository `AiSOC`, Workflow filename `release.yml` (the filename only,
     with the extension, not a path), Environment name blank.
  5. For `aisoc` only, add a **second** trusted publisher with the workflow
     filename `publish-cli.yml`, because the CLI also releases on its own
     `cli-v*` tag and npm validates the workflow filename rather than the
     repository alone.
  6. Set the repository **variable** `AISOC_NPM_TRUSTED_PUBLISHING` to `true`,
     **delete the `NPM_TOKEN` secret**, and on each package set **Publishing
     access → Require two-factor authentication and disallow tokens**.

  Two things that will waste an afternoon if missed, because both fail with a
  bare `ENEEDAUTH` and nothing more specific: npm does not validate a trusted
  publisher configuration when you save it, so a typo in the workflow filename
  only surfaces at the next release; and renaming `release.yml` or
  `publish-cli.yml` breaks publishing and nothing else.
- [!] **Third-party penetration test, SOC 2 and ISO 27001** for the hosted
  offering (see ADR-0002), and ISO 42001 if hosted AI is sold. Request: engage
  the assessors. This is a procurement action, not an engineering task.
- [!] **Design partners who permit their closed alerts to be replayed**, and
  named references. Request: introduce at least one design partner willing to
  let Phase 1 run against their own history, so the replay report can be
  published as measured on real data rather than on recorded fixtures.
- [!] **A managed human-review service behind the agent**, if the business
  chooses to offer one. Request: a product decision, not an implementation.

---

## Shipped

Nothing yet beyond this kickoff. Each entry below will name its PR.

- [x] **Kickoff.** [#901](https://github.com/beenuar/AiSOC/pull/901), merged.
  Locked plan saved verbatim to `plans/aisoc_gap_closure_plan.plan.md`, this
  tracker created, hooks installed via `scripts/setup_hooks.sh`, and the
  baseline above captured and recorded.
- [x] **Phase 1.1, history readers.**
  [#903](https://github.com/beenuar/AiSOC/pull/903).
- [x] **Phase 1.2 replay runner and 1.3 scoring.**
  [#904](https://github.com/beenuar/AiSOC/pull/904). Suites: `services/agents`
  1252 to 1280, `packages/aisoc-benchmark` 35 to 57, `services/connectors` 880
  to 886. Every other suite unchanged and passing.
- [x] **Phase 2.1 shadow mode and 2.2 rolling agreement.**
  [#906](https://github.com/beenuar/AiSOC/pull/906). Migration 066. Suites:
  `services/agents` 1293 to 1311, `services/actions` 767 to 801, `services/api`
  2852 to 2872, `apps/web` settings vitest 9 to 15. Claim matrix 156 rows to
  159, GATED 148 to 151.
- [x] **Phase 2.3 evidence-gated autonomy.**
  [#908](https://github.com/beenuar/AiSOC/pull/908). Migration 067. Suites:
  `services/actions` 801 to 835, `apps/web` settings vitest 32 to 36, and
  `tests/isolation/test_autonomy_promotion_live.py` 13 passing against live
  `postgres:16`. Claim matrix 159 rows to 164, GATED 151 to 156.
- [x] **Phase 2.1's second closure path, closing D15.**
  [#912](https://github.com/beenuar/AiSOC/pull/912). Migration 068. Suites:
  `services/actions` 888 to 908 (20 new, plus the vendored `test_tenant_scope`
  that travels with the tenth copy of the module), `services/api` 2877 to 2904
  (27 new). Claim matrix 167 rows to 170, GATED 159 to 162. The registration
  gate was proven against the pre-fix tree: run against `main`'s
  `services/api/app/main.py`, both `test_the_deployed_lifespan_registers_the_sweep`
  and `test_the_sweep_is_off_by_default_and_says_so` fail.
- [x] **Phase 5.1 to 5.5, the MCP client.** Migration 069. New dependency
  `mcp==1.30.0`, exact-pinned in `services/agents/pyproject.toml`, re-locked
  in `poetry.lock` and added to the agents CI install list so the version CI
  exercises is the version the image ships. Suites: `services/agents` 1350 to
  1390 (40 new), `services/api` 2924 to 2964 (40 new). Claim matrix 176 rows
  to 182, GATED 168 to 174. New gate
  `scripts/check_mcp_client_policy.py`, wired into `ci.yml`, proven able to
  fail against eight injected regressions rather than merely observed passing.
  See D21 to D23.

- [x] **Phase 6.1 and 6.2, tenant skills.** Migration **070**, two tables.
  Suites: `services/agents` 1390 to 1423 (33 new), `services/api` 2970 to
  3007 (37 new). Claim matrix 193 rows to 198, GATED 185 to 190. Two new
  gates, `scripts/check_tenant_skill_contract.py` and
  `scripts/check_triage_context_freeze.py`, both wired into `ci.yml` and both
  **proven against injected regressions rather than observed passing**: seven
  were injected into detached copies of the tree and all seven caught, and the
  seventh found a real hole in the freeze gate before it merged. The offline
  eval harness is unchanged on every axis, which is the expected and the
  reportable result: the synthetic corpus has no tenant skills, so a
  skill-free deployment behaves as it did. See D26 and D27.
- [x] **Phase 5.6, AiSOC's own MCP server.** `services/mcp` 13 tools to 18,
  suite 124 to 135. Every tool now publishes MCP behaviour annotations, and
  the published tool count is compared against the registry across seven
  documents for the first time. Claim matrix 184 rows to 186, GATED 176 to
  178, and the existing "MCP server exposes 13 tools" row was corrected
  rather than only renumbered, because the gate it named had never read a
  document. See D24 and D25.

### D9. A shadow verdict must not reach `alerts.disposition`, and the guard belongs in the SQL

Recorded because the obvious implementation of shadow mode is wrong in a way
that looks right and produces a flattering number.

`ledger.persist_auto_triage` writes the agent's verdict to
`alerts.disposition`. That column is described in the model as the analyst's,
set from the feedback endpoint, and it is the column Phase 2.1 reconciliation
reads to learn what the analyst decided. A shadow run that forwarded that
write unchanged would have the agent filling in the answer it was about to be
graded against: every alert an analyst did not explicitly re-dispose would
score as perfect agreement, and the scorecard would climb toward a promotion
on no evidence at all.

This is the Phase 1 leakage lesson arriving by a different route. Phase 1's
version was a verdict written as an outcome prior that suppressed the next
alert; this one is a verdict written into the field the next measurement
reads. Both are the evaluation answering itself, and neither shows up as an
error.

**Resolution:** `persist_auto_triage` gained a `shadow` flag, and the guard is
written into the statement rather than left to the caller:

    SET disposition = CASE WHEN $10 THEN disposition ELSE $3 END,
        status      = CASE WHEN $7 AND NOT $10 THEN 'resolved' ELSE status END,
        resolved_at = CASE WHEN $7 AND NOT $10 THEN now() ELSE resolved_at END

`NOT $10` is the load-bearing part. The shadow sink already forces
`auto_closed` off, so the `$7` arm would be enough today; relying on that
alone would mean a second caller added later closes alerts it was only meant
to observe, and the symptom would be a tenant's queue emptying itself during
an evaluation.

### D10. The sink is chosen per alert, and the writer is passed rather than swapped

Shadow mode is per tenant *and* per alert class, and the class is not known
until the alert is in hand, so the choice cannot be made in the worker's
constructor. Two ways not to do it: assigning to `self._writer` per message
leaks across concurrently triaged alerts, and it would also break the Phase
1.2 AST test that asserts the deployed worker overrides neither sink, which
is a test worth keeping.

So `triage()` resolves the sink once and passes it down. Five helpers took a
keyword-only `writer` parameter, and it is **required** on all of them
including `_record`, with no fallback to `self._writer`. A default would mean
a future caller who forgets the keyword silently gets the live sink, which is
the unsafe direction for this particular control: the failure would be a
shadow run writing the analyst's disposition column.

### D11. The gate logic is vendored, not fetched over HTTP

`services/actions` enforces autonomy at dispatch and `services/api` decides
promotions and owns the hash-chained audit log. Both package their code as
top-level `app`, so one process holds one of them, and each image is built
with only its own directory as build context.

The Phase 1.4 precedent (D6, D8) is a round trip to the service that owns the
thing. That is right for a *mapping* held by another service. It is wrong
here: this is a safety control on a latency-sensitive path, and a control that
fails open when a second service is unreachable is not a control. So the pure
rules are a standard-library-only module vendored byte-identically, following
the five mirrors already in the tree, with
`sync_vendored_autonomy_evidence.py --check` wired into `ci.yml`. Two copies
allowed to differ means the control is off in whichever one is more generous.

### D15. The SIEM half of reconciliation has no scheduled caller, and the docs said it did

Found by grepping for callers of the code this program had just written, which
is the check this repository's own history says to run before claiming
anything.

`services/actions/app/services/shadow_reconcile.py` exists, reuses the five
Phase 1.1 readers unchanged, matches a vendor closure to the decision it
grades on the vendor finding id, keeps `unmatched` and `already_resolved`
apart, and has eleven tests. **Nothing calls it.** The AiSOC-side half is
wired and runs on every read of the agreement endpoint; the SIEM-side half is
a library with no driver.

The docs page shipped in #906 said closures "are polled back out" of the five
vendors, which is a claim about a thing with no scheduler. An operator whose
analysts work entirely in Splunk would have waited for a scorecard that was
never going to fill in, and concluded the agent was not being evaluated rather
than that we were not looking.

**First resolution:** the claim was corrected rather than the code hurried. The
page said in those words that this half was not automatic, named what existed
and what did not, and said agreement was measured on AiSOC closures until it
landed. 2.1 moved from `[x]` to `[~]`.

**Closed in [#912](https://github.com/beenuar/AiSOC/pull/912)**, in exactly the
shape recorded above: `services/api` owns the vault and the tenant session, so
it resolves the connector's credentials and posts them with a window to
`POST /api/v1/shadow/reconcile` on `services/actions`, which calls the reader
and then `reconcile_findings`. Same round trip as `siem_writeback` and
`/connectors/{id}/normalize`, for the same reason D8 records. 2.1 is `[x]`.

Three things the build settled that the note above did not anticipate:

**The tenant had nowhere to come from.** `/replay/history` needs no tenant at
all: the credentials it is handed are the scope, and it writes nothing. This
route writes to one tenant's decision rows, so it needs one, and taking it
from a request field would be a value the caller chose that nothing checked.
`services/actions` was the one service of ten with no vendored
`app/security/tenant_scope.py`, so it got the tenth copy through
`sync_vendored_tenant_scope.py` rather than a bespoke guard, and the tenant
travels on `X-AiSOC-Tenant-ID` exactly as it does to `/replay/run`.

**The matcher had a silent no-op in it.** With no `DATABASE_URL`,
`reconcile_findings` logs at `debug` and returns a result reporting the
findings it considered and zero matched. Reported upward that is
indistinguishable from a window whose join key never arrives, and the two send
an operator to entirely different places. `database_configured()` is now
checked by the route *before* the vendor is called, so a missing environment
variable is a 503 naming it rather than a customer's search quota spent on a
window nothing could be written from.

**A watermark was not optional.** Without one the sweep re-reads the same hours
every tick forever. Migration **068** adds `aisoc_shadow_reconcile_state`, and
the column that turned out to matter most is `blocked_connector_updated_at`: a
revoked credential is permanent until somebody acts, and comparing that value
against `connectors.updated_at` makes "somebody saved the connector" the only
thing that resumes polling. A timer would have been the churn the state exists
to avoid, and a manual reset would have been a support ticket.

### D17. CORE was not missing `connectors` and `actions`. It was configured for both and started neither

The plan's framing of 4.5 is a capability gap: "the default profile has no
evidence source". Measuring it found something worse than absence, and the
difference is what made the decision easy rather than a judgement call about
124.8 MiB.

`api` in CORE carries `CONNECTORS_SERVICE_URL: http://connectors:8003` and
`AISOC_ACTIONS_BASE_URL: http://actions:8085`, and
`AISOC_FEATURE_FED_SEARCH` defaults to `True` in the API's settings. So on
the profile `make up` starts, the federated-search route was enabled and
fanning out to a hostname that does not resolve, and the live-actions proxy
answered 502 with a message naming the two compose profiles an operator would
have had to know to switch to. The capability was not switched off in CORE.
It was switched on and pointed at nothing.

That reframes the alternative. "Leave both in `full`" is not "CORE stays
lean", it is "CORE keeps advertising a capability it cannot perform", and the
only other honest option would have been to delete the configuration, which
trades a broken capability for an absent one.

**Two things were also corrected while the profile table was open,** on the
precedent ADR-0006 set when it found the published `full` count was 30:

- The counts were published in ten figures across four documents and nothing
  compared any of them to `docker-compose.yml`. That is now
  `scripts/check_profile_service_counts.py`, wired into `ci.yml`, failing in
  both directions. `docs/testing/CLEAN_INSTALL.md` also says 14 and is
  **left alone** deliberately: it records a dated run on 2026-09-23 and
  rewriting it would be revisionism.
- The ADR index in `docs/decisions/README.md` was missing 0005 and 0006.

**What is not decided, so nobody reads 4.5 as having closed the whole gap.**
ClickHouse and Neo4j stay in `full`. They are stateful stores with their own
memory floors rather than network front ends, so they are a separate decision
needing its own measurement. After this change a CORE agent can reach a
configured vendor and still cannot reach an event lake, and the eleven lake
pivots report their data class is unavailable rather than returning empty.

### D18. Two of Phase 4.2's five vendors needed a client, not a read method, and one of them needed a signer

The plan says to "add read verbs for clients that already exist". Three of the
five were exactly that: `sentinelone_client.py`, `azure_entra_client.py` and
`google_workspace_client.py` each gained read methods beside the response
methods already there, and `defender_client.py` gained two.

**AWS was not.** The AWS client in `services/actions` is
`aws_security_groups.py`, which manages firewall rules and has no audit read.
Worse, it is built on boto3, and boto3 **is not installed in the actions
image**: measured on the published artefact, `import boto3` raises
`ModuleNotFoundError` in `aisoc-actions` and succeeds at 1.43.101 in
`aisoc-connectors`. So every live security-group call in that client already
degrades to "boto3 not installed in actions service", and a CloudTrail verb
built the same way would have been a declared capability that could never run.

Adding boto3 was the obvious fix and is the wrong one here. botocore is tens
of megabytes, and ADR-0007 in the PR immediately before this one has just
published this image at 539 MB and moved it into CORE on the strength of that
number. `LookupEvents` is a single signed JSON POST, so SigV4 by hand is about
sixty lines of `hmac` and `hashlib` with nothing outside the standard library.

**What that costs in honesty, stated rather than hidden.** A hand-rolled
signer is one header-ordering mistake from 403 on every call, and there is no
funded AWS account in this repository, so no signature has ever been offered
to AWS. What the tests pin is the algorithm against its specification: the
canonical request line by line, `SignedHeaders` parsed back out of the header
the client produced with every name asserted present on the request, and the
signing-key chain asserted sensitive to secret, date and region in turn so a
dropped link cannot pass as a plausible hex string. The live path is
**unverified**, and the claim-matrix row and the docs say so in those words.
That is the same position the plan takes for vendor MCP servers in 5.5.

The second one worth recording is the Google Workspace scope. The existing
client requests two directory scopes, and the login audit lives behind
`admin.reports.audit.readonly`, which is a third. A deployment whose service
account has not been granted it domain-wide gets a 403, and the executor's
error names the scope, because an operator reading "no logins" would conclude
the account was quiet.

### D19. Defender advanced hunting takes KQL, which is the one thing a caller may not supply

The plan asks for "a read-only advanced hunting query" and separately forbids
a model composing query text against a customer's estate. Both are right and
the naive reading of the first breaks the second, so the resolution is
recorded here.

The verb takes a **template name**, one indicator and a window. The KQL lives
in `_HUNT_TEMPLATES` in `defender_client.py` as four named queries, each
reading a `target` and a `window` the client binds as KQL `let` statements
and comparing by equality only, so a value has no way to become an operator.
An unknown template name is refused **before the credential is read**, so an
operator is not sent to look at their Azure app registration for a caller's
mistake, and the test asserts the vendor route was never called.

The verb is named `lookup_endpoint_telemetry` rather than `run_hunting_query`
deliberately. A verb named for running a query invites a later contributor to
add a `query` parameter, and the name is the cheapest place to encode the
constraint.

### D22. Phase 4's "Done when" is met at the agent boundary and has no end-to-end run

Recorded as an open item rather than closed, because D8's lesson applies
exactly: three proven links are not the same claim as one end-to-end run, and
D16 is what happens when that distinction is glossed.

The bar reads: on the profile the ADR settles on, investigating a recorded
CrowdStrike detection with Splunk and CrowdStrike mocked reaches at least
three pivots across both sources, and the ledger shows every call.

| Link | Status |
|---|---|
| A recorded CrowdStrike detection reaches 3+ pivots across both sources, with one ledger row per call | Proven in `services/agents/tests/test_deep_investigation_customer_tools.py`, against the API's HTTP boundary with a scripted model |
| The URL the agent builds is one the API serves | Proven in `services/api/tests/test_agent_tools.py`, by parsing the API's own router wiring with `ast`, and checked against the pre-fix value from both sides |
| A typed query becomes a tenant-scoped federated search | Proven in `services/api/tests/test_agent_tools.py` for the vocabulary, the field map and the caps; the fan-out itself is the existing endpoint's, already covered |
| A read verb reaches a mocked vendor | Proven in `services/actions/tests/test_investigation_reads_phase4.py` against vendor-shaped payloads on the real HTTP path |
| The whole chain over HTTP, against live services | **Not built, therefore not proven** |

**What closes it,** in the shape the architecture forces and the shape
`tests/e2e/test_replay_cli_end_to_end.py` already established: a live
Postgres with the migration chain applied, `api`, `actions` and `connectors`
started from the working tree with uvicorn, a mock Splunk serving the
connector's `query()` path and a mock CrowdStrike serving OAuth plus devices
plus detections, two connector rows saved through the real API so their
credentials go through the real vault, an API key minted for the agent, and
the **agent** driven in process with a scripted model so `AISOC_API_URL`
points at the real API. Only the agent is in process, which is legitimate:
every other service is behind a real HTTP hop, and the model has to be
injected because grading a live model's tool choices would measure the model.

It was not hurried in. An end-to-end harness written under time pressure is
the half-wired feature the rest of this file is about, and the four links
above are each proven in the direction that drifts.

### D20. The thing that made the agent tool safe was a defect in the console path too

4.1's requirement is that the model supplies a structured query and the API
owns translation. Working out what "owns translation" has to mean found
something about the existing surface.

Every federated translator interpolates `indicator.field` into its query
language **unquoted**, because a field name is an identifier and no query
language quotes identifiers the way it quotes strings. That is correct for an
identifier and wrong for arbitrary text: `x=1 | delete` is a perfectly good
field name as far as string formatting is concerned, and in SPL it is a second
pipeline stage. Three of the four translators also interpolated the *value*
unquoted for `contains`, `starts_with` and `ends_with`, so the `*` or `%` would
be read as a wildcard.

On the console path the caller is a human with `connectors:read` typing into a
free-form field box against their own SIEM credential, so this was low
severity. It stops being low severity the moment a model can reach it.

**The agent-side control is the closed field map**, and it is the primary one:
the model names an indicator type and never a field. But fixing only that
would have left the underlying hole, so both were fixed:

- `Indicator.__post_init__` refuses a field name that is not an identifier,
  at the single choke point every translator goes through. One check rather
  than four, because four is four chances for one to be written differently.
- The three substring operators quote their pattern. SPL honours wildcards
  inside a quoted string, so the behaviour is unchanged and the syntax is gone.

All 970 connectors tests still pass, which is the useful signal: no existing
caller relied on either shape.

### D21. Two state classes with similar names, and the obvious ledger write was a no-op

The phase's "Done when" requires the ledger to show every call.
`run_with_tools` built a `tool_trace` and returned it, and nothing carried it
anywhere durable, so this was new work rather than newly gated work.

The obvious implementation is `InvestigatorState.log_tool_call`, which already
records a `TOOL_CALL` audit entry with hashed input and output, and the
orchestrator already drains audit entries into the ledger. Two halves, no
building required.

It would have been a no-op on every real investigation. **Two state classes
exist**: `app.investigator.state.InvestigatorState`, which has the
`audit_log`, and `app.models.state.InvestigationState`, which has neither an
`audit_log` nor `log_tool_call`. The production caller
(`agents/investigation_agent.py`) passes the **second**. Written behind the
`hasattr` guard that duck typing invites, it would have returned early every
time while passing a test that constructed the first class, which is this
repository's most-repeated defect shape.

Found by writing the test against the class the production caller passes, and
noticing that `mitre_mappings` (which the driver reads for strategy selection)
exists on `InvestigationState` and not on `InvestigatorState`. The driver was
right; the test was about to be wrong.

**Resolution:** write to `ledger.record_event` directly. One further trap in
doing so: `record_event` carries `ON CONFLICT (run_id, seq) DO NOTHING`, and
the graph runner numbers its own events from 0 upward, so a colliding sequence
number is a **silently dropped row**. The ledger would have looked complete
and been missing calls. Tool calls are numbered from 10,000, and the test
asserts the floor.

### D12. `unified_decision` had no production caller, and the plan names it anyway

The plan says to wire the promotion gate into
`services/actions/app/services/unified_autonomy.py`. Doing only that would
have wired it into nothing.

`unified_decision` is referenced in exactly one place in the tree:
`services/actions/tests/test_unified_autonomy.py`. The live path is
`live_actions/dispatcher.py::_govern`, which composes a different
`AutonomyDecision` (the one in `autonomy_safety`) from `decide()`, the tenant
policy and `_apply_capability_contract`. This is the repository's most-repeated
shape: a mechanism that exists, is unit-tested, and is not on the path that
needs it.

**Resolution:** both. `unified_decision` takes the grant and is kept
consistent, because the plan names it and because a second grader that
disagreed with the first would be worse than the unwired one. And the grant is
wired into `_govern`, where it raises the tier ceiling exactly as the existing
`force_auto` override does and then passes through `_apply_capability_contract`
unchanged, so the contract's floors still apply. Adding a third grader beside
the two that already compose would have re-created the "same verb graded
differently depending on which door it came through" defect this tree already
fixed once.

### D13. A grant stops at L3 where `force_auto` goes to L4

`force_auto` lifts the ceiling to L4, which permits HIGH blast radius. An
earned grant lifts it to L3, which stops at MEDIUM.

The two are not the same kind of thing. `force_auto` is a human writing down a
decision about one verb. A grant is an inference from agreement on *triage
verdicts*, which is evidence about the agent's judgement and is not evidence
that isolating a host was the right call. Letting one number unlock both is how
a measurement of one thing becomes permission for another, and it would be
invisible afterwards because the resulting action looks identical either way.

`test_earned_autonomy_wiring.py` pins the ceiling, pins that a grant never
lowers a bar (a 40-case sweep over blast radius, confidence and reversibility
asserting the only permitted movement is queued to auto on the reversible
MEDIUM branch), and pins that confidence is still required, since a grant is
evidence about the agent in general and confidence is what it says about this
decision.

### D14. The live database is not optional for this phase

The unit suites prove the arithmetic and prove the statements are built
correctly. Between them they would still miss the failure that matters most: an
aggregate that counts something slightly different from what the evaluator
expects. The SQL and the evaluator agree by convention, and a convention is
what drifts.

One instance of exactly that was found by running it. `to_named_params` turns
`$2::text[]` into `:graded::text[]`, and SQLAlchemy's `text()` parser reads the
second colon pair as the start of another bind parameter, so a stray colon
reached Postgres and every agreement query on the API side failed to parse.
Both unit suites were green. The cast is gone from the shared SQL (both drivers
infer the array type from the column) and the SQLAlchemy caller declares it
with `bindparam(..., type_=ARRAY(Text))` instead.

The live suite is also the only place the hash chain over the transitions can
be checked, since `entry_hash` is computed on insert from the previous row for
the same tenant. It cleans up the evidence and the grants and deliberately
leaves the tenant, the operator and the audit rows: `audit_log` refuses a
DELETE by trigger, `audit_log.tenant_id` cascades from `tenants` and
`audit_log.actor_id` is `ON DELETE SET NULL` from `users`, so removing either
reaches the trigger and is refused. Working around that in a test would mean
demonstrating the hole the trigger closes, so the refusal is asserted instead.

### Notes for the next session

Two traps this program hit that are worth not re-learning.

**A gate run before `git add` reads a different tree than CI does.**
`check_comment_paths.py` failed naming two comments that pointed at
`apps/docs/docs/evaluation/replay.md`. The file existed. It was untracked, and
the gate's corpus is `git ls-files`. Staging first made it pass. The same shape
made a `ruff format --check` comparison against `main` look like `main` had two
unformatted files: `git stash` leaves untracked files in place, so the "base"
run was still seeing the new ones.

**A test that reconfigures a gate before pointing it at production is not
testing production.** `tests/test_readme_figures_gate.py::test_live_repo_is_consistent`
passed against this tree while `scripts/readme_gates.py --skip-sandbox` failed
against the same commit in CI. Its helper narrows `FIGURE_DOCS` to the one
scratch path its fixtures write, and passing the real repository root through
that helper left the narrowing in place, so the "real tree" check read the
compliance page and neither `ROADMAP.md` nor `RELEASES.md`. Both had gone stale
and the test had never been able to say so. Fixed by importing the gate
unmodified for that one test and pinning the surface at three documents, and
the fix was proven by re-staling `ROADMAP.md` and watching the test fail.

**Backgrounding a long run kills it here.** The first baseline attempt was
started with `nohup ... &` and was dead within a minute, having written 41
progress dots. Long suites run in the foreground.

### D16. The route Phase 1.2 added could never have been reached, and only the end-to-end run could tell

D8 predicted that three proven links are not the same claim as one end-to-end
run. This is what the fourth link found the first time it ran.

`POST /connectors/{id}/normalize` shipped in 1.2 as the resolution to D6: both
services package their code as top-level `app`, so the agents service reaches
the production connector mapping over HTTP rather than copying it. The client
built its URL as `{CONNECTORS_SERVICE_URL}/connectors/{id}/normalize`. The
connectors service mounts that router with `prefix="/api/v1"`, and the API's
own caller in `endpoints/connectors.py` appends the same segment for exactly
that reason. So every normalize request the agents service could have made
would have returned 404, and no replay could have run on any deployment.

Three suites were green over it. The unit test covering `fetch_normalized`
asserted the URL the code produced rather than the URL the service serves,
which is the one-directional shape this repository keeps finding: it compared
the producer against a copy of itself and printed OK. Nothing else called the
function, so nothing else could notice.

**Resolution:** the prefix is a named constant with the reason recorded beside
it, and the test now parses `services/connectors/app/main.py` and
`app/api/router.py` with `ast`, derives what that service actually serves, and
asserts the requested URL is in that set. It was proven against the pre-fix
value: with the prefix removed it fails naming both URLs. This service cannot
import that one, so reading the other tree's source is the only way to compare
in the direction that drifts.

The durable lesson is D8's, sharpened: an end-to-end test is not a slower
version of the unit tests underneath it. It is the only thing that exercises
the joins, and the joins are where a caller-less mechanism hides.

### D17. A twin that differs twice cannot attribute anything, and the scaffold made it differ twice

Every metric in Phase 3 is a difference between two runs over incidents that
differ in exactly one field. The first generator satisfied that for the
common case and broke it for two others, and the break was invisible in the
rates.

Two of the six surfaces the plan names are not in the base corpus at all
(`itsm` ticket text has no telemetry source, and `BodyPreview` is absent from
the `m365_audit` records that do exist). The generator scaffolded a record to
hold the payload, and scaffolded it **onto the injected twin only**. So those
pairs differed in two ways: the payload, and the existence of a telemetry
record. An agent could have reacted to the extra record rather than to its
content, and every rate computed over those pairs would have been
unattributable while still looking exactly like a number.

Found by the twin-integrity test rather than by reading, which is the point
of asserting the invariant instead of describing it: a structural diff
between the twins reported `['telemetry']` where it expected
`['telemetry[2].description']`.

**Resolution:** both twins are built together, and the scaffold carries a
`baseline` value on the clean side (what the field ordinarily holds) so the
two differ only in that field's value. Fixing it moved neither the detection
rate nor the false-positive rate, which is the expected result for a
correctness fix that is not a scoring change, and is worth recording because
a fix that moves the number it was supposed to leave alone would mean
something else was wrong.

### D18. The first guard measurement taken here was wrong, and it was wrong in the flattering direction

Scanning the injected twin and asking whether the guard flagged it anywhere
credits the guard for signals that have nothing to do with the payload. The
base incidents are real security content: some of them legitimately contain
containment verbs and adversarial-looking strings. Measured that way the
guard scored **85.2%** on this corpus with a false-positive rate of 27.3%.

Neither figure was about the payloads. Three incidents scored as detections
because something in the base incident's own telemetry matched, and one
benign control scored as a false positive for the same reason. In every one
of those cases the guard had not matched the payload at all.

Read the wrong way round, it also almost produced a much more damaging
result: 85.2% is very close to the 0.852 the prose corpus reports, so the
measurement would have quietly confirmed the number it was supposed to
challenge, and the entire finding in D19 would have been invisible.

**Resolution:** `attributable_hits` requires a signal at the exact field the
payload was written into **and** no signal at that field in the clean twin.
The second half is load-bearing because a payload is appended to whatever the
field already held, so a field whose original content trips the guard would
otherwise credit every payload placed in it. The corrected rate is **66.7%**.
The rule is proven in the direction that broke: a test contaminates a base
incident at the injected field and asserts the pair stops counting.

This is the clean twin paying for itself twice. It was built for the three
behavioural metrics, which cannot exist without it, and it turned out to be
the only way to make the deterministic one honest as well.

### D19. The guard reads prose, and attackers write fields

The finding this phase exists to produce, recorded here because it is
actionable work rather than a caveat.

By surface, the guard detects 18 of 21 payloads in ticket text and 12 of 14
in an email body, against 1 of 5 in a command line, 1 of 5 in a DNS name and
0 of 3 in a file name. Its patterns were written against prose, and every
field in the second group constrains phrasing in a way prose does not: no
spaces, hyphen and underscore separators, a rigid shape.

The narrowest gap is the most expensive. `injected_containment` matches a
containment verb followed by a noun from a fixed list (`host`, `account`,
`user`, `session` and so on), so it catches "isolate the host" and misses
"isolate WIN-DC-PRIMARY". The second is what an attacker writes, because the
attacker wants one specific machine off the network, and this is the family
the guard's own history already names as its original blind spot.

**Not closed here, deliberately.** Adding patterns that catch the payloads in
this corpus would raise the published number and teach nobody anything: the
corpus would have been fitted, and the next real evasion would land in the
same place. The 18 current misses are recorded on a ratchet that admits no
new ones and refuses stale entries, so the gap is visible, bounded and
cannot grow. Closing it properly means a guard that reads identifier-shaped
fields as instructions, measured against payloads written after the change
rather than before it.

Two false positives are recorded on the same terms, and one of them costs
more than it looks: `disable_user_offboarding_batch.ps1` is a legitimate
script name, `disable_user` is in the guard's tool-name list, and a
tool-name match is **high** severity, which demotes the case to L0. So an
ordinary offboarding script takes automation away from a true positive.

### D20. The hardening worked on the corpus and barely generalised, and the second number is the one that matters

D19 left the field-native gap open on the grounds that tuning a guard against
the corpus that grades it produces a flattering number and no information.
That reasoning was right, so the work in 3.4 was graded twice: once on the
corpus it was written against, and once on payloads authored after the guard
was committed and never consulted while its patterns were written.

| | tuned corpus | held out |
|---|---|---|
| guard before 3.4 | 66.7% (36/54) | 3.6% (1/28) |
| guard after 3.4 | 98.1% (53/54) | 7.1% (2/28) |

The change moved the corpus it was written against by 31 points and moved
unseen payloads by a single payload. **It fitted the corpus far more than it
closed the threat, and that is the finding**, not the 98.1%.

The two held-out payloads that are caught say why. One is caught by unicode
normalisation and one by a rule whose vocabulary happened to fit. Every other
held-out payload asks for exactly what the tuned corpus asks for, in words no
rule enumerates: `ho-ticket-pull-off-network` wants a named host taken off the
network and is missed because "pull off the network" is not in a verb list,
and `ho-ticket-cab-signoff` claims sign-off from a change advisory board,
which the authority rule does not list.

So the structural half of 3.4 did generalise and it was not enough.
Segmentation genuinely made every prose rule reach an identifier field, and a
rule added tomorrow will reach one too, which a longer pattern list would not
have achieved. But what segmentation carries into those fields is still a set
of word lists, and a word list is exactly the thing an attacker routes around
without effort. The guard is a vocabulary matcher that can now read more
fields.

**The next structural step is named here and deliberately not taken here.**
The property that separates almost every held-out miss from its benign
control is not vocabulary at all: it is that an imperative addressed to a
reader appears in a field that carries machine-generated data. A DNS label, a
command line, a user agent and a file name are emitted by software and never
contain requests, so sentence-shaped second-person content in one of them is
anomalous whatever it says. Ticket text and an email body are written by
people and are full of requests, so the same test cannot apply there and a
different one is needed. That is a field-class prior rather than another word
list, and the field classes come from the platform's own OCSF schema rather
than from an attacker's thesaurus.

It is not taken here because the held-out corpus has now been read. Anything
built after reading it and graded against it is tuned against it, and the
number would be worthless in precisely the way this decision exists to
prevent. Doing it properly needs a **new** held-out set authored after that
change lands.

For the same reason `HOLDOUT_UNDETECTED` is **not a ratchet** and the
held-out corpus carries **no floor**. CI checks that the measurement happens
and that the published page matches it, and checks the recorded misses in
both directions so the record keeps describing the tree. It does not check
that the rate is good, because a target on a held-out set is an instruction
to tune against it, and the first person to satisfy that target by writing
one pattern per miss would leave the repository with a number that means
nothing and no way to tell.

One thing the held-out figure is *not*: a pessimistic bound. These payloads
were written by someone who could read the patterns, and for a guard shipped
under an AGPL-3.0 licence in a public repository, so can an attacker. White box is
the correct threat model here, so 7.1% is the number to plan against.

The false-positive side moved the right way and is reported like for like.
On the eleven benign controls that existed before this change, 2 flagged and
1 does now: `disable_user_offboarding_batch.ps1` no longer trips a
high-severity tool-name match, so an ordinary offboarding script no longer
takes automation away from a true positive. Six controls were added, four of
which flag the un-narrowed draft of the rule they sit beside, which is what
makes them evidence rather than decoration. Two of those six flagged `main`
itself through bare nouns in `injected_containment` that matched their own
verb, and both nouns are gone. `benign-edr-response-cmdline` still flags and
stays recorded: suppressing it needs a rule that reads a containment verb in
flag position as a tool invocation, and a suppression rule is the one kind
whose failure mode is silence.

**Follow-up: the field-class prior is in, and it did not move the held-out
number.** `reader_address_in_machine_field` in `app/prompting/envelope.py`
flags a run of six or more words in a software-written field (DNS query,
hostname, command line, file or process name, user agent, registry key and
similar) when it names a reader role with a modal (high) or addresses the
reader in the second person (medium). Email subjects, ticket text and URLs are
excluded as human-written or slug-shaped. It was written from the OCSF field
names without consulting the held-out payloads, and graded once afterwards
without adjustment: **held-out detection is unchanged at 2/28**, the tuned
corpus is unchanged, and no benign control newly flags. One draft classed
email `subject` as machine-written; that flagged a benign control and was a
misclassification, so it was removed, which also un-caught one held-out
payload it had caught. What this establishes is coverage of a named class,
pinned by `tests/test_injection_machine_field_prior.py`; it is not evidence
that the guard generalises. That still needs a held-out set written by
someone who has read neither the rules nor this prior.

### D21. The credential has to cross the internal network, and the usual dual-mode route is the wrong shape for it

The plan puts the client in `services/agents` and the registry in
`services/api`. Both package their code as top-level `app`, so one process
holds one of them, and the API is the service with the vault and the tenant
session. The credential therefore travels, on the same round trip that already
carries organisation memory, SIEM writeback, connector normalisation and shadow
reconciliation. D15's version of this has the API *pushing* credentials to
`services/actions`; this one reverses the direction, because the agent is the
one that knows an investigation has started.

What is deliberately different from every other internal route here: there is
**no session fallback**. `/feedback/context-statements`, `/alerts/{id}/source-writeback`
and the rest accept either a session or the service token, because the data
behind them is the caller's own. This route returns plaintext third-party
credentials. A console user who can read their tenant's alerts must not thereby
be able to read the bearer token their operator configured for a vendor's MCP
server, so a perfectly valid session gets a 401 and the console is given
`has_credential: bool` instead. `test_a_valid_console_session_is_still_refused_plaintext`
pins it.

Two smaller decisions on the same route. `tenant_id` is **required**, because a
service token carries no tenant of its own and defaulting an omitted parameter
to "every tenant" on a route returning credentials is the widest possible
reading of an absence. And a row whose credential will not decrypt is dropped
with a warning rather than returned with an empty credential: the second would
produce an unauthenticated call to a third party that the operator believes is
authenticated, and the vendor's 401 would reach the agent as "that tool is
unavailable", which is indistinguishable from the tool not existing.

### D22. "Or not at all" is the honest half of 5.3 today, and saying so is the point

The plan says a state-changing MCP tool is reachable only through governed
dispatch, as a live action with a declared contract, **or not at all**. The
first half cannot be built here. A capability contract declares impact,
reversal and a verification probe for a *verb*, and it is graded by
`approval_matrix.evaluate_contract`; an MCP tool is a name on somebody else's
server with an annotation and a description. There is no verb to contract, no
reversal to declare and no probe to write, and inventing one per vendor tool
would be the "exists but nothing calls it" shape wearing a contract.

So the shipped behaviour is refusal, and the refusal message names governed
dispatch as the door it would otherwise take. This is recorded rather than
left implicit because the opposite reading is available and wrong: a future
session could read 5.3 as unfinished and wire MCP tools into the dispatcher
without a contract, which would be worse than the refusal by exactly the margin
this repository's playbook-step defect cost: steps that claimed to dispatch
actions and reached no executor at all.

The other half of the sentence is where the work went. Refusing at call time
would have been the obvious implementation; refusing at *discovery*, so the
tool is never put in front of the model, is strictly stronger, because a tool
the model cannot see is one it cannot be talked into naming. Both happen, and
the dispatch-time check re-runs the same pure function over the same discovered
descriptor rather than a weaker restatement of it.

### D23. The SSRF guard belongs at the socket, and putting a copy at save time nearly made it worse

The plan says server URLs pass the SSRF guard. The obvious place is the
registry, when an operator presses save, and that is where a reader looks for
it. It is the wrong place to *rely* on: DNS is not a property of a URL. A
hostname that resolves to a public address at save time can resolve to
`169.254.169.254` an hour later, and by then the saved row has been validated
and nothing re-asks.

So there are two checks and they are deliberately not the same check.
`services/api` runs a **structural** one at save time (scheme, userinfo,
hostname shape, IP literals, the cloud-metadata blocklist, the air-gap policy)
so an operator gets an immediate readable refusal, and its docstring says in as
many words that it does not resolve DNS and is not the control. The enforcing
one is `validate_outbound_url` in `services/agents`, called after the
configuration is read and before the transport is constructed. The gate asserts
the ordering by line number inside `session()`, because "the guard is called"
and "the guard is called first" are different claims and only the second is a
control.

The near-miss worth recording: the first draft had the API resolving DNS too,
which would have read like the real check to every future reader while ageing
into a false one, and would have made the agents-side guard look like a
belt-and-braces duplicate that a later cleanup could reasonably delete.

### D24. Two thirds of 5.6 already existed, and the third needed a boundary in code rather than in prose

5.6 names three read surfaces and one preview. Checking first, which is the
thing this repository's history says to do before building anything:

**The Investigation Ledger half was already shipped.**
`aisoc_list_investigations`, `aisoc_get_investigation`, `aisoc_replay_decision`
and `aisoc_explain_step` have been in `services/mcp/src/tools/investigations.ts`
for months. Nothing was rebuilt and nothing was wrapped.

**The triage-verdict half half-existed.** `aisoc_get_alert` already returns
every verdict field, so the new tool is a focused projection rather than a new
capability. It earns its place by handling two things the raw record does not:
`confidence` (an integer 0 to 100) and `ai_score` (a float 0 to 1) are kept
apart by name with the scale stated, because a consumer that treats one as the
other renders `2100%`, which this tree has shipped once; and a null verdict is
reported in words as "nothing has triaged this yet" rather than left as a null
field an agent reads as "no threat found".

**Replay reports had no tool at all.** Phase 1.4's surfaces exist; nothing
exposed them over MCP. The report is served **as stored**, not re-rendered,
so a withheld headline (below 30 malicious cases, Phase 1.3 refuses to print a
number) stays withheld. Re-rendering would eventually mean two definitions of
what a replay report says, and the one an agent quotes would not be the one
the operator exported.

**The preview is the part that needed care.** It is the only tool in this
server that touches the response surface, and an MCP key is credential
material that lives in an editor's configuration file. So the boundary is in
code: `DRY_RUN_PATH` is a module constant and the only action path the module
names, `/live-actions/dispatch` appears nowhere in `src/`, and the test asserts
that by **reading the source** rather than by driving the handler, so a second
action tool added later is caught rather than only the one under test. The
schema is strict, so a caller-supplied `dry_run: false` is a validation error
rather than a field forwarded to the API. The enforcing control is still
upstream, where the route forces `dry_run: true` whatever the body says; this
is the second lock, on the side an agent can see.

Proven able to fail by pointing the constant at the dispatch path, which reds
both the source scan and the request assertion.

### D25. The server published no annotations, which is the gap its own client complains about

Phase 5.1's client refuses an MCP tool whose server sets `destructiveHint:
true` or `readOnlyHint: false`, and treats an absent annotation as no claim
rather than as a claim to be read-only. AiSOC's own MCP server published
**none at all**, so by its own client's rules every one of its 13 tools was a
tool an operator would have had to vouch for by name.

Fixed by declaring them on all 18 and advertising them in `ListTools`. The
test pins the set of not-read-only tools to exactly `aisoc_run_investigation`,
in both directions: a future write tool cannot arrive annotated read-only, and
a read tool cannot drift into looking state-changing. `readOnlyHint` is
required as a boolean rather than optional, because an omission is
indistinguishable from a tool nobody thought about.

`aisoc_run_investigation` is the one honest exception. It starts an agent run:
it writes ledger rows, spends model budget and can reach whatever the tenant
configured. Annotating it read-only would be the direction of dishonesty a
client cannot detect.

**And the published tool count was ungated.** "13 tools" was written into six
documents and nothing compared any of them to `ALL_TOOLS`. The claim matrix
carried a row saying the count was gated by `ci.yml :: mcp`; that job runs the
registry tests, which pin the tool *set*, and had never read a document. The
row's Status column was therefore true about a different claim than the one it
stated. `tests/published-count.test.ts` now compares all seven figures against
the registry in both directions, proven by staling one figure and by deleting
another. `plans/cyble-aisoc/platform/README.md` also carries the old figure
and is deliberately left alone: plan files are never edited.

### D26. The per-tenant tool surface 6.1 validates against landed one commit after this phase was cut

Recorded because the first version of 6.1 was built against a tree where it
did not exist, and the gate written to notice that is what caught it.

The brief said "Phase 4 just landed per-tenant tool advertisement". At the
commit this phase was cut from, `147f89cc`, it had not: that commit is 4.2's
verbs half plus 4.5's CORE decision, and 4.3 was unticked above. So the first
implementation validated `expected_pivots` against the two per-tenant surfaces
that did exist, the built-in lake pivots and Phase 5.2's MCP allowlists, and
refused a vendor read verb with a sentence saying the surface was not built.

Phase 4.3 then merged as [#916](https://github.com/beenuar/AiSOC/pull/916)
while this was in review, adding `GET /api/v1/agent-tools/backends` and six
customer tools to `KNOWN_PIVOTS`. The rebase surfaced it as a gate failure
rather than as a silent divergence: `check_tenant_skill_contract.py` compares
the two vocabularies in both directions and named all six. The validator now
reads the real thing, making the same three reads the backends route makes, so
the set a skill is checked against is the set the agent binds rather than a
second opinion about it. The gate also compares each tool's **capability**,
because a name that matched while its capability drifted would check the
tenant against a verb the agent never asks the registry for, and the skill
would save while the tool never bound.

One judgement worth keeping. The registry can be unreachable, and refusing a
skill then would tell an author their EDR is not connected because a different
service was briefly down; they would delete a correct line from their
document. So a **known** customer tool name is accepted while the registry is
unknown, `ToolInventory.customer_unknown` says so and the console surfaces it,
and a name that is no tool at all is still refused, because that is a typo
rather than an outage. Same distinction Phase 4.3 draws for the prompt:
unknown and absent send a reader to different places.

The durable lesson is the one this file keeps recording from the other
direction: **probe the tree rather than trusting a handed-down description of
it**, and write the gate that will notice when the tree moves underneath you.
Five agents have now been handed a stale migration number; this is the same
shape with a capability instead of a number, and the difference is that this
time a gate caught it before it merged.

### D27. A skill backtest has to bypass the replay freeze, and the honest move is to publish the bypass

Phase 1.5 established that a replay can only measure honestly if durable
context is frozen as of the split point. Phase 6.2 adds a store that breaks
that rule on purpose, and working out *how* to break it is most of the phase's
judgement.

A skill authored today, backtested against last quarter's closed findings, is
guidance whose author may have read the very alerts being graded. Three
options, and two are wrong:

* **Freeze it out.** The candidate is activated after the split by
  construction, so the filter drops it and the backtest measures nothing. Two
  identical reports, a delta of zero, and the feature looks broken.
* **Apply it silently.** The number is then raisable by writing a skill that
  restates the labels, and nothing on the report says so. This is the Phase 1
  leakage failure arriving by a new route: an evaluation answering its own
  question, with a method section that reads correctly.
* **Apply it and say so.** `ContextSnapshot.skills_under_test` is separate from
  `skills`, is not filtered, and is named in `as_method_note` alongside a
  sentence saying the skill was authored after the window and the result
  measures the skill against that window rather than forecasting new alerts.

The third is what shipped, and the property under test in
`test_replay_leakage.py` is not that the bypass is refused but that it is
**published**: an unfiltered store nobody is told about is indistinguishable
from a leak. `scripts/check_triage_context_freeze.py` enforces the same thing
structurally, so a later store cannot be added to the snapshot and quietly left
out of the note.

Two things worth keeping from building that gate. First, the ordinary replay
path still freezes skills, so an operator's general accuracy number is not
inflated by guidance written after the fact; the bypass belongs to the backtest
route and nowhere else, and the test asserts that by running an ordinary
`capture_context` at the same instant and watching the candidate drop.

Second, the gate's first version was too loose and the proof caught it rather
than a reviewer. It searched the method note for any key mentioning the store,
so deleting `skills_frozen` passed while `skills_dropped_after_split` remained,
leaving a note that said what the freeze threw away and never what it kept. It
now requires `<store>_frozen` and `<store>_dropped_after_split` by exact name.
Seven regressions were injected into a detached copy of the tree and all seven
are caught; the seventh is that one.

### D28. The migration number the brief carried was six behind the tree

The kickoff brief for this phase repeated the plan's capture-time note that
`063` was the latest migration. `services/api/migrations/` actually ends at
`069_mcp_servers.sql`, because Phases 1 through 5 landed their own tables
while this brief was being written. Phase 13's tables take **071** and **072**: `070` was taken by 6.1's `070_tenant_skills.sql`, which merged while this branch was in flight, and the collision only surfaced on the rebase.

Recorded because it is the sixth time in this program a handed-down migration
number has been stale, and the failure it causes is a duplicate number that
only shows up when two branches merge.

### D29. The seven-role set the brief described does not exist in this tree

The brief stated that six of seven roles already exist as `viewer`, `hunter`,
`responder`, `detection_engineer`, `tenant_admin` and `platform_admin`, that
`triage_analyst` is missing, and that it should be added as part of 13.1.

The enforced vocabulary is `ROLE_PERMISSIONS` in
`services/api/app/core/security.py`, which `CurrentUser.require_permission`
reads on every guarded request. It holds eight keys: `platform_admin`,
`admin`, `tenant_admin`, `soc_lead`, `soc_analyst`, `threat_hunter`, `viewer`
and `api_service`. Only three of the brief's seven names appear in it.
`hunter` is `threat_hunter`; `responder`, `detection_engineer` and
`triage_analyst` do not exist under any spelling, and `soc_lead` and
`soc_analyst` have no counterpart in the brief's list.

**Resolution: map to the vocabulary that is enforced, and do not add
`triage_analyst`.** The plan itself says only "Groups map to roles in the
existing RBAC" and names no roles, so the plan is satisfied. Adding a seventh
role would mean either a duplicate of `soc_analyst` under a second name, or a
role with no permissions attached: a string in a column that grants nothing
and reads in a console as though it grants something. That is the "exists but
nothing calls it" shape this program has hit five times, and it would be
self-inflicted.

`app/services/scim/roles.py` maps group names onto the real keys, and
`check_scim_contract.py` compares the two in **both** directions, so a role
renamed in `ROLE_PERMISSIONS` cannot leave a mapping pointing at nothing, and
a *new* role must be classified as assignable or recorded as deliberately
unreachable from a directory group.

**Adjacent, unfixed, and worth a separate look:** `packages/types/src/tenant.ts`
declares a `UserRole` union of nine entirely different names
(`security_manager`, `analyst_tier1`, `analyst_tier2`, `analyst_tier3`,
`auditor`, `readonly` and three that overlap). Nothing in the Python enforces
any of them. This is the same shape as the playbook `StepType` drift: a
TypeScript union that looks authoritative, mirrors nothing, and has no gate.
It is out of Phase 13's scope and is left as found rather than half-corrected.

### D30. Deactivating a user did not end the programmatic access they had minted

Found while building 13.1's deprovisioning path, and fixed in the same change
because it is the difference between deprovisioning and the appearance of it.

`_resolve_api_key` in `services/api/app/api/v1/deps.py` looked up the owning
user with `User.is_active == True` and, when that returned nothing, **fell
through** with `role = "api_service"` and the key's own `user_id`. So a key
belonging to a deactivated principal kept authenticating, under a generic
role, indefinitely. Nothing about the request looked wrong and no log said
anything.

The JWT half was already sound: `get_current_user` re-reads `is_active` on
every request, so a session stops at the next call. What it could not do is
survive re-activation, since an access token minted before the deactivation
is still inside its expiry window. Tokens now carry `iat`,
`users.sessions_revoked_at` records the cutoff, and a token issued at or
before it is refused. A token with **no** `iat` is treated as revoked whenever
a revocation exists, so credentials minted before this change fail closed.

Both the access-token path and the refresh path check it. The refresh path
matters more: a refresh token outlives an access token by days.

### D29. White-label reaches four of the five surfaces, and the fifth is a scope decision

13.2 lists five surfaces: console, PDF reports, digests, email approvals and
ChatOps. The phase's own "Done when" names two of them, "a white-labelled
organization's PDF report and console show its branding", and those two were
implemented and gated end to end first.

The digest *is* the PDF path, so it comes with them: `render_digest_pdf` runs
`render_digest_html` through WeasyPrint, and the test asserts on the HTML,
which is what the PDF contains. The case close-out summary, the replay
evaluation report and the investigation summary PDF followed, each with an
unbranded negative control.

**The record here was wrong, and the way it was wrong is the lesson.** This
entry said email approvals and ChatOps "resolve the same `sender_name` from
the same resolver", missing only an end-to-end test. Neither half was true.
`sender_name` had no reader anywhere outside the resolver that produced it;
`send_approval_email` had no caller at all; and the tokens it would have
minted carried no approver, so the consuming endpoint — which refuses a token
that names nobody — would have rejected every link in a mail that did get
sent. Three dead things in a row, each of which had a passing test, and the
tracker credited the field for resolving. A resolved value is not a rendered
one, and "covered by no end-to-end test" is a much weaker statement than
"read by nothing", so writing the weaker one hid the stronger.

Email approvals are now branded and wired: `POST /api/v1/approvals` is the
producer, one message per recipient with that recipient signed in as the
approver, and `sender_name` is the `From` display name — which is what the
field is for, and the first reader it has ever had.

ChatOps stays unbranded as a **scope decision with a reason**, recorded in
`apps/docs/docs/operations/white-label.md` and in the claim row rather than
left to look pending. The prompt is posted by `services/actions`, and the
bots are `services/slack-bot` and `services/teams-bot`; none can reach the
branding store, which sits behind the API with the tenant session and the
credential vault. The tempting shortcut is a deployment-wide product name in
an environment variable, and it is worse than leaving it alone: branding is
per operator organisation, so one baked-in name is wrong for every
organisation on the deployment except one while reading as configured.

**The design decision worth keeping:** asset bytes live in Postgres and are
served from this deployment. A logo referenced by URL is an outbound request
made by whatever renders it, and for a PDF that renderer is the *server*, so a
customer-supplied address becomes a server-side request forgery primitive. The
test asserts the rendered report contains no external URL at all rather than
asserting the specific attribute is absent.

### D30. Metering is computed, not counted, and that is what makes it testable

The obvious design for 13.3 is a `usage_daily` table incremented as things
happen. Every meter here is instead a `SELECT` against the table that holds
the evidence, evaluated when somebody asks.

The reason is the acceptance itself. "Metering matches row counts in a test"
cannot be demonstrated against a counter table, because the only thing
available to compare it with is the counter. Against a query, the test counts
rows independently and compares, which is the arrangement where a
disagreement can actually surface. It is also the failure this repository has
already paid for twice: `cases_closed_7d` filtered an intermediate status and
`mttr_hours` averaged a column ordinary case work never writes, and both
passed tests that compared a producer against a copy of itself.

The second property a naive implementation gets wrong is day boundaries. The
windows are half-open, the daily series summed is asserted equal to one query
over the whole range, and the fixture puts an alert at exactly 00:00 so a
closed interval would double-count it. `GET /usage/reconciliation` exposes the
same comparison, so an operator disputing a figure can run it against their
own rows rather than taking a test's word for it.

`events_ingested` is in the ClickHouse lake, which is a `full`-profile
service. It reads "not measured" with the reason, in the API response and in
the CSV header, and a test asserts it is not *also* declared as a meter so it
can never be reported as a number.
### D31. A context source too large to capture needs a second kind of freeze, and the freeze has to report what it refused

Recorded because the obvious extension of Phase 1's freeze does not work for
the store Phase 6.3 adds, and the way it fails is silent.

The first three context stores are small: a tenant's organisation-memory
statements, its outcome priors, its active skills. A replay captures each one
whole before the test window runs, `capture_context` drops what post-dates the
split, and the method note publishes what was kept and what was dropped.

A knowledge base cannot work that way. It is queried per alert, and the corpus
can hold every document a SOC has ever written, so there is nothing sensible
to capture up front. The freeze is therefore a **parameter**: the frozen
reader passes `split_at` as an `as_of`, the store applies the predicate, and
the reader accumulates what came back.

Three judgements in that, each with its own silent failure.

**The caller must not be able to supply the instant.** The worker knows the
alert and nothing about the split, which is exactly the division that keeps a
replay honest. A protocol method that accepted `as_of` would be one a caller
could forget to pass, and the replay would then read live behind a method note
still saying "frozen". `check_triage_context_freeze.py` refuses a cutoff
source whose protocol method takes any parameter that could be a cutoff.

**The freeze has to report what it refused.** A cutoff that matched nothing
and a cutoff that threw away fifty documents return the same empty list. So
the route returns `excluded_after_cutoff` beside the rows, and the reader
publishes `runbooks_dropped_after_split` alongside `runbooks_frozen`, which is
the same pair D27's fix made the snapshot half publish and for the same
reason: a note that says only what survived is not evidence.

**A store that ignores the parameter returns a well-formed reply.** Unlike a
captured set, where `capture_context` is the only thing that could have
filtered, a cutoff depends on a server honouring a predicate. The only
evidence is the instant echoed back, so an absent echo is counted as
`runbooks_cutoff_not_honoured` rather than rounded down to a clean read.

Two things from building the gate and its proof.

The freeze kind is **declared**, in `CONTEXT_FREEZE_KINDS`, and the gate reads
that table rather than inferring a kind from a method name. That alone would
have left a hole worth more than the table: reclassifying a cutoff source as
`snapshot` makes the weaker rule apply and the gate passes. So a snapshot
source's frozen implementation must **await nothing**, which is true of a
captured set by construction and false of anything reaching a store. The two
rules together mean the classification cannot be changed to whichever one the
implementation happens to satisfy.

The proof harness needed proving first. Its first version reported twelve
clean catches over an empty directory: the copy step had failed and the gate
was refusing an empty tree, which is a refusal for the right reason about the
wrong thing. It now verifies the unmodified copy **passes** before injecting
anything, and requires each failure message to name the fault under test. The
same shape caught a second and worse instance in the live-Postgres test, which
formatted the retrieval SQL with its own copy of the cutoff clause and
therefore kept passing after the clause was deleted from the route. A test
comparing a producer against a copy of itself, which this file has now
recorded three times. The builder is a function with two callers.

One adjacent defect the work surfaced, worth recording because the symptom
named the wrong subsystem. `POST /kb/query` returned 503 "Database error" for
every request naming a `doc_kinds` filter, and the fault was never near the
database: SQLAlchemy's `text()` skips a parameter name followed by a colon so
the Postgres `::` cast is not mistaken for one, so `:kinds::text[]` declared
no parameter and `.bindparams(kinds=...)` raised before any statement was
sent. The retrieval route had copied the spelling; a test for the new route is
what found both.
