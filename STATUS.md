
## Upstream review round (14-Nov ~09:00 UTC)
beenuar reviewed all five PRs:
- #1873 truncation gate + #1877 search: ACCEPTED, carried authorship-intact
  in #1879/#1880 (he added ruff + regression tests).
- #1875 FP reopen: DECLINED — disposition has no authorship (ledger.py AI
  writes same column); ungoverned FP exclusion = GHSA side door. HE IS RIGHT.
  Local predicate reverted to upstream (05d8e06aa, fusion redeployed).
  Governed resubmit with disposition_source column -> #1884.
- #1874 thinking env: DECLINED as bundled (suppression flip leaked, extra_body
  race at factory ~226, dup compose hunks). Narrow opt-in resubmit -> #1883.
- #1876 prometheus: DECLINED as shipped (credentials_file unprovisioned breaks
  default stack; METRICS_TOKEN env unread by prometheus). He lands ingest
  retarget himself; bearer config resubmit deferred until his lands.
Site prefs moved to local docker-compose.override.yml (gitignored):
MEMORY_SUPPRESSION=0, LLM_THINKING=0. Agents recreated; env verified live.

## Upstream review round (14-Nov ~09:00 UTC)
beenuar reviewed all five PRs:
- #1873 truncation gate + #1877 search: ACCEPTED, carried authorship-intact
  in #1879/#1880 (he added ruff + regression tests).
- #1875 FP reopen: DECLINED — disposition has no authorship (ledger.py AI
  writes same column); ungoverned FP exclusion = GHSA side door. HE IS RIGHT.
  Local predicate reverted to upstream (05d8e06aa, fusion redeployed).
  Governed resubmit with disposition_source column -> #1884.
- #1874 thinking env: DECLINED as bundled (suppression flip leaked, extra_body
  race at factory ~226, dup compose hunks). Narrow opt-in resubmit -> #1883.
- #1876 prometheus: DECLINED as shipped (credentials_file unprovisioned breaks
  default stack; METRICS_TOKEN env unread by prometheus). He lands ingest
  retarget himself; bearer config resubmit deferred until his lands.
Site prefs moved to local docker-compose.override.yml (gitignored):
MEMORY_SUPPRESSION=0, LLM_THINKING=0. Agents recreated; env verified live.

## Code home moved GitHub -> Bitbucket (14-Nov ~11:30 UTC)
- Canonical repo now git@bitbucket.org:lsg-group-bitbucket/AiSOC.git (origin).
- Full history pushed: all fork branches + 55 tags, SHAs verified vs GitHub.
- bbcloud key installed on fra-hq-soc-01 (~/.ssh/bbcloud, ssh.config entry).
- github remote kept (alexmateescu fork) ONLY until #1883/#1884 settle;
  upstream PRs continue from those branches. After fork deletion, future
  upstream contributions push branches to github remote recreated or via patch.
- GitHub fork deletion: pending #1883/#1884 merge/close (Alexandru).
- PR import/main-from-github -> master MERGED (fast-forward via graft commit
  d7a3c317a: first-parent = full fork history, second parent = empty init).
  master verified == d7a3c317a, ancestor e8b28aa0b intact. Import branch deleted.
  Local default renamed master, tracks origin/master. Code home = Bitbucket.

## Upstream sync 2eb69d638 -> BB (14-Nov ~13:00 UTC)
- Merged 25 upstream commits (all our work landed upstream: #1879 truncation
  gate, #1880 search, #1889 thinking knob w/ composition fix, #1888 governed
  FP reopen + NULL-safe predicate 40f071f63, #1887 prometheus bearer).
- Conflicts resolved taking upstream: ruff-format override_learning; NULL-safe
  IS DISTINCT FROM predicate (our HEAD form silently killed all reopens on
  NULL disposition — his live-suite catch, correct).
- Merge commit 707d65ffb; BB master protected -> branch sync/upstream-20261114
  opened as PR #3 (merge: no squash). api/fusion/agents rebuilt+redeployed,
  readyz 200, predicate + knob verified live in containers.

## Upstream sync 2eb69d638 -> BB (14-Nov ~13:00 UTC)
- Merged 25 upstream commits (all our work landed upstream: #1879 truncation
  gate, #1880 search, #1889 thinking knob w/ composition fix, #1888 governed
  FP reopen + NULL-safe predicate, #1887 prometheus bearer).
- Conflicts resolved taking upstream (NULL-safe IS DISTINCT FROM predicate;
  ruff format). Merge commit 3f7437587.
- Migration 161 applied manually (column + registry row verified). Legacy
  dispositions (10559) left NULL per upstream intent: unknown provenance is
  NOT durable — old analyst FP marks behave reopenable until re-marked; new
  verdicts stamp correctly. api/fusion/agents rebuilt, readyz 200, predicate
  + thinking knob verified live. PR #2/#3 pending on BB (master protected).


## SEC batch-1 fixes shipped (15-Nov, 'go. fix them')
- Upstream PRs: #1901 (SEC-2+SEC-15+NC-7, supersedes #1899), #1900 (NC-3 principal default).
- Fix content: demo seed refused outside dev envs; threatintel actor gate fails closed (503)
  w/ explicit opt-in flag; ensure_env generates AISOC_THREATINTEL_SERVICE_TOKEN;
  ACTIONS_REQUIRE_PRINCIPAL default True w/ documented opt-out.
- Tests: api 11 passed, threatintel auth 7 passed, actions authz 12 passed (product containers).
- DEPLOYMENT GAP FOUND: product images bake app code (no bind mounts) — live aisoc-threatintel
  still serves /api/v1/actors/* OPEN until #1901 merges to master and we rebuild.
  .env token injected + threatintel recreated (gate inert until image carries fix).
- BB branch sync/sec-batch1 pushed; PR open via UI link (no app-password in vault).
- Next: merge #1901 -> rebuild threatintel+api on fra-hq-soc-01 -> re-verify gate closed.
  Then Batch A remainder upstream: SEC-1 osquery authz, NC-4 SSRF wiring, NC-6 href sanitize.

## Security report remediation — Batch A complete (2026-11-16)

Branch `fix/sec-batchA-remaining` (d53821532, BB):
- SEC-1  osquery-tls: require_mutation_role on packs assign/remove + distributed_enqueue. Viewer credentials can no longer enqueue SQL fleet-wide. 3 tests (suite: 53 passed).
- NC-4   api llm_resolver: tenant-contributed base_url gated against AISOC_AIRGAP_ALLOWLIST when configured. 2 tests passed.
- NC-6   web ExplainDrawer: safeExternalHref — https-only hrefs on MITRE cards.

Batch A complete (with earlier sec-batch1 merge): SEC-2, SEC-15, NC-3, NC-7, SEC-1, NC-4, NC-6.

Batch B triage (re-validated against live tree, no fix needed):
- SEC-4/5 inbound webhooks: ingest Go auth (ingestauth fail-closed, HMAC check hardened), inbox_itsm optional HMAC + tenant-bound token, slack-bot refuses boot without signature verification, teams-bot verifies HMAC+freshness.
- SEC-10 mobile tokens: expo-secure-store (Keychain/keystore), AsyncStorage never used for tokens.
- SEC-17 api keys: hashed at rest (hashed_key column), raw shown once.

Remaining: Batch C mediums/lows — mostly scanner noise or docs; review list on request.

## Batch C — mutation-role gates on agent triggers + purple-team runs (2026-11-16)

Branch `fix/sec-batchC-role-gates` @ 9319290cc, pushed to BB.
PR: https://bitbucket.org/lsg-group-bitbucket/AiSOC/pull-requests/new?source=fix%2Fsec-batchC-role-gates&dest=master

Gated (require_mutation_role = admin|platform_admin, same set as SEC-1 osquery gate):
- agents  POST /api/v1/agent-runs   (start investigation; before background dispatch)
- agents  POST /api/v1/hunt         (NL hunt; before LLM model construction)
- p-team  POST /api/v1/purple-team/atomics/run
- p-team  POST /api/v1/purple-team/caldera/run  (before Caldera call)

Already gated (no change needed): playbooks (_require_role), fusion feedback
(_require_role), honeytokens/purple-team router-level service auth.

Live probes (fra-hq-soc-01, rebuilt+recreated agents/purple-team):
- viewer console token -> 403 "role 'viewer' may not trigger this operation"
- admin console token  -> 200 (hunt, agent-runs)

Note: all purple-team routes sit behind router-level require_service_auth
(internal service tokens, role="" -> refused by the new gate). Console does
not reach them directly today; the endpoint-level gate is defense in depth.

Tests: services/{agents,purple-team}/tests/test_mutation_role_gate.py
(5 passed / 3 passed in aisoc-apitest harness).

Still open: OPENAI_API_KEY placeholder -> /v1/embeddings 401 (RAG inert);
AISOC_REALTIME_JWT_SECRET absent from .env.


## Batch D — SEC-8 / SEC-4 / SEC-9 / SEC-12 (2026-11-16)
Branch `fix/sec-batchD-throttle-redos-mesh` @ d17fae8b5, pushed to BB.
PR: https://bitbucket.org/lsg-group-bitbucket/AiSOC/pull-requests/new?source=fix%2Fsec-batchD-throttle-redos-mesh&dest=master

- SEC-8 MFA throttle: /auth/mfa/verify + /webauthn/verify consult LoginThrottle,
  scoped mfa-account:<id> (no collision with login's email key). Leaked challenge
  token no longer buys unthrottled TOTP sweep. 3 tests.
- SEC-4 ReDoS: rule_engine swaps stdlib re -> `regex` engine, every .search()
  bounded by AISOC_REGEX_TIMEOUT_SECONDS (default 2s), fails closed. Proven live:
  `(a|a)*$` @ 64 chars = stdlib hang (>6s) vs bounded return at 2.01s.
  regex added to main poetry group, lock re-resolved + hash-verified, export
  carries it -> api image rebuild bakes it. 4 tests.
- SEC-9 mesh writes: /v1/sightings + /signatures + /opt-out behind shared bearer
  (vendored service_auth, SERVICE_NAME=MESH); reads open by design (k-anon+PSI).
  opt-out now needs the instance's own Ed25519 sig over fixed domain string.
  AISOC_MESH_SERVICE_TOKEN wired via ensure_env.py + .env.example; generated in
  host .env. mesh service not in compose (dormant) -> preemptive gate, future-proof.
  2 new route tests + updated opt-out cases; mesh suite: 14 passed.
- SEC-12 API-key elevation: documented intent at _resolve_api_key (elevation is a
  person's temporary widening; must not leak into long-lived mint-time-scoped keys).
  No functional change.

DEPLOY GAP: api image rebuild required to bake SEC-4 (regex) + SEC-8; mesh not
deployed. `docker compose build api && up -d --force-recreate api` after merge.
