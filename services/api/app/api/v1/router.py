"""API v1 router aggregating all endpoint modules."""

from fastapi import APIRouter

from app.api.v1.endpoints import (
    a2a,
    access_conditions,
    access_review,
    action_undo,
    admin_users,
    agent_tools,
    agentic,
    agents,
    ai_assets,
    ai_chat_compliance,
    ai_threat_coverage,
    airgap,
    aisoc_agents_observed,
    alert_explain,
    alert_writeback,
    alerts,
    api_keys,
    approvals,
    assets,
    attack_chain,
    audit,
    auth,
    autonomy_policy,
    branding,
    business_context,
    campaigns,
    case_depth,
    case_shares,
    cases,
    community,
    community_precision,
    compliance,
    compliance_framework,
    connectors,
    costs,
    data_lifecycle,
    deployment,
    detection_compat,
    detection_proposals,
    detection_rules,
    drill_targets,
    easm,
    effective_permissions,
    elevation,
    email_approval,
    evaluations,
    execution_switches,
    expected_activity,
    federated,
    feedback,
    forensics,
    fusion,
    graph,
    graph_ws,
    health,
    host_inventory,
    hunt_reports,
    hunts,
    identity_graph,
    identity_resolution,
    identity_timeline,
    inbox,
    inbox_itsm,
    insider_threat,
    insights,
    intel_actions,
    intel_feed_value,
    investigations,
    kill_switch,
    knowledge_base,
    lake,
    learning_curve,
    live_actions,
    llm_credentials,
    llm_status,
    marketplace,
    mcp_access,
    mcp_gateway,
    mcp_servers,
    metrics,
    mfa,
    mssp,
    nl_detection,
    nl_query,
    oauth,
    onboarding,
    oncall,
    operating_model,
    outbound_webhooks,
    passkeys,
    performance,
    phishing,
    playbook_steps,
    playbooks,
    plugins,
    posture,
    push,
    rbac,
    realtime,
    regulatory_clocks,
    remediation,
    replay,
    report_builder,
    reports,
    residency,
    response_schedule,
    retro_hunts,
    rule_tuning,
    sandbox,
    saved_hunts,
    saved_views,
    scim_tokens,
    security_lake,
    semantic_memory,
    siem_content,
    sla,
    slack_notifications,
    software_inventory,
    source_volume,
    sso_connections,
    stix_taxii,
    system,
    taxii,
    teams_notifications,
    tenant_provision,
    tenant_skills,
    tenants,
    threat_informed,
    threat_intel,
    training,
    translation,
    triage_questions,
    usage,
    verification_policies,
    vuln_intel,
    waitlist,
    war_rooms,
    workload_identities,
)

api_router = APIRouter(prefix="/api/v1")

api_router.include_router(auth.router)
# The second factor. `auth.login` answers 202 with a challenge when a
# factor is outstanding, and every route that resolves one lives here —
# so without this include a correct password reaches a challenge that
# nothing can answer.
api_router.include_router(mfa.router)
api_router.include_router(api_keys.router)
api_router.include_router(alerts.router)
# Structured AI explainer (POST /alerts/{id}/explain) — single-shot
# JSON envelope counterpart to the agent service's NDJSON stream.
api_router.include_router(alert_explain.router)
# Two-way SIEM loop (POST /alerts/{id}/source-writeback) — AiSOC's verdict
# written back onto the notable / signal / offense that raised the alert.
# Dry-run by default; AISOC_SIEM_WRITEBACK_EXECUTE opts in to the vendor call.
api_router.include_router(alert_writeback.router)
api_router.include_router(cases.router)
api_router.include_router(regulatory_clocks.router)
api_router.include_router(campaigns.router)
api_router.include_router(agentic.router)
# Depth 9.3 (parity 5.6 remainder): alert and case merge, bulk triage,
# tenant custom fields and per-analyst workload. Its own prefix rather
# than hanging off /alerts and /cases, because a path parameter compiles
# to `[^/]+` and `/alerts/merge` beside `/alerts/{alert_id}` is the exact
# shape that had `GET /{hunt_id}` swallowing its sibling `/runs`.
api_router.include_router(case_depth.router)
# Attack-chain timeline (T3.3 — v8.0 parallel team plan).
# Backs the attack-chain view in apps/web/src/components/cases/CaseWorkspace.tsx with a
# ranked timeline (graph-distance + temporal proximity + risk overlap)
# of every alert that shares an entity with the case's seed alert,
# plus the side-by-side entity graph the right column renders.
api_router.include_router(attack_chain.router)
api_router.include_router(connectors.router)
# Hosted OAuth one-click for connectors (Workstream 2 of AI Stack plan).
# /oauth/start mints a state nonce + 302 to the provider; /oauth/callback
# swaps the code, encrypts tokens via the credential vault, and lands the
# operator back on /onboarding.
api_router.include_router(oauth.router)
# The setup wizard the console shows a first-run tenant instead of an
# empty dashboard, plus the sample-data button it offers an evaluator who
# does not yet have credentials for anything.
api_router.include_router(onboarding.router, prefix="/onboarding", tags=["onboarding"])
api_router.include_router(tenants.router)
api_router.include_router(usage.router)
api_router.include_router(source_volume.router)
api_router.include_router(detection_rules.router)
# What a purple-team drill should exercise first, from this tenant's own
# incidents, alerts and external exposure.
api_router.include_router(drill_targets.router)
api_router.include_router(ai_threat_coverage.router)
# Coverage gaps ranked by the threat actors that target this tenant's
# sectors and countries, and the profile that says which those are.
api_router.include_router(threat_informed.router)
# Frontend-shape facade: /api/v1/detection/rules + /api/v1/detection/test
api_router.include_router(detection_compat.router)
api_router.include_router(detection_proposals.router)
# Detection rule tuning workbench — PR-6 (W8) v1.5 console plan.
# /detection/tuning projects every rule into actionable suggestions
# (disable / suppress / raise_threshold / tune_confidence / review_stale)
# scored from rule.fp_rate + total_hits + confidence + last_triggered.
# Mutations stamp suppression_config and write detection.tuning.* audit log.
api_router.include_router(rule_tuning.router)
api_router.include_router(federated.router)
# The typed surface an investigation agent reaches a customer's SIEM, EDR,
# IdP and cloud audit trail through. Deliberately beside `federated`: it
# reuses that endpoint's fan-out rather than building a second one, and adds
# the typed query, the per-tenant advertisement and the caps an agent needs
# and a console does not.
api_router.include_router(agent_tools.router)
api_router.include_router(graph.router)
api_router.include_router(playbooks.router)
# One playbook step, graded on its own capability, through the same governed
# dispatch a manually-approved action takes. The engine has no vault and no
# tenant session, so this is where a step turns into a real vendor call.
api_router.include_router(playbook_steps.router)
api_router.include_router(plugins.router)
api_router.include_router(community.router)
api_router.include_router(marketplace.router)
api_router.include_router(mcp_servers.router)
# Depth 9.1 (parity 6.6): the *inbound* MCP surface. `mcp_servers` above is
# the outbound registry -- third-party servers the agent may call. These
# routes are the authority behind AiSOC's own MCP server once it is on the
# network: per-tenant tool grants, an approval queue for anything that is
# not a read, and the audit row for every call including the reads.
api_router.include_router(mcp_access.router)
# Depth 9.2 (parity 6.5): vector recall over past cases, runbooks and
# institutional memory, every hit carrying an author, a source, a scope,
# an expiry and a state. `knowledge_base` above is the full-text half and
# stays: the two answer differently-shaped questions and the recall score
# in `scripts/score_memory_recall.py` measures exactly that difference.
api_router.include_router(semantic_memory.router)
# Gap-closure Phase 6.1 and 6.2: tenant-authored investigation skills:
# authored in YAML, validated against the tools this tenant's agent can
# actually call, backtested through the Phase 1 replay with and without the
# skill, and only then activated. The agents service resolves the active set
# on the path of an investigation.
api_router.include_router(tenant_skills.router)
api_router.include_router(rbac.router)
# Depth 8.2 — the three tables migration 087 created and nothing read.
# Enforcement is not here: elevation and conditions are applied inside
# `CurrentUser.require_permission`, which is the single permission path.
# These routers administer the rows that path reads.
api_router.include_router(elevation.router)
api_router.include_router(access_conditions.router)
api_router.include_router(workload_identities.router)
api_router.include_router(admin_users.router)
api_router.include_router(audit.router)
api_router.include_router(branding.router)
api_router.include_router(compliance.router)
# After `compliance.router`, deliberately. The per-framework routes are
# `/{framework}`, which compiles to `[^/]+` and would swallow the sibling
# literals `/frameworks`, `/evidence` and `/report` if it matched first.
api_router.include_router(compliance_framework.router)
api_router.include_router(metrics.router)
# Pipeline health snapshot — v1.5 SOC Console parity.
# /health/pipeline returns the 5-stage ingest→normalize→fuse→correlate→alert
# strip with {backlog, p95_latency_ms, error_rate, status} per row, sharing
# the PipelineHealth schema declared in endpoints/metrics.py so the funnel
# and pipeline-health widgets on /dashboard speak the same language.
api_router.include_router(health.router)
# SOC Insights aggregator (T3.1 — v8.0 parallel team plan).
# Backs apps/web/src/app/(app)/dashboards/soc-insights/page.tsx with a
# single deterministic payload (7 tiles + sparklines + delta vs the
# preceding window) so the dashboard can render in one round trip.
api_router.include_router(insights.router)
api_router.include_router(sla.router)
api_router.include_router(software_inventory.router)
api_router.include_router(host_inventory.router)
api_router.include_router(investigations.router)
api_router.include_router(kill_switch.router)

# Public investigation-replay publishing — v8 W3.
# /ledger/{run_id}/publish[/preview] (auth) turns a tenant-private ledger into
# an immutable, redacted snapshot; /r/{slug} serves it publicly (no auth,
# non-RLS by design — the data is post-redaction and non-identifying) for the
# tryaisoc.com/r/<slug> replay page. Only the redacted snapshot is stored.
api_router.include_router(replay.router)
api_router.include_router(replay.public_router)
# Effective permissions resolver (T3.2 — v8.0 parallel team plan).
# Resolves "what can principal X actually do?" across AWS / Azure / GCP /
# Okta / Google Workspace and caches the result as :EFFECTIVE_PERMISSION
# edges in Neo4j. Backs apps/web/src/app/(app)/identity/permissions.
api_router.include_router(access_review.router)
api_router.include_router(effective_permissions.router)

# Signed email-approval links (T3.6). Unauthenticated by necessity — the
# recipient is in a mail client, not a session — so the HMAC token is the
# credential. `app/services/email_approval.py` had minted URLs pointing at
# /v1/actions/email-decide, which no router served, so every approve and deny
# button in a rendered email linked to a 404.
#
# Registered before the undo route so the literal /actions/email-decide
# segment is matched ahead of /actions/{action_id}/... parameters.
api_router.include_router(email_approval.router)

# Reversal of a completed response action: resolves the tenant's stored
# integration server-side and drives the actions service's governed rollback.
api_router.include_router(action_undo.router)

# Cost dashboard — WS-H1 (buyer-value plan).
# Aggregates LLM spend / token volume from aisoc_run_costs joined with
# investigation_runs, plus action counts from audit_log and BYOK savings
# imputed from public list pricing. Backs apps/web/src/app/(admin)/costs.
api_router.include_router(costs.router)

# Mobile responder PWA (Phase 4B)
api_router.include_router(push.router)
api_router.include_router(oncall.router)
api_router.include_router(siem_content.router)
api_router.include_router(execution_switches.router)
api_router.include_router(slack_notifications.router)
api_router.include_router(teams_notifications.router)
api_router.include_router(operating_model.router)
api_router.include_router(approvals.router)
# Forensic collection on a case: the plan, the request (an approval), and the
# read-back of what the collection found.
api_router.include_router(forensics.router)
api_router.include_router(outbound_webhooks.router)
api_router.include_router(passkeys.router)

# The live-action registry, proxied for the browser. Upstream it sits behind
# a service token, so before this every route that answers "what can AiSOC do
# to my estate" was reachable only by another service. Discovery and dry-run
# only: a live dispatch goes through the approval path so an approver is
# bound to it.
api_router.include_router(live_actions.router)

# Per-user saved views — WS-F3 (analyst quality-of-life).
# Backs the saved-views menu on Alerts/Cases/Investigations/Playbooks
# list pages. Per-user-per-tenant CRUD; tenant scoping via RLS, user
# scoping in the API layer (every query filters on user_id).
api_router.include_router(saved_views.router)
# Administering SCIM credentials, which is a console action. The SCIM
# surface those credentials authenticate is mounted at /scim/v2 in main.py.
api_router.include_router(scim_tokens.router)
api_router.include_router(verification_policies.router)
api_router.include_router(sso_connections.router)

# Wave 3 — operational maturity
api_router.include_router(assets.router)
api_router.include_router(mssp.router)
api_router.include_router(insider_threat.router)
api_router.include_router(remediation.router)

# Wave 5 — self-service data lifecycle (retention + custom parsers)
api_router.include_router(data_lifecycle.router)

# Analyst feedback loop
api_router.include_router(feedback.router)
api_router.include_router(learning_curve.router)

# Configurable autonomy guardrails — three-tier per-action confidence (Tier 1.3)
api_router.include_router(autonomy_policy.router)
api_router.include_router(response_schedule.router)
api_router.include_router(triage_questions.router)
api_router.include_router(expected_activity.router)

# Business Context Rules — Track 3, T3.5 (v8.0 parallel team plan).
# YAML rule engine that mutates fused alerts (severity bump, route, suppress,
# tag) before they reach the triage agent. Backs the
# /settings/business-context Monaco editor with a dry-run preview API.
api_router.include_router(business_context.router)

# NL detection authoring (Tier 2)
api_router.include_router(nl_detection.router)

# Closed-loop detection engineering: FP → LLM Sigma draft → DAC proposal (Tier 2)

# Natural-language query → ES|QL / SPL / KQL translation + execution (Tier 2)
api_router.include_router(nl_query.router)

# Identity-centric investigation timeline (Tier 2)
api_router.include_router(identity_timeline.router)

# Cross-platform detection rule translation: Sigma↔SPL↔KQL↔UDM↔ES|QL (Tier 2)
api_router.include_router(translation.router)

# Hypothesis-driven hunt workbench (Tier 2)
api_router.include_router(hunts.router)

# Saved natural-language hunts — Track 3, T3.4 (`/hunt` NL surface).
# Backs the "Saved hunts" sidebar on the /hunt page. Stores the analyst's
# plain-English question + translator output, optionally on a cron. Tenant-
# shared (every analyst in the tenant sees every saved hunt). Distinct from
# /hunts (above), which is the heavyweight detection-engineer hunt workbench.
api_router.include_router(saved_hunts.router)

# Email-security + phishing-triage workflow (Tier 3)
api_router.include_router(phishing.router)

# File + URL analysis behind one provider contract. Hash lookup is always
# allowed; uploading a customer file is off by default, per tenant per
# provider, and air-gapped mode permits local providers only.
api_router.include_router(sandbox.router)

# Gap-closure Phase 1.4 — replay evaluation: triage measured against this
# tenant's own analysts on their own closed findings. Distinct from
# `replay.router` above, which publishes a redacted ledger to a share link.
api_router.include_router(evaluations.router)

# Knowledge-base + RAG over org docs/runbooks (Tier 3)
api_router.include_router(knowledge_base.router)

# Wave 4 — advanced capabilities
api_router.include_router(taxii.router)
api_router.include_router(taxii.admin_router)
api_router.include_router(threat_intel.router)
api_router.include_router(intel_feed_value.router)
api_router.include_router(vuln_intel.router)
api_router.include_router(posture.router)
api_router.include_router(easm.router)
api_router.include_router(identity_graph.router)
api_router.include_router(identity_resolution.router)
api_router.include_router(reports.router)
# Depth 9.5: a natural-language hunt or a retro-hunt that found something
# becomes a readable, cited report, exportable through the same WeasyPrint
# path the weekly digest already uses.
api_router.include_router(hunt_reports.router)
api_router.include_router(retro_hunts.router)

# Wave 7 — customizable dashboard / report builder
api_router.include_router(report_builder.router)

# Air-gap status snapshot for operators — Tier 3.1 (air-gapped certification)
api_router.include_router(airgap.router)

# LLM provider visibility for the "Deployment & AI" Settings panel.
# Mirrors /airgap/status: read-only env-var snapshot, never returns the
# API key itself. Same code path the egress gate uses, so the indicator
# in the UI cannot drift from runtime behaviour (WS-H2/H4 visibility).
api_router.include_router(llm_status.router)

# BYOK per-tenant LLM credentials — WS-H2 (buyer-value plan).
# Settings-write CRUD over tenant_llm_credentials. The plaintext API key
# is encrypted via the credential vault before it touches Postgres; the
# read path returns has_api_key/last_rotated_at but never the key itself.
# Resolution order at request time is per-tenant row > env-var fallback
# (see llm_status.py + agents/explain.py).
api_router.include_router(llm_credentials.router)

# STIX/TAXII threat intelligence publishing (Tier 4)
api_router.include_router(stix_taxii.router)
# AiSOC findings delivered into the tenant's Amazon Security Lake source.
api_router.include_router(security_lake.router)
# Per-tenant data residency: region, enforcement, destinations, refusals.
api_router.include_router(residency.router)
# Opt-in community rule precision: tenant consent, preview, overlay, collector.
api_router.include_router(community_precision.router)

# Shift handoff and SOC analyst scheduling

# Deployment configuration and air-gap bundle management
api_router.include_router(deployment.router)

# What is actually running here: the build, the commit, and whether the live
# schema matches the migrations this build ships. The route the upgrade
# runbook has always told operators to check.
api_router.include_router(system.router)

# Fusion gateway: proxies to services/fusion when FUSION_URL is set, otherwise
# returns graceful empty payloads so the analyst console renders cleanly.
api_router.include_router(fusion.router)

# Agent-facing tool surface (Workstream 4 of AI Stack plan).
# /agents/tools returns the tenant-scoped, downscope-filtered list of
# (connector instance × capability) pairs the agent layer is allowed to
# invoke. Read-only — actual invocation lives in the agents service.
api_router.include_router(agents.router)

# Universal capture push paths (Workstream 6 of AI Stack plan).
# /inbox/templates + /inbox/tokens manage the per-tenant rotatable inbox
# URLs the wizard's "Push (any vendor)" card hands out. Vendor traffic
# itself terminates at services/ingest, which resolves the token to a
# tenant + template_id and reuses the existing OCSF normalizer.
api_router.include_router(inbox.router)

# Bidirectional ITSM webhook receiver (Workstream 8 of AI Stack plan).
# /inbox/itsm/{tenant_token}/{connector_instance_id} accepts inbound
# Jira / ServiceNow webhooks, resolves the external ticket back to its
# AiSOC case via case_external_refs, and mirrors the status onto
# aisoc_cases. This is the *inbound* counterpart to case_fanout (which
# handles outbound AiSOC → ITSM projection) and is what makes the
# operator's existing ITSM the source of truth for case status.
api_router.include_router(inbox_itsm.router)

# Tenant lake API (Workstream 7 of AI Stack plan).
# /lake/sql executes a tenant-scoped SELECT against the warm tier
# (ClickHouse) after passing through the SQL rewriter, which enforces a
# table allowlist, injects tenant_id predicates, clamps LIMIT, and
# rejects DML/DDL/table-valued functions. /lake/schema returns the
# allowlisted table catalog so operators (and LLM agents) can author
# queries without column-name guesswork.
api_router.include_router(lake.router)

# Managed-instance onboarding — T6.1 (`tryaisoc.com` beta).
# /waitlist exposes the public signup + admin entries CRUD that feeds
# the sales funnel; /admin/tenants promotes approved entries into live
# tenants. Admin endpoints gate on `admin:waitlist` / `admin:tenants`
# (falling back to `settings:write` for tenants whose RBAC rows have
# not been migrated to the granular admin scope yet).
api_router.include_router(waitlist.router)
api_router.include_router(tenant_provision.router)

# Public-facing graph-update WebSocket proxy — T1.4 (v8.0 parallel team plan).
# /graph_ws/stream authenticates the browser's session token, rebinds the
# tenant_id from the resolved user, and proxies to the internal ingest
# broadcaster (AISOC_INGEST_GRAPH_WS_URL). Backs the RealtimeGraph
# Cytoscape view; gates on graph:read.
api_router.include_router(graph_ws.router)

# Short-lived realtime WS/SSE ticket minting — Issue #239.
# POST /realtime/ticket authenticates the browser's session token and mints a
# short-TTL (≤60s), audience-scoped HS256 ticket signed with the shared
# AISOC_REALTIME_JWT_SECRET. The Node realtime service verifies it on every WS
# upgrade and SSE request, deriving the tenant from the verified claim so the
# fan-out edge is no longer unauthenticated.
api_router.include_router(realtime.router)

# Observed AI estate — depth 6.1. /ai-assets reads the inventory the fusion
# recorder writes from the raw-events branch (routes behind ai_estate:read /
# ai_estate:write; deliberately no create route — an inventory a human can
# type into stops answering "what is running that nobody told us about").
# The module shipped in #1303 with no include site, so its three routes were
# unreachable on that branch; mounted here by the merge train.
api_router.include_router(ai_assets.router)
# Sharing a case with outside responders, and the recipient's token-authenticated view.
api_router.include_router(case_shares.router)
api_router.include_router(case_shares.shared_router)
# AiSOC's own agents in the AI estate, watched by the same AI runtime rules
# (services/agents/app/core/self_observation.py).
api_router.include_router(aisoc_agents_observed.router)
# Per-agent MCP tool allow-lists the MCP gateway in packages/aisoc-ai-sdk enforces.
api_router.include_router(mcp_gateway.router)
# Training mode: blind re-runs of closed incidents, scored against what happened.
api_router.include_router(training.router)
# Threat intelligence turned into governed action: leaked credentials, brand impersonation.
api_router.include_router(intel_actions.router)
# A2A, both ways: AiSOC's JSON-RPC endpoint and its registry of outside agents.
api_router.include_router(a2a.router)
api_router.include_router(ai_chat_compliance.router)

# Case war rooms — depth 9.4. One action opens a Slack channel for a case,
# invites the assignees and mirrors the timeline; the sweep worker is started
# in main.py. Same story as ai_assets: #1315 shipped the module with no
# include site, so POST /war-rooms/cases/{id} was unreachable until here.
api_router.include_router(war_rooms.router)

# The scale report, built from the committed performance results. Read-only.
api_router.include_router(performance.router)
