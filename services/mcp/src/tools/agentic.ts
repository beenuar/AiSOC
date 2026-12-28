/**
 * AI attack agents: the sources fusion's tempo tracker measured running an
 * agent's loop against the estate, and the alerts each one caused.
 *
 * Read-only, like everything an agent explaining a finding needs: who the
 * actor is, why it was classified as it was, and which stories it ran.
 * Containing an actor is a governed response action, never an MCP read.
 */
import { z } from "zod";

import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

// ---------------------------------------------------------------------------
// aisoc_list_agentic_actors
// ---------------------------------------------------------------------------

const ListAgenticActorsSchema = z
  .object({
    hours: z.number().int().min(1).max(720).default(24).describe("Look-back window in hours (1-720)."),
    mode: z
      .enum(["agentic", "automated", "unknown"])
      .optional()
      .describe("Only sources classified this way. Agentic means the source adapted; automated means only fast."),
  })
  .strict();

export const listAgenticActorsTool: ToolDefinition<typeof ListAgenticActorsSchema> = {
  metadata: {
    name: "aisoc_list_agentic_actors",
    description:
      "Sources whose requests show an AI attack agent's tempo, agentic first: the signals behind each classification, the addresses behind one fingerprint, blocked payloads retried in a new form, and machine-speed stories.",
    inputSchema: zodToJsonSchema(ListAgenticActorsSchema),
    annotations: READ_ONLY,
  },
  schema: ListAgenticActorsSchema,
  async handle(ctx, args) {
    const query: Record<string, string> = { hours: String(args.hours) };
    if (args.mode) query.mode = args.mode;
    return json(await ctx.client.get<unknown>("/api/v1/agentic/actors", { query }));
  },
};

// ---------------------------------------------------------------------------
// aisoc_agentic_actor_alerts
// ---------------------------------------------------------------------------

const AgenticActorAlertsSchema = z
  .object({
    actor_key: z
      .string()
      .regex(/^(fp:[0-9a-f]{8,64}|ip:[0-9A-Fa-f:.]{2,45})$/, "an actor key from aisoc_list_agentic_actors")
      .describe("The actor_key from aisoc_list_agentic_actors."),
    hours: z.number().int().min(1).max(720).default(24).describe("Look-back window in hours (1-720)."),
  })
  .strict();

export const agenticActorAlertsTool: ToolDefinition<typeof AgenticActorAlertsSchema> = {
  metadata: {
    name: "aisoc_agentic_actor_alerts",
    description:
      "Every alert one AI attack agent caused in the window, newest first, with the attack story and stage each joined and whether the story moved at machine speed.",
    inputSchema: zodToJsonSchema(AgenticActorAlertsSchema),
    annotations: READ_ONLY,
  },
  schema: AgenticActorAlertsSchema,
  async handle(ctx, args) {
    return json(
      await ctx.client.get<unknown>(`/api/v1/agentic/actors/${encodeURIComponent(args.actor_key)}/alerts`, {
        query: { hours: String(args.hours) },
      }),
    );
  },
};

// ---------------------------------------------------------------------------
// aisoc_agentic_actor_timeline
// ---------------------------------------------------------------------------

const AgenticActorTimelineSchema = z
  .object({
    actor_key: z
      .string()
      .regex(/^(fp:[0-9a-f]{8,64}|ip:[0-9A-Fa-f:.]{2,45})$/, "an actor key from aisoc_list_agentic_actors")
      .describe("The actor_key from aisoc_list_agentic_actors."),
    hours: z.number().int().min(1).max(720).default(72).describe("Look-back window in hours (1-720)."),
  })
  .strict();

export const agenticActorTimelineTool: ToolDefinition<typeof AgenticActorTimelineSchema> = {
  metadata: {
    name: "aisoc_agentic_actor_timeline",
    description:
      "One AI attack agent's actions and our responses (containment, blocks, edge rules, decoy touches) on one clock, with how fast it was contained and how far it got first. Read-only.",
    inputSchema: zodToJsonSchema(AgenticActorTimelineSchema),
    annotations: READ_ONLY,
  },
  schema: AgenticActorTimelineSchema,
  async handle(ctx, args) {
    return json(
      await ctx.client.get<unknown>(`/api/v1/agentic/actors/${encodeURIComponent(args.actor_key)}/timeline`, {
        query: { hours: String(args.hours) },
      }),
    );
  },
};

// ---------------------------------------------------------------------------
// aisoc_agentic_verdict
// ---------------------------------------------------------------------------

const AgenticVerdictSchema = z
  .object({
    actor_key: z
      .string()
      .regex(/^(fp:[0-9a-f]{8,64}|ip:[0-9A-Fa-f:.]{2,45})$/, "an actor key from aisoc_list_agentic_actors")
      .optional()
      .describe("The actor_key from aisoc_list_agentic_actors. Give this or alert_id, not both."),
    alert_id: z.string().uuid().optional().describe("An alert id. Give this or actor_key, not both."),
    hours: z.number().int().min(1).max(720).default(72).describe("Look-back window in hours for an actor (1-720)."),
  })
  .strict()
  .refine((v) => Boolean(v.actor_key) !== Boolean(v.alert_id), { message: "give exactly one of actor_key or alert_id" });

export const agenticVerdictTool: ToolDefinition<typeof AgenticVerdictSchema> = {
  metadata: {
    name: "aisoc_agentic_verdict",
    description:
      "Is this an AI agent? For one actor or the source of one alert: ai_agent, likely_ai_agent, automated, inconclusive or authorised_test, with a confidence, the evidence for and against, and what would change it. Read-only.",
    inputSchema: zodToJsonSchema(AgenticVerdictSchema),
    annotations: READ_ONLY,
  },
  schema: AgenticVerdictSchema,
  async handle(ctx, args) {
    if (args.alert_id) {
      return json(await ctx.client.get<unknown>(`/api/v1/agentic/alerts/${encodeURIComponent(args.alert_id)}/verdict`));
    }
    return json(
      await ctx.client.get<unknown>(`/api/v1/agentic/actors/${encodeURIComponent(args.actor_key as string)}/verdict`, {
        query: { hours: String(args.hours) },
      }),
    );
  },
};

// ---------------------------------------------------------------------------
// aisoc_agentic_portfolio_clusters
// ---------------------------------------------------------------------------

const AgenticPortfolioClustersSchema = z
  .object({
    hours: z.number().int().min(1).max(720).default(168).describe("Look-back window in hours (1-720)."),
    min_customers: z.number().int().min(1).max(1000).default(2).describe("Only agents seen in at least this many customers."),
  })
  .strict();

export const agenticPortfolioClustersTool: ToolDefinition<typeof AgenticPortfolioClustersSchema> = {
  metadata: {
    name: "aisoc_agentic_portfolio_clusters",
    description:
      "For an MSSP operator: one AI attack agent across the customers you manage, in the order it reached them, and the customers it has not reached yet. Scoped to the caller's own portfolio; 403 for anyone outside an operator organisation. Read-only.",
    inputSchema: zodToJsonSchema(AgenticPortfolioClustersSchema),
    annotations: READ_ONLY,
  },
  schema: AgenticPortfolioClustersSchema,
  async handle(ctx, args) {
    return json(
      await ctx.client.get<unknown>("/api/v1/mssp/portfolio/agentic-clusters", {
        query: { hours: String(args.hours), min_tenants: String(args.min_customers) },
      }),
    );
  },
};

// ---------------------------------------------------------------------------
// aisoc_agentic_briefing
// ---------------------------------------------------------------------------

const AgenticBriefingSchema = z
  .object({
    days: z.number().int().min(1).max(90).default(7).describe("Period in days (1-90)."),
  })
  .strict();

export const agenticBriefingTool: ToolDefinition<typeof AgenticBriefingSchema> = {
  metadata: {
    name: "aisoc_agentic_briefing",
    description:
      "Executive briefing on AI attack agents: how many, contained and how fast, what an agent reaches first, our own AI tools, and the decisions the facts support, as data and markdown. Read-only.",
    inputSchema: zodToJsonSchema(AgenticBriefingSchema),
    annotations: READ_ONLY,
  },
  schema: AgenticBriefingSchema,
  async handle(ctx, args) {
    return json(await ctx.client.get<unknown>("/api/v1/agentic/briefing", { query: { days: String(args.days) } }));
  },
};

// ---------------------------------------------------------------------------
// aisoc_agentic_maturity
// ---------------------------------------------------------------------------

const AgenticMaturitySchema = z.object({}).strict();

export const agenticMaturityTool: ToolDefinition<typeof AgenticMaturitySchema> = {
  metadata: {
    name: "aisoc_agentic_maturity",
    description:
      "Readiness against AI attack agents, measured: see, detect, deceive, contain, reduce exposure, govern our own AI, practise. Each with its level, evidence and next step. Read-only.",
    inputSchema: zodToJsonSchema(AgenticMaturitySchema),
    annotations: READ_ONLY,
  },
  schema: AgenticMaturitySchema,
  async handle(ctx) {
    return json(await ctx.client.get<unknown>("/api/v1/agentic/maturity"));
  },
};

// ---------------------------------------------------------------------------
// aisoc_list_agentic_behaviours
// ---------------------------------------------------------------------------

const ListAgenticBehavioursSchema = z
  .object({
    hours: z.number().int().min(1).max(720).default(24).describe("Look-back window in hours (1-720)."),
  })
  .strict();

export const listAgenticBehavioursTool: ToolDefinition<typeof ListAgenticBehavioursSchema> = {
  metadata: {
    name: "aisoc_list_agentic_behaviours",
    description:
      "What AI attack agents did once in, by kind: web shell upgrade chains, tooling installed by a web server, rotating webhook and callback endpoints, first calls to a model API, and credential-and-privilege bursts, each with its count and recent alerts.",
    inputSchema: zodToJsonSchema(ListAgenticBehavioursSchema),
    annotations: READ_ONLY,
  },
  schema: ListAgenticBehavioursSchema,
  async handle(ctx, args) {
    return json(await ctx.client.get<unknown>("/api/v1/agentic/behaviours", { query: { hours: String(args.hours) } }));
  },
};

// ---------------------------------------------------------------------------
// aisoc_agentic_framework_coverage
// ---------------------------------------------------------------------------

const AgenticCoverageSchema = z.object({}).strict();

export const agenticFrameworkCoverageTool: ToolDefinition<typeof AgenticCoverageSchema> = {
  metadata: {
    name: "aisoc_agentic_framework_coverage",
    description:
      "Each agentic offensive framework's documented ATT&CK techniques, and whether a loaded rule or fusion detection names each: covered, indirect (parent only) or gap. Covered does not mean every use is caught.",
    inputSchema: zodToJsonSchema(AgenticCoverageSchema),
    annotations: READ_ONLY,
  },
  schema: AgenticCoverageSchema,
  async handle(ctx) {
    return json(await ctx.client.get<unknown>("/api/v1/agentic/coverage"));
  },
};

// ---------------------------------------------------------------------------
// aisoc_agentic_decoys
// ---------------------------------------------------------------------------

const AgenticDecoysSchema = z
  .object({
    days: z.number().int().min(1).max(365).default(30).describe("Window in days (1-365) for touches."),
  })
  .strict();

export const agenticDecoysTool: ToolDefinition<typeof AgenticDecoysSchema> = {
  metadata: {
    name: "aisoc_agentic_decoys",
    description:
      "Which critical or internet-facing assets have a decoy for AI attack agents beside them, and each decoy's touches, distinct sources, fake wins and rotations. Says when decoys are not deployed.",
    inputSchema: zodToJsonSchema(AgenticDecoysSchema),
    annotations: READ_ONLY,
  },
  schema: AgenticDecoysSchema,
  async handle(ctx, args) {
    return json(await ctx.client.get<unknown>("/api/v1/agentic/decoys", { query: { days: String(args.days) } }));
  },
};


// ---------------------------------------------------------------------------
// aisoc_agentic_containment
//
// Read-only on purpose. Turning a scenario live, or registering a test that
// stands containment down, changes what the platform does to the estate
// without a person in the loop; both stay with an operator in the console or
// the API, where `settings:write` and the audit log apply.
// ---------------------------------------------------------------------------

const AgenticContainmentSchema = z.object({}).strict();

export const agenticContainmentTool: ToolDefinition<typeof AgenticContainmentSchema> = {
  metadata: {
    name: "aisoc_agentic_containment",
    description:
      "Per scenario, whether AI-agent intrusions are contained (off, preview, live) and with what; authorised test windows; each live run's speed against the attacker's pace; and edge rules in place. Read-only.",
    inputSchema: zodToJsonSchema(AgenticContainmentSchema),
    annotations: READ_ONLY,
  },
  schema: AgenticContainmentSchema,
  async handle(ctx) {
    const [policies, tests, tempo, edge] = await Promise.all([
      ctx.client.get<Record<string, unknown>>("/api/v1/agentic/containment"),
      ctx.client.get<Record<string, unknown>>("/api/v1/agentic/authorised-tests"),
      ctx.client.get<Record<string, unknown>>("/api/v1/agentic/containment/tempo", { query: { days: "30" } }),
      ctx.client.get<Record<string, unknown>>("/api/v1/agentic/edge-rules"),
    ]);
    return json({ ...policies, authorised_tests: tests.tests ?? [], tempo, edge_rules: edge.rules ?? [] });
  },
};

// ---------------------------------------------------------------------------
// aisoc_agentic_exposure
// ---------------------------------------------------------------------------

const AgenticExposureSchema = z
  .object({
    limit: z.number().int().min(1).max(500).default(50).describe("How many of the top-ranked assets to return."),
  })
  .strict();

export const agenticExposureTool: ToolDefinition<typeof AgenticExposureSchema> = {
  metadata: {
    name: "aisoc_agentic_exposure",
    description:
      "Internet-facing assets ranked by what an AI attack agent gets from reaching them, every point with its reason, what the missing-login sweep last saw, and the latest attacker's-eye snapshot. Read-only.",
    inputSchema: zodToJsonSchema(AgenticExposureSchema),
    annotations: READ_ONLY,
  },
  schema: AgenticExposureSchema,
  async handle(ctx, args) {
    const [exposure, sweep, view] = await Promise.all([
      ctx.client.get<Record<string, unknown>>("/api/v1/agentic/exposure", { query: { limit: args.limit } }),
      ctx.client.get<Record<string, unknown>>("/api/v1/agentic/auth-sweep"),
      ctx.client.get<Record<string, unknown>>("/api/v1/agentic/attacker-view"),
    ]);
    return json({ ...exposure, auth_sweep: sweep, attacker_view: view });
  },
};

// ---------------------------------------------------------------------------
// aisoc_shadow_apis
//
// Read-only. Declaring an endpoint or importing a document changes what the
// tenant says it serves, which is an operator's call (settings:write).
// ---------------------------------------------------------------------------

const ShadowApisSchema = z
  .object({
    days: z.number().int().min(1).max(30).default(7).describe("How many days of request URLs to read."),
  })
  .strict();

export const shadowApisTool: ToolDefinition<typeof ShadowApisSchema> = {
  metadata: {
    name: "aisoc_shadow_apis",
    description:
      "API endpoints the event lake saw traffic on that the tenant's API inventory does not declare, with requests from AI agents, refusals and sensitive paths. Says not measured when it cannot read. Read-only.",
    inputSchema: zodToJsonSchema(ShadowApisSchema),
    annotations: READ_ONLY,
  },
  schema: ShadowApisSchema,
  async handle(ctx, args) {
    return json(await ctx.client.get<unknown>("/api/v1/agentic/shadow-apis", { query: { days: args.days } }));
  },
};

// ---------------------------------------------------------------------------
// aisoc_exposed_secrets
//
// Read-only. Taking a credential away is an operator action: the console and
// POST /api/v1/agentic/exposed-secrets/contain, under actions:execute.
// ---------------------------------------------------------------------------

const ExposedSecretsSchema = z
  .object({
    org: z
      .string()
      .min(1)
      .max(100)
      .regex(/^[A-Za-z0-9][A-Za-z0-9-]*$/)
      .describe("The GitHub organisation whose secret-scanning alerts to read."),
  })
  .strict();

export const exposedSecretsTool: ToolDefinition<typeof ExposedSecretsSchema> = {
  metadata: {
    name: "aisoc_exposed_secrets",
    description:
      "A GitHub organisation's open secret-scanning alerts, ones an AI agent can reach first (leaked in public, or still accepted), with the verb that takes each away. Secrets are never sent. Read-only.",
    inputSchema: zodToJsonSchema(ExposedSecretsSchema),
    annotations: READ_ONLY,
  },
  schema: ExposedSecretsSchema,
  async handle(ctx, args) {
    return json(await ctx.client.get<unknown>("/api/v1/agentic/exposed-secrets", { query: { org: args.org } }));
  },
};
