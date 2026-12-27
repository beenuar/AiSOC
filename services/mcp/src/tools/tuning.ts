/**
 * Tuning reads: rule exceptions and expected activity.
 *
 * An agent explaining why a finding was or was not raised needs to see the
 * two tenant-owned things that shape that answer: the exceptions on the rule
 * that fired, and the duties triage checks findings against. Both are read
 * here and nothing is written. Creating, changing or deleting either is a
 * console or REST action that records who made it and why; an MCP call has
 * no reason to carry, and `tests/tuning.test.ts` asserts that nothing in this
 * file calls a writing method on the client.
 */
import { z } from "zod";

import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

// ---------------------------------------------------------------------------
// aisoc_list_rule_exceptions
// ---------------------------------------------------------------------------

const ListRuleExceptionsSchema = z
  .object({
    rule_id: z.string().uuid().describe("UUID of a built-in single-event detection rule."),
  })
  .strict();

export const listRuleExceptionsTool: ToolDefinition<typeof ListRuleExceptionsSchema> = {
  metadata: {
    name: "aisoc_list_rule_exceptions",
    description:
      "This tenant's exceptions on one detection rule: each one's exact-match conditions, reason, author, expiry and how many alerts it has suppressed.",
    inputSchema: zodToJsonSchema(ListRuleExceptionsSchema),
    annotations: READ_ONLY,
  },
  schema: ListRuleExceptionsSchema,
  async handle(ctx, args) {
    return json(await ctx.client.get<unknown>(`/api/v1/rules/${args.rule_id}/exceptions`));
  },
};

// ---------------------------------------------------------------------------
// aisoc_list_expected_activity
// ---------------------------------------------------------------------------

const ListExpectedActivitySchema = z.object({}).strict();

export const listExpectedActivityTool: ToolDefinition<typeof ListExpectedActivitySchema> = {
  metadata: {
    name: "aisoc_list_expected_activity",
    description:
      "The duties triage checks findings against: who is expected to do which actions to which targets, from which networks, and until when.",
    inputSchema: zodToJsonSchema(ListExpectedActivitySchema),
    annotations: READ_ONLY,
  },
  schema: ListExpectedActivitySchema,
  async handle(ctx) {
    return json(await ctx.client.get<unknown>("/api/v1/expected-activity"));
  },
};

// ---------------------------------------------------------------------------
// aisoc_preview_expected_activity
// ---------------------------------------------------------------------------

const PreviewExpectedActivitySchema = z
  .object({
    alert_id: z.string().uuid().describe("UUID of a stored alert."),
  })
  .strict();

export const previewExpectedActivityTool: ToolDefinition<typeof PreviewExpectedActivitySchema> = {
  metadata: {
    name: "aisoc_preview_expected_activity",
    description:
      "What triage would record about one stored alert against the duties as they are now. A match is context and never closes or downgrades an alert.",
    inputSchema: zodToJsonSchema(PreviewExpectedActivitySchema),
    annotations: READ_ONLY,
  },
  schema: PreviewExpectedActivitySchema,
  async handle(ctx, args) {
    return json(
      await ctx.client.get<unknown>("/api/v1/expected-activity/preview", { query: { alert_id: args.alert_id } }),
    );
  },
};
