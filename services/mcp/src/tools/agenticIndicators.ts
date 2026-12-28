/**
 * Record an AI attack agent's addresses as indicators.
 *
 * The one agentic tool that writes, kept apart from the reads in
 * agentic.ts so that module stays provably read-only. It only adds: the
 * API upserts the addresses fusion saw the actor attack from into the
 * tenant's own indicator store, tagged agentic-offensive-framework, keeps
 * the higher confidence of an existing row, and writes an audit entry in
 * the same transaction. It never blocks, contains or touches the estate;
 * that stays a governed response action. Needs threat_intel:write.
 */
import { z } from "zod";

import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

const PromoteAgenticActorSchema = z
  .object({
    actor_key: z
      .string()
      .regex(/^(fp:[0-9a-f]{8,64}|ip:[0-9A-Fa-f:.]{2,45})$/, "an actor key from aisoc_list_agentic_actors")
      .describe("The actor_key from aisoc_list_agentic_actors."),
    hours: z
      .number()
      .int()
      .min(1)
      .max(720)
      .default(24)
      .describe("Window in hours (1-720) in which the actor must have caused an alert."),
  })
  .strict();

export const promoteAgenticActorIndicatorsTool: ToolDefinition<typeof PromoteAgenticActorSchema> = {
  metadata: {
    name: "aisoc_promote_agentic_actor_indicators",
    description:
      "Record the addresses one AI attack agent attacked from as indicators, tagged agentic-offensive-framework, so they match future traffic and share over TAXII. Additive, audited and safe to repeat. Blocks nothing.",
    inputSchema: zodToJsonSchema(PromoteAgenticActorSchema),
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: PromoteAgenticActorSchema,
  async handle(ctx, args) {
    return json(
      await ctx.client.post<unknown>(`/api/v1/agentic/actors/${encodeURIComponent(args.actor_key)}/indicators`, undefined, {
        query: { hours: String(args.hours) },
      }),
    );
  },
};
