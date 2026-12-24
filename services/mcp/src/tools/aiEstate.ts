import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_aisoc_agents_observed
// ---------------------------------------------------------------------------
//
// AiSOC's own agents report every model and tool call to ingest as AI runtime
// telemetry, so the same rule pack that watches a customer's agents watches
// these. This reads back what that produced: the agents seen, what they
// called, and the alerts raised on them.

const AisocAgentsObservedSchema = z
  .object({
    limit: z.number().int().min(1).max(100).default(20).describe("How many recent alerts to return."),
  })
  .strict();

export const aisocAgentsObservedTool: ToolDefinition<typeof AisocAgentsObservedSchema> = {
  metadata: {
    name: "aisoc_aisoc_agents_observed",
    description:
      "AiSOC's own agents as its AI runtime rules see them: each agent seen, the models and tools it called, and the alerts raised on its calls (a credential sent in a prompt, a refused tool call). Says so when nothing has been seen yet.",
    inputSchema: zodToJsonSchema(AisocAgentsObservedSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: AisocAgentsObservedSchema,
  async handle(ctx, args) {
    return json(await ctx.client.get<unknown>("/api/v1/ai-security/aisoc-agents", { query: { limit: args.limit } }));
  },
};
