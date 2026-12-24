import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_intel_actions
// ---------------------------------------------------------------------------
//
// What threat intelligence led to: a proposed password reset for leaked
// credentials, or a takedown case for brand impersonation, with the state of
// each. Read-only: the proposals are decided by people in the approval queue.

const IntelActionsSchema = z
  .object({
    limit: z.number().int().min(1).max(500).default(50).describe("How many, newest first."),
  })
  .strict();

export const intelActionsTool: ToolDefinition<typeof IntelActionsSchema> = {
  metadata: {
    name: "aisoc_intel_actions",
    description:
      "What threat intelligence led to in this tenant: password resets proposed for users whose credentials are exposed, and takedown cases opened for domains impersonating the brand, with the source, the evidence and whether each approval or case is still open.",
    inputSchema: zodToJsonSchema(IntelActionsSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: IntelActionsSchema,
  async handle(ctx, args) {
    const [settings, actions] = await Promise.all([
      ctx.client.get<unknown>("/api/v1/intel-actions/settings"),
      ctx.client.get<unknown>("/api/v1/intel-actions", { query: { limit: args.limit } }),
    ]);
    return json({ settings, actions });
  },
};
