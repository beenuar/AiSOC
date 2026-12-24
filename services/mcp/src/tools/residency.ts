import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_residency_posture
// ---------------------------------------------------------------------------
//
// The tenant's data region, whether it is enforced, where each destination
// its data can go sits against it (storage, model endpoints, archive bucket),
// and the refusals made to keep it in region. Read-only: changing the region
// is a settings change made in the console or through the API.

const ResidencySchema = z
  .object({
    limit: z.number().int().min(1).max(500).default(50).describe("How many recent refusals to include."),
  })
  .strict();

export const residencyPostureTool: ToolDefinition<typeof ResidencySchema> = {
  metadata: {
    name: "aisoc_residency_posture",
    description:
      "This tenant's data region and whether it is enforced, where each destination its data can reach sits against it (storage, model endpoints, archive bucket), and the refusals recorded when data would have left the region.",
    inputSchema: zodToJsonSchema(ResidencySchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: ResidencySchema,
  async handle(ctx, args) {
    const [posture, violations] = await Promise.all([
      ctx.client.get<unknown>("/api/v1/governance/residency"),
      ctx.client.get<unknown>("/api/v1/governance/residency/violations", { query: { limit: args.limit } }),
    ]);
    return json({ posture, violations });
  },
};
