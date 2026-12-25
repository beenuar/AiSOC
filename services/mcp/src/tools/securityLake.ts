import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_security_lake_deliveries
// ---------------------------------------------------------------------------
//
// Whether this tenant's findings are delivered into its Amazon Security Lake
// custom source, and every object written there (path, rows, SHA-256) or the
// reason a write failed. Read-only: changing the destination is a settings
// change made in the console or through the API.

const SecurityLakeSchema = z
  .object({
    limit: z.number().int().min(1).max(500).default(50).describe("How many deliveries, newest first."),
  })
  .strict();

export const securityLakeDeliveriesTool: ToolDefinition<typeof SecurityLakeSchema> = {
  metadata: {
    name: "aisoc_security_lake_deliveries",
    description:
      "Whether AiSOC findings are being delivered to this tenant's Amazon Security Lake custom source as OCSF Detection Findings, up to when, and each object written (S3 path, event day, finding count, SHA-256) or the reason a write failed. Never returns credentials.",
    inputSchema: zodToJsonSchema(SecurityLakeSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: SecurityLakeSchema,
  async handle(ctx, args) {
    const [settings, deliveries] = await Promise.all([
      ctx.client.get<unknown>("/api/v1/security-lake/settings"),
      ctx.client.get<unknown>("/api/v1/security-lake/deliveries", { query: { limit: args.limit } }),
    ]);
    return json({ settings, deliveries });
  },
};
