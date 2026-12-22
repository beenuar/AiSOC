import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_scale_report
// ---------------------------------------------------------------------------
//
// The dated scale report built from the committed performance results: the
// highest measured rates per deployment and the run behind each, latency, the
// modeled storage cost, and what is not measured yet. Not a service-level
// objective. Read-only.

const ScaleReportSchema = z.object({}).strict();

export const scaleReportTool: ToolDefinition<typeof ScaleReportSchema> = {
  metadata: {
    name: "aisoc_scale_report",
    description:
      "The dated scale report from committed performance runs: highest measured rates per deployment and the run behind each, p95 latency, modeled storage cost, and what is not measured. Not an SLO.",
    inputSchema: zodToJsonSchema(ScaleReportSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: ScaleReportSchema,
  async handle(ctx) {
    return json(await ctx.client.get<unknown>("/api/v1/performance/scale-report"));
  },
};
