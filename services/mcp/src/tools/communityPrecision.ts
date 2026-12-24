import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_rule_precision
// ---------------------------------------------------------------------------
//
// Each rule's real-world precision for this tenant (valid detections over
// valid detections plus false positives, from analysts' verdicts) beside the
// pooled figure across deployments, where one is published. Read-only.

const RulePrecisionSchema = z
  .object({
    rule_id: z.string().min(1).max(200).optional().describe("Only this rule (alerts.rule_id)."),
  })
  .strict();

export const rulePrecisionTool: ToolDefinition<typeof RulePrecisionSchema> = {
  metadata: {
    name: "aisoc_rule_precision",
    description:
      "Each detection rule's precision for this tenant from analysts' verdicts, beside the pooled precision across deployments that share it (where at least three contribute), with decided-alert counts so a thin figure reads as thin.",
    inputSchema: zodToJsonSchema(RulePrecisionSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: RulePrecisionSchema,
  async handle(ctx, args) {
    const body = await ctx.client.get<{ communityFetchedAt: string | null; items: Array<{ ruleId: string }> }>(
      "/api/v1/community/precision/rules",
    );
    const items = args.rule_id ? body.items.filter((i) => i.ruleId === args.rule_id) : body.items;
    return json({ communityFetchedAt: body.communityFetchedAt, items });
  },
};
