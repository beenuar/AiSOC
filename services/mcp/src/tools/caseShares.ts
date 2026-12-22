import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_case_shares
// ---------------------------------------------------------------------------
//
// Who outside the tenant can see a case, what they can see, until when, and
// how often they have used it. Read-only: granting access outside the tenant
// is an analyst's decision with an audit row, and the link's token is shown
// once to that analyst and never again, here included.

const CaseSharesSchema = z
  .object({
    case_id: z.string().uuid().describe("UUID of the case."),
  })
  .strict();

export const caseSharesTool: ToolDefinition<typeof CaseSharesSchema> = {
  metadata: {
    name: "aisoc_case_shares",
    description:
      "Outside responders a case has been shared with: recipient, what the grant shows (alerts, IOCs, comments, commenting), expiry, whether it is still active or was revoked, and how many times it was used. Never returns a link or token.",
    inputSchema: zodToJsonSchema(CaseSharesSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: CaseSharesSchema,
  async handle(ctx, args) {
    return json(await ctx.client.get<unknown>(`/api/v1/cases/${args.case_id}/shares`));
  },
};
