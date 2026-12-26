import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_agent_delegations
// ---------------------------------------------------------------------------
//
// The outside A2A agents this tenant has registered, and the work AiSOC has
// handed them. Read-only: sending another agent a message is a console or API
// action with an audit row, not something an assistant does unasked.

const A2aDelegationsSchema = z
  .object({
    case_id: z.string().uuid().optional().describe("Only the delegations made on behalf of this case."),
    limit: z.number().int().min(1).max(200).default(50).describe("How many delegations to return, newest first."),
  })
  .strict();

export const a2aDelegationsTool: ToolDefinition<typeof A2aDelegationsSchema> = {
  metadata: {
    name: "aisoc_agent_delegations",
    description:
      "Outside A2A agents registered with AiSOC (name, skills, protocol version) and the tasks AiSOC delegated to them, with each task's state and what the agent answered. Filter by case.",
    inputSchema: zodToJsonSchema(A2aDelegationsSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: A2aDelegationsSchema,
  async handle(ctx, args) {
    const [agents, delegations] = await Promise.all([
      ctx.client.get<unknown>("/api/v1/a2a/remote-agents"),
      ctx.client.get<unknown>("/api/v1/a2a/delegations", { query: { case_id: args.case_id, limit: args.limit } }),
    ]);
    return json({ remote_agents: agents, delegations });
  },
};
