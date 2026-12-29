/**
 * Hosts that send telemetry, the collectors that relay them, and expected
 * sources that went quiet (services/api/app/api/v1/endpoints/host_inventory.py).
 *
 * Read-only. A host with no alerts is not reported as healthy: registered
 * hosts and collectors carry a status (reporting, quiet, stale or silent)
 * judged against their own usual rhythm, so an agent asked "is WS-01 still
 * logging?" gets an answer rather than an absence.
 */
import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import { json } from "./types.js";
import type { ToolDefinition } from "./types.js";

const HostInventorySchema = z
  .object({
    hours: z.number().int().min(1).max(720).default(24).describe("Window in hours (1-720)."),
    q: z.string().max(255).optional().describe("Only hosts whose name contains this text."),
    limit: z.number().int().min(1).max(1000).default(200).describe("Most hosts to return, most recently heard from first."),
  })
  .strict();

export const hostInventoryTool: ToolDefinition<typeof HostInventorySchema> = {
  metadata: {
    name: "aisoc_host_inventory",
    description:
      "Hosts that sent telemetry in a window whether or not they alerted, the collectors that relayed them, and registered hosts and collectors that are reporting, quiet, stale or silent. Read-only.",
    inputSchema: zodToJsonSchema(HostInventorySchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: HostInventorySchema,
  async handle(ctx, args) {
    const query: Record<string, string> = { hours: String(args.hours), limit: String(args.limit) };
    if (args.q) query.q = args.q;
    return json(await ctx.client.get<unknown>("/api/v1/hosts/inventory", { query }));
  },
};
