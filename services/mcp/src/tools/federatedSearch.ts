import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_federated_search
// ---------------------------------------------------------------------------
//
// One search across the tenant's SIEMs and data lakes, each queried where its
// data lives (Splunk, Sentinel, Elastic, QRadar; Amazon Security Lake,
// Databricks, BigQuery, Snowflake). Reads only; each source reports whether it
// answered, so "nothing found" and "did not answer" stay distinct.

const Indicator = z
  .object({
    field: z.string().min(1).max(200),
    operator: z.enum(["eq", "ne", "contains", "starts_with", "ends_with", "gt", "gte", "lt", "lte", "in"]),
    value: z.union([z.string(), z.number(), z.boolean(), z.array(z.union([z.string(), z.number()]))]),
  })
  .strict();

const FederatedSearchSchema = z
  .object({
    free_text: z.string().max(2000).default(""),
    indicators: z.array(Indicator).max(20).default([]),
    since_seconds: z.number().int().min(1).max(604800).default(3600),
    limit: z.number().int().min(1).max(1000).default(100),
  })
  .strict();

export const federatedSearchTool: ToolDefinition<typeof FederatedSearchSchema> = {
  metadata: {
    name: "aisoc_federated_search",
    description:
      "Search the tenant's SIEMs and security data lakes in place in one call, with free text and field filters over a time window. Returns merged rows tagged with their source and a per-source verdict.",
    inputSchema: zodToJsonSchema(FederatedSearchSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  schema: FederatedSearchSchema,
  async handle(ctx, args) {
    return json(await ctx.client.post<unknown>("/api/v1/federated/search", args));
  },
};
