/**
 * Forensic collection tools.
 *
 * Reads only. Starting a collection is `capture_forensics`, an
 * analyst-approved verb, so it is requested from the console (or proposed by
 * the investigator) and approved by a second person; nothing here starts
 * one. What an agent needs is the other half: what a collection on this case
 * would gather and why, which collections exist, and what one found.
 */
import { z } from "zod";

import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

const OS_VALUES = ["windows", "linux", "darwin"] as const;

const PlanSchema = z
  .object({
    case_id: z.string().uuid().describe("UUID of the case."),
    os: z.enum(OS_VALUES).optional().describe("Host OS. Without it only OS-independent artifacts are planned."),
  })
  .strict();

export const forensicPlanTool: ToolDefinition<typeof PlanSchema> = {
  metadata: {
    name: "aisoc_forensic_collection_plan",
    description:
      "Velociraptor artifacts a forensic collection on this case would gather, chosen from the case's ATT&CK tactics and the host OS, each with its reason.",
    inputSchema: zodToJsonSchema(PlanSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: PlanSchema,
  async handle(ctx, args) {
    const plan = await ctx.client.get<unknown>(`/api/v1/cases/${args.case_id}/forensics/plan`, {
      query: { os: args.os },
    });
    return json(plan);
  },
};

const ListSchema = z
  .object({
    case_id: z.string().uuid().describe("UUID of the case."),
  })
  .strict();

export const listForensicCollectionsTool: ToolDefinition<typeof ListSchema> = {
  metadata: {
    name: "aisoc_list_forensic_collections",
    description:
      "Forensic collections requested on a case: host, approval status, planned artifacts, and whether the collection ran.",
    inputSchema: zodToJsonSchema(ListSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: ListSchema,
  async handle(ctx, args) {
    return json(await ctx.client.get<unknown>(`/api/v1/cases/${args.case_id}/forensics/collections`));
  },
};

const ReadSchema = z
  .object({
    collection_id: z.string().uuid().describe("Collection id from `aisoc_list_forensic_collections`."),
    limit: z.number().int().min(1).max(200).default(25).describe("Rows per artifact."),
  })
  .strict();

export const readForensicCollectionTool: ToolDefinition<typeof ReadSchema> = {
  metadata: {
    name: "aisoc_read_forensic_collection",
    description:
      "State of an approved forensic collection and a bounded page of each artifact's rows, read from Velociraptor. Running collections are reconciled first.",
    inputSchema: zodToJsonSchema(ReadSchema),
    // Reads the vendor each time, so the answer can change between calls.
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  schema: ReadSchema,
  async handle(ctx, args) {
    return json(
      await ctx.client.get<unknown>(`/api/v1/forensics/collections/${args.collection_id}`, {
        query: { limit: args.limit },
      }),
    );
  },
};
