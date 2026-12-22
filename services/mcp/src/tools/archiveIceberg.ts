import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_archive_iceberg
// ---------------------------------------------------------------------------
//
// The tenant's long-term archive as an Apache Iceberg table: its metadata
// location, the months it holds, the row count and how to read it from an
// Iceberg engine. Read-only.

const ArchiveIcebergSchema = z.object({}).strict();

export const archiveIcebergTool: ToolDefinition<typeof ArchiveIcebergSchema> = {
  metadata: {
    name: "aisoc_archive_iceberg",
    description:
      "The tenant's archived events as an Apache Iceberg table: metadata location, months held, row count, last error, and how to open it from an Iceberg engine without AiSOC.",
    inputSchema: zodToJsonSchema(ArchiveIcebergSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: ArchiveIcebergSchema,
  async handle(ctx) {
    return json(await ctx.client.get<unknown>("/api/v1/lake/iceberg"));
  },
};
