import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_executable_gap
// ---------------------------------------------------------------------------
//
// Which detection rules on disk the engine actually runs, per source, and the
// recorded reasons the rest do not. "Executable" means compiled and, for an
// imported rule, replayed through its connector and the engine and watched to
// fire; it is not a claim that a rule detects an attack.

const ExecutableGapSchema = z
  .object({
    source: z.string().min(1).max(100).optional().describe("Only this source directory, such as sigma-imports."),
  })
  .strict();

export const executableGapTool: ToolDefinition<typeof ExecutableGapSchema> = {
  metadata: {
    name: "aisoc_executable_gap",
    description:
      "Detection rules on disk versus rules the engine runs, per source (built-in, Sigma, Splunk, Chronicle imports), with the recorded reasons the rest cannot run yet.",
    inputSchema: zodToJsonSchema(ExecutableGapSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: ExecutableGapSchema,
  async handle(ctx, args) {
    const body = await ctx.client.get<{ sources: Array<{ source: string }> } & Record<string, unknown>>(
      "/api/v1/marketplace/executable-gap",
    );
    return json(args.source ? { ...body, sources: body.sources.filter((s) => s.source === args.source) } : body);
  },
};
