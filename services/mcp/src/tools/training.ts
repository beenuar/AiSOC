import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import type { ToolDefinition } from "./types.js";
import { json } from "./types.js";

// ---------------------------------------------------------------------------
// aisoc_training_scores
// ---------------------------------------------------------------------------
//
// Training mode replays a closed incident blind and scores the analyst
// against what the case recorded. This reads the scenarios available and the
// attempts made. Read-only: taking a drill is a person's exercise, and an
// assistant answering it would defeat the point.

const TrainingScoresSchema = z
  .object({
    scope: z
      .enum(["mine", "team"])
      .default("mine")
      .describe("Your attempts, or the whole team's (needs reports:read)."),
  })
  .strict();

export const trainingScoresTool: ToolDefinition<typeof TrainingScoresSchema> = {
  metadata: {
    name: "aisoc_training_scores",
    description:
      "Training mode: the closed incidents available to train on, and the attempts made with their scores and per-part breakdown (verdict, severity, techniques, actions). Answers are shown only for submitted attempts.",
    inputSchema: zodToJsonSchema(TrainingScoresSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: TrainingScoresSchema,
  async handle(ctx, args) {
    const [scenarios, attempts] = await Promise.all([
      ctx.client.get<unknown>("/api/v1/training/scenarios"),
      ctx.client.get<unknown>("/api/v1/training/attempts", { query: { scope: args.scope } }),
    ]);
    return json({ scenarios, attempts });
  },
};
