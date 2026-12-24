/**
 * AI-threat detection coverage: MITRE ATLAS and the OWASP Top 10 for LLM
 * Applications.
 *
 * Read-only and the same for every tenant: it describes the rules AiSOC
 * loads, built from rule tags and gated in CI. Coverage through an ATT&CK
 * reference is returned apart from direct coverage (`via_attack`), because a
 * generic account rule is not an AI detection and an agent summarising this
 * must not present it as one.
 */
import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import { json } from "./types.js";
import type { ToolDefinition } from "./types.js";

const AiThreatCoverageSchema = z.object({
  framework: z
    .enum(["atlas", "owasp_llm"])
    .optional()
    .describe("One framework: `atlas` (MITRE ATLAS) or `owasp_llm` (OWASP Top 10 for LLM Applications). Both when omitted."),
  status: z
    .enum(["covered", "indirect", "gap"])
    .optional()
    .describe("Only items with this status. `indirect` means covered only by rules for the ATT&CK technique ATLAS adapts."),
});

interface CoverageRule {
  id: string;
  name: string;
}

interface CoverageItem {
  id: string;
  name: string;
  status: "covered" | "indirect" | "gap";
  rules: CoverageRule[];
  not_loaded: CoverageRule[];
  via_attack?: { attack_id: string; loaded_rules: number } | null;
  tactics?: string[];
}

interface FrameworkBlock {
  name: string;
  version: string;
  source: string;
  summary: { total: number; covered: number; indirect: number; gap: number };
  techniques?: CoverageItem[];
  risks?: CoverageItem[];
}

type CoverageResponse = Partial<Record<"atlas" | "owasp_llm", FrameworkBlock>>;

export const aiThreatCoverageTool: ToolDefinition<typeof AiThreatCoverageSchema> = {
  metadata: {
    name: "aisoc_ai_threat_coverage",
    description:
      "Which MITRE ATLAS techniques and OWASP Top 10 for LLM Applications risks AiSOC's loaded rules detect, with the rules per item and the gaps. Coverage only through an ATT&CK reference is reported separately as `indirect`.",
    inputSchema: zodToJsonSchema(AiThreatCoverageSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: AiThreatCoverageSchema,
  async handle(ctx, args) {
    const data = await ctx.client.get<CoverageResponse>("/api/v1/detection/coverage/ai-threats", {
      query: { framework: args.framework, status: args.status },
    });
    const shape = (block: FrameworkBlock | undefined) =>
      block && {
        framework: block.name,
        version: block.version,
        source: block.source,
        summary: block.summary,
        items: (block.techniques ?? block.risks ?? []).map((item) => ({
          id: item.id,
          name: item.name,
          status: item.status,
          rules: item.rules,
          // Carried so a gap caused by a disabled or quarantined rule is not
          // read as "nothing was ever written for this".
          not_loaded: item.not_loaded,
          via_attack: item.via_attack ?? null,
        })),
      };
    return json({ atlas: shape(data.atlas), owasp_llm: shape(data.owasp_llm) });
  },
};
