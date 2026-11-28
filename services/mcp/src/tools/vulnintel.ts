/**
 * Vulnerability intelligence the platform collected for itself.
 *
 * Two tools, mirroring the two API surfaces. The second one is the unusual
 * one and is advertised deliberately: the crawler reaches hosts nobody
 * approved, so an agent — and the human reading its output — must be able to
 * ask what was fetched and what was refused, without trusting a summary.
 *
 * Both are strictly read-only. The crawler is driven by its own loop, and
 * giving a model a way to tell it what to fetch would hand control of
 * outbound requests to whatever text the model last read.
 */
import { z } from "zod";
import { zodToJsonSchema } from "./alerts.js";
import { json } from "./types.js";
import type { ToolDefinition } from "./types.js";

const ListVulnerabilitiesSchema = z.object({
  cve: z
    .string()
    .regex(/^CVE-\d{4}-\d{4,7}$/i)
    .optional()
    .describe("Exact CVE identifier, e.g. CVE-2026-1234."),
  min_epss: z
    .number()
    .min(0)
    .max(1)
    .optional()
    .describe(
      "Minimum EPSS probability (0-1). Vulnerabilities with no EPSS are excluded by this filter rather than treated as zero.",
    ),
  exploited_only: z
    .boolean()
    .optional()
    .describe(
      "Only vulnerabilities observed in use. A public proof of concept alone does not qualify — that is a different claim.",
    ),
  limit: z.number().int().min(1).max(200).default(25),
});

const TransparencySchema = z.object({
  limit: z.number().int().min(1).max(200).default(50),
});

interface ExploitSignal {
  kind: string;
  source: string;
  url: string | null;
  observed_at: string | null;
}

interface VulnerabilityItem {
  cve: string;
  title: string | null;
  severity: string | null;
  cvss_score: number | null;
  epss_score: number | null;
  exploit_maturity: string;
  exploit_signals: ExploitSignal[];
  reference_count: number;
  sources: string[];
  not_computed: string[];
}

interface VulnerabilityListResponse {
  items: VulnerabilityItem[];
  total: number;
  shown: number;
  available: boolean;
  unavailable_reason: string | null;
}

interface TransparencyResponse {
  sources: {
    host: string;
    discovered_via: string;
    fetches_attempted: number;
    documents_parsed: number;
    facts_extracted: number;
    yield_ratio: number | null;
    demoted_at: string | null;
    demoted_reason: string | null;
  }[];
  recent_fetches: {
    url: string;
    outcome: string;
    http_status: number | null;
    reason: string | null;
  }[];
  outcome_counts: Record<string, number>;
  available: boolean;
  unavailable_reason: string | null;
}

export const listVulnerabilityIntelTool: ToolDefinition<typeof ListVulnerabilitiesSchema> = {
  metadata: {
    name: "aisoc_vulnerability_intel",
    description:
      "Vulnerability intelligence collected by following references out of the CVEs the platform already holds. Returns CVSS, EPSS, exploitation evidence and references. Each item carries `not_computed`, so an absent EPSS is never read as a low one.",
    inputSchema: zodToJsonSchema(ListVulnerabilitiesSchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: ListVulnerabilitiesSchema,
  async handle(ctx, args) {
    const data = await ctx.client.get<VulnerabilityListResponse>("/api/v1/vuln-intel/vulnerabilities", {
      query: {
        cve: args.cve?.toUpperCase(),
        min_epss: args.min_epss,
        exploited_only: args.exploited_only,
        limit: args.limit,
      },
    });

    // A store that did not answer is reported as such rather than as an
    // empty corpus. The two are indistinguishable in the item list, which is
    // exactly why the flag is carried through instead of summarised away.
    if (!data.available) {
      return json({
        available: false,
        reason: data.unavailable_reason ?? "the vulnerability intelligence store did not answer",
        items: [],
      });
    }

    return json({
      available: true,
      total: data.total,
      shown: data.shown,
      items: data.items.map((item) => ({
        cve: item.cve,
        title: item.title,
        severity: item.severity,
        cvss_score: item.cvss_score,
        epss_score: item.epss_score,
        exploit_maturity: item.exploit_maturity,
        exploit_evidence: item.exploit_signals.map((signal) => ({
          kind: signal.kind,
          source: signal.source,
          url: signal.url,
        })),
        reference_count: item.reference_count,
        sources: item.sources,
        // Carried verbatim. Dropping it here would turn "nobody published a
        // score" into "this has no score", which is the inference this field
        // exists to prevent.
        not_computed: item.not_computed,
      })),
    });
  },
};

export const crawlTransparencyTool: ToolDefinition<typeof TransparencySchema> = {
  metadata: {
    name: "aisoc_intel_crawl_transparency",
    description:
      "Which hosts the intelligence crawler read and which it was refused, with the reason for each refusal (an address inside the perimeter, a robots.txt disallow, an air-gapped deployment). Use this to answer what the platform has been fetching, rather than taking it on trust.",
    inputSchema: zodToJsonSchema(TransparencySchema),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  schema: TransparencySchema,
  async handle(ctx, args) {
    const data = await ctx.client.get<TransparencyResponse>("/api/v1/vuln-intel/transparency", {
      query: { limit: args.limit },
    });

    if (!data.available) {
      return json({
        available: false,
        reason: data.unavailable_reason ?? "the crawl audit store did not answer",
      });
    }

    const refusals = data.recent_fetches.filter((fetch) => fetch.outcome.startsWith("refused_"));

    return json({
      available: true,
      outcome_counts: data.outcome_counts,
      // Surfaced separately because they are the half an operator is asking
      // about, and they would otherwise be a minority of rows in a long list.
      refusals: refusals.map((fetch) => ({ url: fetch.url, outcome: fetch.outcome, reason: fetch.reason })),
      sources: data.sources.map((source) => ({
        host: source.host,
        discovered_via: source.discovered_via,
        fetches_attempted: source.fetches_attempted,
        documents_parsed: source.documents_parsed,
        facts_extracted: source.facts_extracted,
        // null means never fetched, not a yield of zero.
        yield_ratio: source.yield_ratio,
        demoted: source.demoted_at !== null,
        demoted_reason: source.demoted_reason,
      })),
      recent_fetches: data.recent_fetches.slice(0, args.limit),
    });
  },
};
