/**
 * The AI attack agent reads must reach the routes the API serves
 * (services/api/app/api/v1/endpoints/agentic.py) and nothing that writes.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it, vi } from "vitest";

import type { AisocClient } from "../src/client.js";
import type { Logger } from "../src/config.js";
import {
  agenticActorAlertsTool,
  agenticActorTimelineTool,
  agenticVerdictTool,
  agenticPortfolioClustersTool,
  agenticBriefingTool,
  agenticMaturityTool,
  agenticContainmentTool,
  agenticDecoysTool,
  agenticExposureTool,
  agenticFrameworkCoverageTool,
  exposedSecretsTool,
  listAgenticActorsTool,
  listAgenticBehavioursTool,
  shadowApisTool,
} from "../src/tools/agentic.js";
import { promoteAgenticActorIndicatorsTool } from "../src/tools/agenticIndicators.js";
import type { ToolContext } from "../src/tools/types.js";

const SILENT_LOG: Logger = { info: () => undefined, warn: () => undefined, error: () => undefined };

function ctxReturning(body: unknown) {
  const get = vi.fn().mockResolvedValue(body);
  const post = vi.fn().mockResolvedValue(body);
  const ctx: ToolContext = { client: { get, post } as unknown as AisocClient, log: SILENT_LOG };
  return { ctx, get, post };
}

describe("aisoc_list_agentic_actors", () => {
  it("reads the actors route with the window and an optional classification", async () => {
    const { ctx, get, post } = ctxReturning({ actors: [] });
    await listAgenticActorsTool.handle(ctx, listAgenticActorsTool.schema.parse({}));
    expect(get).toHaveBeenLastCalledWith("/api/v1/agentic/actors", { query: { hours: "24" } });
    await listAgenticActorsTool.handle(ctx, listAgenticActorsTool.schema.parse({ hours: 168, mode: "agentic" }));
    expect(get).toHaveBeenLastCalledWith("/api/v1/agentic/actors", { query: { hours: "168", mode: "agentic" } });
    expect(post).not.toHaveBeenCalled();
  });

  it("refuses a window or classification the API would refuse", () => {
    expect(() => listAgenticActorsTool.schema.parse({ hours: 0 })).toThrow();
    expect(() => listAgenticActorsTool.schema.parse({ hours: 721 })).toThrow();
    expect(() => listAgenticActorsTool.schema.parse({ mode: "sentient" })).toThrow();
  });
});

describe("aisoc_agentic_actor_alerts", () => {
  it("reads one actor's alerts, encoding the key", async () => {
    const { ctx, get } = ctxReturning({ alerts: [] });
    await agenticActorAlertsTool.handle(ctx, agenticActorAlertsTool.schema.parse({ actor_key: "fp:0d4c2b8e91a7f3c5d6e2" }));
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/actors/fp%3A0d4c2b8e91a7f3c5d6e2/alerts", { query: { hours: "24" } });
    await agenticActorAlertsTool.handle(ctx, agenticActorAlertsTool.schema.parse({ actor_key: "ip:2001:db8::7", hours: 48 }));
    expect(get).toHaveBeenLastCalledWith("/api/v1/agentic/actors/ip%3A2001%3Adb8%3A%3A7/alerts", { query: { hours: "48" } });
  });

  it("refuses anything that is not an actor key", () => {
    expect(() => agenticActorAlertsTool.schema.parse({ actor_key: "../../settings" })).toThrow();
    expect(() => agenticActorAlertsTool.schema.parse({ actor_key: "fp:../x" })).toThrow();
  });
});

describe("aisoc_list_agentic_behaviours", () => {
  it("reads the behaviours route with the window", async () => {
    const { ctx, get } = ctxReturning({ behaviours: [] });
    await listAgenticBehavioursTool.handle(ctx, listAgenticBehavioursTool.schema.parse({ hours: 72 }));
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/behaviours", { query: { hours: "72" } });
  });
});

describe("aisoc_agentic_framework_coverage", () => {
  it("reads the coverage route and takes no arguments", async () => {
    const { ctx, get, post } = ctxReturning({ frameworks: [] });
    await agenticFrameworkCoverageTool.handle(ctx, agenticFrameworkCoverageTool.schema.parse({}));
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/coverage");
    expect(post).not.toHaveBeenCalled();
    expect(() => agenticFrameworkCoverageTool.schema.parse({ tenant_id: "x" })).toThrow();
  });
});

describe("aisoc_agentic_decoys", () => {
  it("reads decoy coverage with the window and writes nothing", async () => {
    const { ctx, get, post } = ctxReturning({ deployed: true });
    await agenticDecoysTool.handle(ctx, agenticDecoysTool.schema.parse({ days: 7 }));
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/decoys", { query: { days: "7" } });
    expect(post).not.toHaveBeenCalled();
    expect(() => agenticDecoysTool.schema.parse({ days: 0 })).toThrow();
  });
});

describe("aisoc_agentic_containment", () => {
  it("reads the policies and the test windows and writes nothing", async () => {
    const get = vi
      .fn()
      .mockResolvedValueOnce({ actions: { block_ip: "Block" }, scenarios: [{ scenario: "web_shell_chain", mode: "live" }] })
      .mockResolvedValueOnce({ tests: [{ id: "t-1", state: "active" }] })
      .mockResolvedValueOnce({ window_days: 30, totals: { runs: 0 } })
      .mockResolvedValueOnce({ rules: [{ id: "e1", state: "active" }] });
    const post = vi.fn();
    const ctx: ToolContext = { client: { get, post } as unknown as AisocClient, log: SILENT_LOG };
    const result = await agenticContainmentTool.handle(ctx, agenticContainmentTool.schema.parse({}));
    expect(get.mock.calls.map((c) => c[0]).sort()).toEqual([
      "/api/v1/agentic/authorised-tests",
      "/api/v1/agentic/containment",
      "/api/v1/agentic/containment/tempo",
      "/api/v1/agentic/edge-rules",
    ]);
    expect(post).not.toHaveBeenCalled();
    expect(result).toEqual({
      kind: "json",
      data: {
        actions: { block_ip: "Block" },
        scenarios: [{ scenario: "web_shell_chain", mode: "live" }],
        authorised_tests: [{ id: "t-1", state: "active" }],
        tempo: { window_days: 30, totals: { runs: 0 } },
        edge_rules: [{ id: "e1", state: "active" }],
      },
    });
    expect(agenticContainmentTool.metadata.annotations?.readOnlyHint).toBe(true);
  });
});

describe("aisoc_agentic_actor_timeline", () => {
  it("reads one actor's timeline, encoding the key, and refuses anything that is not a key", async () => {
    const { ctx, get, post } = ctxReturning({ entries: [] });
    await agenticActorTimelineTool.handle(ctx, agenticActorTimelineTool.schema.parse({ actor_key: "fp:0d4c2b8e91a7f3c5" }));
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/actors/fp%3A0d4c2b8e91a7f3c5/timeline", { query: { hours: "72" } });
    expect(post).not.toHaveBeenCalled();
    expect(() => agenticActorTimelineTool.schema.parse({ actor_key: "../../settings" })).toThrow();
    expect(agenticActorTimelineTool.metadata.annotations?.readOnlyHint).toBe(true);
  });
});

describe("aisoc_agentic_verdict", () => {
  it("asks by actor or by alert, and refuses both or neither", async () => {
    const { ctx, get, post } = ctxReturning({ verdict: "ai_agent" });
    await agenticVerdictTool.handle(ctx, agenticVerdictTool.schema.parse({ actor_key: "fp:0d4c2b8e91a7f3c5" }));
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/actors/fp%3A0d4c2b8e91a7f3c5/verdict", { query: { hours: "72" } });
    const alertId = "6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b";
    await agenticVerdictTool.handle(ctx, agenticVerdictTool.schema.parse({ alert_id: alertId }));
    expect(get).toHaveBeenLastCalledWith(`/api/v1/agentic/alerts/${alertId}/verdict`);
    expect(post).not.toHaveBeenCalled();
    expect(() => agenticVerdictTool.schema.parse({})).toThrow();
    expect(() => agenticVerdictTool.schema.parse({ actor_key: "fp:0d4c2b8e91a7f3c5", alert_id: alertId })).toThrow();
    expect(() => agenticVerdictTool.schema.parse({ alert_id: "../../settings" })).toThrow();
    expect(agenticVerdictTool.metadata.annotations?.readOnlyHint).toBe(true);
  });
});

describe("aisoc_agentic_portfolio_clusters", () => {
  it("reads the caller's own portfolio and takes no tenant to read", async () => {
    const { ctx, get, post } = ctxReturning({ clusters: [] });
    await agenticPortfolioClustersTool.handle(ctx, agenticPortfolioClustersTool.schema.parse({}));
    expect(get).toHaveBeenCalledWith("/api/v1/mssp/portfolio/agentic-clusters", { query: { hours: "168", min_tenants: "2" } });
    expect(post).not.toHaveBeenCalled();
    await agenticPortfolioClustersTool.handle(ctx, agenticPortfolioClustersTool.schema.parse({ min_customers: 3 }));
    expect(get).toHaveBeenLastCalledWith("/api/v1/mssp/portfolio/agentic-clusters", { query: { hours: "168", min_tenants: "3" } });
    expect(() => agenticPortfolioClustersTool.schema.parse({ tenant_id: "00000000-0000-0000-0000-000000000001" })).toThrow();
    expect(agenticPortfolioClustersTool.metadata.annotations?.readOnlyHint).toBe(true);
  });
});

describe("aisoc_agentic_briefing", () => {
  it("reads the briefing for a period and nothing else", async () => {
    const { ctx, get, post } = ctxReturning({ markdown: "# x" });
    await agenticBriefingTool.handle(ctx, agenticBriefingTool.schema.parse({}));
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/briefing", { query: { days: "7" } });
    expect(post).not.toHaveBeenCalled();
    expect(() => agenticBriefingTool.schema.parse({ days: 365 })).toThrow();
    expect(agenticBriefingTool.metadata.annotations?.readOnlyHint).toBe(true);
  });
});

describe("aisoc_agentic_maturity", () => {
  it("reads readiness and takes no arguments", async () => {
    const { ctx, get, post } = ctxReturning({ score: 43 });
    await agenticMaturityTool.handle(ctx, agenticMaturityTool.schema.parse({}));
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/maturity");
    expect(post).not.toHaveBeenCalled();
    expect(() => agenticMaturityTool.schema.parse({ score: 100 })).toThrow();
    expect(agenticMaturityTool.metadata.annotations?.readOnlyHint).toBe(true);
  });
});

describe("aisoc_agentic_exposure", () => {
  it("reads the ranked exposure with a bounded limit and never writes", async () => {
    const { ctx, get, post } = ctxReturning({ assets: [], summary: {} });
    await agenticExposureTool.handle(ctx, agenticExposureTool.schema.parse({ limit: 5 }));
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/exposure", { query: { limit: 5 } });
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/auth-sweep");
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/attacker-view");
    expect(post).not.toHaveBeenCalled();
    expect(agenticExposureTool.schema.parse({}).limit).toBe(50);
    expect(() => agenticExposureTool.schema.parse({ limit: 0 })).toThrow();
    expect(() => agenticExposureTool.schema.parse({ tenant_id: "x" })).toThrow();
    expect(agenticExposureTool.metadata.annotations?.readOnlyHint).toBe(true);
  });
});

describe("aisoc_shadow_apis", () => {
  it("reads a bounded window and never writes", async () => {
    const { ctx, get, post } = ctxReturning({ status: "measured", endpoints: [] });
    await shadowApisTool.handle(ctx, shadowApisTool.schema.parse({ days: 3 }));
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/shadow-apis", { query: { days: 3 } });
    expect(post).not.toHaveBeenCalled();
    expect(shadowApisTool.schema.parse({}).days).toBe(7);
    expect(() => shadowApisTool.schema.parse({ days: 31 })).toThrow();
    expect(() => shadowApisTool.schema.parse({ tenant_id: "x" })).toThrow();
    expect(shadowApisTool.metadata.annotations?.readOnlyHint).toBe(true);
  });
});

describe("aisoc_exposed_secrets", () => {
  it("reads one organisation and refuses anything that is not an organisation name", async () => {
    const { ctx, get, post } = ctxReturning({ read: true, secrets: [] });
    await exposedSecretsTool.handle(ctx, exposedSecretsTool.schema.parse({ org: "acme" }));
    expect(get).toHaveBeenCalledWith("/api/v1/agentic/exposed-secrets", { query: { org: "acme" } });
    expect(post).not.toHaveBeenCalled();
    expect(() => exposedSecretsTool.schema.parse({ org: "acme/repo" })).toThrow();
    expect(exposedSecretsTool.metadata.annotations?.readOnlyHint).toBe(true);
  });
});

describe("aisoc_promote_agentic_actor_indicators", () => {
  it("posts to the actor's indicators route with the window, encoding the key", async () => {
    const { ctx, get, post } = ctxReturning({ indicators: [] });
    await promoteAgenticActorIndicatorsTool.handle(
      ctx,
      promoteAgenticActorIndicatorsTool.schema.parse({ actor_key: "fp:0d4c2b8e91a7f3c5d6e2", hours: 72 }),
    );
    expect(post).toHaveBeenCalledWith("/api/v1/agentic/actors/fp%3A0d4c2b8e91a7f3c5d6e2/indicators", undefined, {
      query: { hours: "72" },
    });
    expect(get).not.toHaveBeenCalled();
  });

  it("refuses anything that is not an actor key, and any tenant a caller tries to set", () => {
    expect(() => promoteAgenticActorIndicatorsTool.schema.parse({ actor_key: "../../settings" })).toThrow();
    expect(() =>
      promoteAgenticActorIndicatorsTool.schema.parse({ actor_key: "fp:0d4c2b8e91a7f3c5d6e2", tenant_id: "other" }),
    ).toThrow();
  });

  it("declares that it writes but destroys nothing", () => {
    expect(promoteAgenticActorIndicatorsTool.metadata.annotations).toMatchObject({
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
    });
  });
});

describe("every agentic tool", () => {
  it("declares itself read-only, and is", () => {
    for (const t of [listAgenticActorsTool, agenticActorAlertsTool, listAgenticBehavioursTool, agenticFrameworkCoverageTool, agenticDecoysTool]) {
      expect(t.metadata.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    }
    const source = readFileSync(fileURLToPath(new URL("../src/tools/agentic.ts", import.meta.url)), "utf8");
    expect(source).not.toMatch(/client\.(post|put|patch|delete)\b/);
  });
});
