/**
 * The tuning reads: a rule's exceptions, and expected activity.
 *
 * Each tool must reach the route the API serves (services/api/app/api/v1/
 * endpoints/rule_exceptions.py and expected_activity.py) and nothing that
 * writes. Creating, changing or deleting an exception or a duty is a console
 * or REST action with an audit row and a named author, never an MCP call.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it, vi } from "vitest";

import type { AisocClient } from "../src/client.js";
import type { Logger } from "../src/config.js";
import {
  listExpectedActivityTool,
  listRuleExceptionsTool,
  previewExpectedActivityTool,
} from "../src/tools/tuning.js";
import type { ToolContext } from "../src/tools/types.js";

const SILENT_LOG: Logger = { info: () => undefined, warn: () => undefined, error: () => undefined };
const RULE = "6f1c2c1e-0a7b-4d8e-9a59-3f2b7c1d9e01";
const ALERT = "0785ebd3-ff00-5334-bcab-a5afb6e39879";

function ctxReturning(body: unknown) {
  const get = vi.fn().mockResolvedValue(body);
  const post = vi.fn();
  const ctx: ToolContext = { client: { get, post } as unknown as AisocClient, log: SILENT_LOG };
  return { ctx, get, post };
}

describe("aisoc_list_rule_exceptions", () => {
  it("reads the rule's exceptions route", async () => {
    const { ctx, get, post } = ctxReturning([{ id: "e-1", suppressed_count: 4 }]);
    await listRuleExceptionsTool.handle(ctx, listRuleExceptionsTool.schema.parse({ rule_id: RULE }));
    expect(get).toHaveBeenCalledWith(`/api/v1/rules/${RULE}/exceptions`);
    expect(post).not.toHaveBeenCalled();
  });

  it("refuses a rule id that is not a UUID", () => {
    expect(() => listRuleExceptionsTool.schema.parse({ rule_id: "../settings" })).toThrow();
  });
});

describe("aisoc_list_expected_activity", () => {
  it("reads the duties", async () => {
    const { ctx, get } = ctxReturning([]);
    await listExpectedActivityTool.handle(ctx, listExpectedActivityTool.schema.parse({}));
    expect(get).toHaveBeenCalledWith("/api/v1/expected-activity");
  });
});

describe("aisoc_preview_expected_activity", () => {
  it("names the stored alert as a query parameter", async () => {
    const { ctx, get } = ctxReturning({ status: "match" });
    await previewExpectedActivityTool.handle(ctx, previewExpectedActivityTool.schema.parse({ alert_id: ALERT }));
    expect(get).toHaveBeenCalledWith("/api/v1/expected-activity/preview", { query: { alert_id: ALERT } });
  });
});

describe("every tuning tool", () => {
  const tools = [listRuleExceptionsTool, listExpectedActivityTool, previewExpectedActivityTool];

  it("declares itself read-only, and is", () => {
    for (const t of tools) {
      expect(t.metadata.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    }
    const source = readFileSync(fileURLToPath(new URL("../src/tools/tuning.ts", import.meta.url)), "utf8");
    expect(source).not.toMatch(/client\.(post|put|patch|delete)\b/);
  });
});
