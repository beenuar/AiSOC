/**
 * The host inventory tool reads the route the API serves and nothing that writes.
 */
import { describe, expect, it, vi } from "vitest";

import type { AisocClient } from "../src/client.js";
import type { Logger } from "../src/config.js";
import { hostInventoryTool } from "../src/tools/hosts.js";
import type { ToolContext } from "../src/tools/types.js";

const SILENT_LOG: Logger = { info: () => undefined, warn: () => undefined, error: () => undefined };

describe("aisoc_host_inventory", () => {
  it("reads the inventory with its window and filter, and takes no tenant", async () => {
    const get = vi.fn().mockResolvedValue({ hosts: [] });
    const post = vi.fn();
    const ctx: ToolContext = { client: { get, post } as unknown as AisocClient, log: SILENT_LOG };
    await hostInventoryTool.handle(ctx, hostInventoryTool.schema.parse({ q: "WS" }));
    expect(get).toHaveBeenCalledWith("/api/v1/hosts/inventory", { query: { hours: "24", limit: "200", q: "WS" } });
    expect(post).not.toHaveBeenCalled();
    expect(() => hostInventoryTool.schema.parse({ tenant_id: "00000000-0000-0000-0000-000000000001" })).toThrow();
    expect(hostInventoryTool.metadata.annotations?.readOnlyHint).toBe(true);
  });
});
