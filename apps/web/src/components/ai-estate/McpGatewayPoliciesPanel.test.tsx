/**
 * McpGatewayPoliciesPanel: no policy reads as no tools, not as open; a save
 * sends what the form shows; the server's refusal is shown, not swallowed.
 */
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const swrState: { data: unknown; error: unknown; isLoading: boolean } = { data: undefined, error: undefined, isLoading: false };
const mutateMock = vi.fn();
vi.mock("swr", () => ({
  __esModule: true,
  default: () => ({ data: swrState.data, error: swrState.error, isLoading: swrState.isLoading }),
  mutate: (...args: unknown[]) => mutateMock(...args),
}));

const fetchMock = vi.fn();
vi.mock("@/lib/api", () => ({
  apiFetch: (...args: unknown[]) => fetchMock(...args),
  apiHeaders: () => ({ Authorization: "Bearer t" }),
}));

import { fromLines, McpGatewayPoliciesPanel, toLines } from "./McpGatewayPoliciesPanel";

const POLICY = {
  agentId: "support-bot",
  mode: "enforce",
  allowedTools: { github: ["get_issue", "search_issues"], filesystem: ["*"] },
  blockInjection: true,
  updatedAt: "2026-12-22T00:00:00Z",
};

describe("McpGatewayPoliciesPanel", () => {
  beforeEach(() => {
    swrState.data = undefined;
    swrState.error = undefined;
    fetchMock.mockReset();
    mutateMock.mockReset();
  });

  it("round-trips the one-line-per-server form", () => {
    expect(fromLines(toLines(POLICY.allowedTools))).toEqual(POLICY.allowedTools);
    expect(() => fromLines("no colon here")).toThrow(/server: tool/);
  });

  it("says no policy means no tools", () => {
    swrState.data = { items: [] };
    render(<McpGatewayPoliciesPanel />);
    expect(screen.getByText(/allows no agent any tool/)).toBeInTheDocument();
  });

  it("a failed read says so", () => {
    swrState.error = new Error("500 Internal Server Error");
    render(<McpGatewayPoliciesPanel />);
    expect(screen.getByText(/Could not load the gateway policies/)).toBeInTheDocument();
  });

  it("edits and saves what the form shows", async () => {
    swrState.data = { items: [POLICY] };
    fetchMock.mockResolvedValue({ ok: true, json: async () => POLICY });
    render(<McpGatewayPoliciesPanel />);
    expect(screen.getByText(/every tool/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Edit" }));
    await userEvent.selectOptions(screen.getByRole("combobox"), "monitor");
    await userEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const [url, init] = fetchMock.mock.calls[0] as [string, { method: string; body: string }];
    expect(url).toBe("/api/v1/ai-security/mcp-gateway/policies/support-bot");
    expect(init.method).toBe("PUT");
    expect(JSON.parse(init.body)).toEqual({ mode: "monitor", allowedTools: POLICY.allowedTools, blockInjection: true });
    expect(mutateMock).toHaveBeenCalledWith("/api/v1/ai-security/mcp-gateway/policies");
  });

  it("shows the server's refusal", async () => {
    swrState.data = { items: [] };
    fetchMock.mockResolvedValue({
      ok: false,
      status: 422,
      statusText: "Unprocessable Entity",
      json: async () => ({ detail: [{ msg: 'server "github": "*" already allows every tool; list it alone' }] }),
    });
    render(<McpGatewayPoliciesPanel />);
    await userEvent.type(screen.getByPlaceholderText("support-bot"), "bot");
    await userEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(await screen.findByText(/already allows every tool/)).toBeInTheDocument();
  });
});
