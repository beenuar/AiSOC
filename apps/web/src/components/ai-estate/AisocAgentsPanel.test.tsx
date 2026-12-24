/**
 * AisocAgentsPanel: a failed read, nothing seen yet, and seen agents with the
 * alerts raised on them are three different screens. SWR is mocked at the
 * module boundary; the real fetcher throws on a non-2xx, which is what the
 * error state models.
 */
import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const swrState: { data: unknown; error: unknown; isLoading: boolean } = { data: undefined, error: undefined, isLoading: false };
const keys: string[] = [];

vi.mock("swr", () => ({
  __esModule: true,
  default: (key: string) => {
    keys.push(key);
    return { data: swrState.data, error: swrState.error, isLoading: swrState.isLoading };
  },
}));

import { AisocAgentsPanel } from "./AisocAgentsPanel";

const seen = {
  connectorId: "c",
  seen: true,
  agents: [
    {
      agent: "triage",
      externalId: "aisoc-agents/triage",
      models: ["gpt-4o"],
      tools: ["chat", "extract_iocs"],
      risk: 0,
      riskReasons: [],
      firstSeen: "2026-12-01T00:00:00Z",
      lastSeen: "2026-12-22T00:00:00Z",
      observationCount: 41,
    },
  ],
  rules: [{ ruleId: "det-application-085", ruleName: "Credential Material Present in an AI Prompt", open: 1, total: 2 }],
  recentAlerts: [
    { id: "al-1", title: "Credential Material Present in an AI Prompt", severity: "high", status: "new", ruleId: "det-application-085", ruleName: null, createdAt: null },
  ],
};

describe("AisocAgentsPanel", () => {
  beforeEach(() => {
    swrState.data = undefined;
    swrState.error = undefined;
    swrState.isLoading = false;
    keys.length = 0;
  });

  it("reads the self-observation route", () => {
    swrState.data = seen;
    render(<AisocAgentsPanel />);
    expect(keys).toContain("/api/v1/ai-security/aisoc-agents");
  });

  it("says a failed read failed, not that nothing happened", () => {
    swrState.error = new Error("500 Internal Server Error");
    render(<AisocAgentsPanel />);
    expect(screen.getByText(/Could not load AiSOC's own agent activity/)).toBeInTheDocument();
    expect(screen.queryByText(/Nothing has been seen/)).not.toBeInTheDocument();
  });

  it("says nothing has been seen and how reporting is switched on", () => {
    swrState.data = { ...seen, seen: false, agents: [], rules: [], recentAlerts: [] };
    render(<AisocAgentsPanel />);
    expect(screen.getByText(/Nothing has been seen from AiSOC's own agents/)).toBeInTheDocument();
    expect(screen.getByText("AISOC_AGENT_SELF_OBSERVATION")).toBeInTheDocument();
  });

  it("lists each agent, the rules that fired and links each alert", () => {
    swrState.data = seen;
    render(<AisocAgentsPanel />);
    expect(screen.getByText("triage")).toBeInTheDocument();
    expect(screen.getByText("chat, extract_iocs")).toBeInTheDocument();
    expect(screen.getByText("1 open of 2")).toBeInTheDocument();
    const link = screen.getByRole("link", { name: "Credential Material Present in an AI Prompt" });
    expect(link).toHaveAttribute("href", "/alerts/al-1");
  });
});
