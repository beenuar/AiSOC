/**
 * CommunityPrecisionPanel: unmeasured reads as unmeasured, a tenant rule is
 * never presented as pooled, and the switch sends the flipped value.
 */
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const state: Record<string, { data?: unknown; error?: unknown }> = {};
vi.mock("swr", () => ({
  __esModule: true,
  default: (key: string) => ({ data: state[key]?.data, error: state[key]?.error }),
  mutate: vi.fn(),
}));
const fetchMock = vi.fn();
vi.mock("@/lib/api", () => ({
  apiFetch: (...args: unknown[]) => fetchMock(...args),
  apiHeaders: () => ({ Authorization: "Bearer t" }),
}));

import {
  CommunityPrecisionPanel,
  PREVIEW_URL,
  RULES_URL,
  SHARING_URL,
} from "./CommunityPrecisionPanel";

const sharing = {
  enabled: false,
  collectorUrl: null,
  minDecidedToShare: 5,
  lastPublishedAt: null,
  lastPublishError: null,
  lastFetchedAt: null,
  lastFetchError: null,
};

describe("CommunityPrecisionPanel", () => {
  beforeEach(() => {
    for (const k of Object.keys(state)) delete state[k];
    fetchMock.mockReset();
  });

  it("names what is not measured or not pooled", () => {
    state[SHARING_URL] = { data: sharing };
    state[PREVIEW_URL] = {
      data: {
        rules: [
          { rule: "sql-injection-attempt", decided: 6, falsePositives: 2, validDetections: 4 },
        ],
      },
    };
    state[RULES_URL] = {
      data: {
        communityFetchedAt: null,
        items: [
          {
            ruleId: "det-application-001",
            ruleName: "SQL injection",
            communityKey: "sql-injection-attempt",
            decided: 6,
            precision: 0.6667,
            community: { precision: 0.6923, deployments: 3, decided: 26 },
          },
          {
            ruleId: "det-application-002",
            ruleName: "XSS",
            communityKey: "xss-attempt",
            decided: 0,
            precision: null,
            community: null,
          },
          {
            ruleId: "acme-vpn",
            ruleName: "Acme VPN",
            communityKey: null,
            decided: 10,
            precision: 0,
            community: null,
          },
        ],
      },
    };
    render(<CommunityPrecisionPanel />);
    expect(screen.getByText(/not connected to a community collector/)).toBeInTheDocument();
    expect(screen.getByText("69% (3 deployments, 26 decided)")).toBeInTheDocument();
    expect(screen.getByText("not published")).toBeInTheDocument();
    expect(screen.getByText("your own rule, not pooled")).toBeInTheDocument();
    expect(screen.getByText(/no verdicts/)).toBeInTheDocument();
  });

  it("opts in with the flipped value", async () => {
    state[SHARING_URL] = { data: sharing };
    state[PREVIEW_URL] = { data: { rules: [] } };
    state[RULES_URL] = { data: { communityFetchedAt: null, items: [] } };
    fetchMock.mockResolvedValue({ ok: true, json: async () => ({}) });
    render(<CommunityPrecisionPanel />);
    await userEvent.click(screen.getByLabelText(/Share this tenant/));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const [url, init] = fetchMock.mock.calls[0] as [string, { body: string }];
    expect(url).toBe(SHARING_URL);
    expect(JSON.parse(init.body)).toEqual({ enabled: true });
  });
});
