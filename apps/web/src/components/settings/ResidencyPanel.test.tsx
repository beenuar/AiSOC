/**
 * ResidencyPanel: an unknown region never reads as in region, refusals are
 * listed, and enforcing sends the region.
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

import { RESIDENCY_URL, RESIDENCY_VIOLATIONS_URL, ResidencyPanel } from "./ResidencyPanel";

const posture = {
  dataRegion: "eu",
  enforced: true,
  deployment: { dataRegion: "eu-west-1", llmRegion: null },
  destinations: [
    {
      destination: "data storage (this deployment)",
      region: "eu-west-1",
      inRegion: true,
      reason: "",
    },
    {
      destination: "model calls (this deployment's model)",
      region: null,
      inRegion: false,
      reason: "",
    },
  ],
};

describe("ResidencyPanel", () => {
  beforeEach(() => {
    for (const k of Object.keys(state)) delete state[k];
    fetchMock.mockReset();
  });

  it("shows an unknown region as unknown, and lists refusals", () => {
    state[RESIDENCY_URL] = { data: posture };
    state[RESIDENCY_VIOLATIONS_URL] = {
      data: {
        items: [
          {
            id: "1",
            expectedRegion: "eu",
            actualRegion: "us-east-1",
            operation: "model call",
            at: "2026-12-22T10:00:00Z",
          },
        ],
      },
    };
    render(<ResidencyPanel />);
    expect(screen.getByText("Enforced: data stays in eu")).toBeInTheDocument();
    expect(screen.getByText("region unknown")).toBeInTheDocument();
    expect(screen.getByText("in region")).toBeInTheDocument();
    expect(screen.getByText("outside or unknown")).toBeInTheDocument();
    expect(screen.getByText("to us-east-1, region eu")).toBeInTheDocument();
  });

  it("shows the API refusal when enforcing is not possible", async () => {
    state[RESIDENCY_URL] = { data: { ...posture, enforced: false, dataRegion: null } };
    state[RESIDENCY_VIOLATIONS_URL] = { data: { items: [] } };
    fetchMock.mockResolvedValue({
      ok: false,
      status: 422,
      json: async () => ({ detail: "storage is outside eu" }),
    });
    render(<ResidencyPanel />);
    expect(screen.getByText("Nothing has been refused.")).toBeInTheDocument();
    await userEvent.type(screen.getByPlaceholderText("eu"), "eu");
    await userEvent.click(screen.getByText("Enforce"));
    await waitFor(() =>
      expect(screen.getByText("Not saved: storage is outside eu")).toBeInTheDocument()
    );
    const [url, init] = fetchMock.mock.calls[0] as [string, { body: string }];
    expect(url).toBe(RESIDENCY_URL);
    expect(JSON.parse(init.body)).toEqual({ dataRegion: "eu", enforced: true });
  });
});
