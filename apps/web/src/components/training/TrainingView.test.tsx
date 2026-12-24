/**
 * TrainingView: an empty list says why, a drill sends exactly what was
 * answered, and the result shows unscored parts as unscored.
 */
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const state: { data?: unknown; error?: unknown } = {};
vi.mock("swr", () => ({
  __esModule: true,
  default: () => ({ data: state.data, error: state.error }),
  mutate: vi.fn(),
}));
const fetchMock = vi.fn();
vi.mock("@/lib/api", () => ({
  apiFetch: (...args: unknown[]) => fetchMock(...args),
  apiHeaders: () => ({ Authorization: "Bearer t" }),
}));

import TrainingView from "./TrainingView";

const ATTEMPT = {
  id: "at-1",
  caseId: "c-1",
  score: null,
  submittedAt: null,
  scenario: {
    caseNumber: "INC-7",
    title: "C2 on WS-12",
    alerts: [
      { title: "Beacon to rare domain", description: "", severity: "high", source: "edr", eventTime: null, hosts: ["WS-12"], users: [], ips: [], evidence: "GET /beacon" },
    ],
  },
};

describe("TrainingView", () => {
  beforeEach(() => {
    state.data = undefined;
    state.error = undefined;
    fetchMock.mockReset();
  });

  it("says why there is nothing to train on", () => {
    state.data = { items: [] };
    render(<TrainingView />);
    expect(screen.getByText(/A case qualifies once it is resolved or closed/)).toBeInTheDocument();
  });

  it("runs a drill and shows the breakdown", async () => {
    state.data = { items: [{ caseId: "c-1", caseNumber: "INC-7", title: "C2 on WS-12", alertCount: 1, closedAt: null, myBestScore: null }] };
    fetchMock
      .mockResolvedValueOnce({ ok: true, json: async () => ATTEMPT })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          ...ATTEMPT,
          score: 83,
          submittedAt: "2026-12-22T00:00:00Z",
          breakdown: {
            outOf: 60,
            parts: {
              verdict: { scored: true, earned: 1, weight: 40 },
              severity: { scored: true, earned: 0.5, weight: 20 },
              techniques: { scored: false, reason: "the case recorded no ATT&CK techniques" },
            },
          },
          answerKey: { verdict: "true_positive", severity: "high", techniques: [], actions: ["isolate_host"] },
        }),
      });
    render(<TrainingView />);
    expect(screen.getByText("not attempted")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Start" }));
    expect(await screen.findByText("GET /beacon")).toBeInTheDocument();
    await userEvent.click(screen.getByLabelText("True positive"));
    await userEvent.selectOptions(screen.getByRole("combobox"), "medium");
    await userEvent.type(screen.getByPlaceholderText("T1071.001, T1059"), "T1071.001, T1573");
    await userEvent.type(screen.getByPlaceholderText("isolate_host, disable_user"), "isolate_host");
    await userEvent.click(screen.getByRole("button", { name: "Submit" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    const [url, init] = fetchMock.mock.calls[1] as [string, { body: string }];
    expect(url).toBe("/api/v1/training/attempts/at-1/submit");
    expect(JSON.parse(init.body)).toEqual({ verdict: "true_positive", severity: "medium", techniques: ["T1071.001", "T1573"], actions: ["isolate_host"] });
    expect(await screen.findByText("Score: 83")).toBeInTheDocument();
    expect(screen.getByText(/not scored, the case recorded no ATT&CK techniques/)).toBeInTheDocument();
    expect(screen.getByText(/Approved actions: isolate_host/)).toBeInTheDocument();
  });
});
