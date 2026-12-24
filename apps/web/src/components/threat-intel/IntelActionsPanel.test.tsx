/**
 * IntelActionsPanel: empty is named, outcomes link to their case and alert,
 * and a switch sends both settings.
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

import { INTEL_ACTIONS_URL, INTEL_SETTINGS_URL, IntelActionsPanel } from "./IntelActionsPanel";

describe("IntelActionsPanel", () => {
  beforeEach(() => {
    for (const k of Object.keys(state)) delete state[k];
    fetchMock.mockReset();
  });

  it("names the empty state", () => {
    state[INTEL_SETTINGS_URL] = { data: { leakedCredentials: true, brandImpersonation: true, lastSweptAt: null } };
    state[INTEL_ACTIONS_URL] = { data: { items: [] } };
    render(<IntelActionsPanel />);
    expect(screen.getByText(/No exposed credential or brand impersonation/)).toBeInTheDocument();
    expect(screen.getByText("not checked yet")).toBeInTheDocument();
  });

  it("lists outcomes and switches a response off", async () => {
    state[INTEL_SETTINGS_URL] = { data: { leakedCredentials: true, brandImpersonation: true, lastSweptAt: null } };
    state[INTEL_ACTIONS_URL] = {
      data: {
        items: [
          { id: "1", alertId: "a-1", kind: "brand_impersonation", subject: "examp1e-login.com", source: "cyble-vision", outcome: "case_opened", approvalId: null, approvalStatus: null, caseId: "c-1", caseStatus: "new", createdAt: "" },
          { id: "2", alertId: "a-2", kind: "leaked_credential", subject: "alice@example.com", source: "cyble-vision", outcome: "approval_proposed", approvalId: "ap-1", approvalStatus: "pending", caseId: null, caseStatus: null, createdAt: "" },
        ],
      },
    };
    fetchMock.mockResolvedValue({ ok: true, json: async () => ({}) });
    render(<IntelActionsPanel />);
    expect(screen.getByText("takedown case opened")).toBeInTheDocument();
    expect(screen.getByText("approval pending")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /case new/ })).toHaveAttribute("href", "/cases/c-1");
    await userEvent.click(screen.getByLabelText(/Open takedown cases/));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const [url, init] = fetchMock.mock.calls[0] as [string, { method: string; body: string }];
    expect(url).toBe(INTEL_SETTINGS_URL);
    expect(JSON.parse(init.body)).toEqual({ leakedCredentials: true, brandImpersonation: false });
  });
});
