/**
 * A2aView: failed reads say so, empty states are named, registration and
 * delegation send what the form shows, and the server's refusal is shown.
 */
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const state: Record<string, { data?: unknown; error?: unknown }> = {};
const mutateMock = vi.fn();
vi.mock("swr", () => ({
  __esModule: true,
  default: (key: string) => ({
    data: state[key]?.data,
    error: state[key]?.error,
    isLoading: false,
  }),
  mutate: (...args: unknown[]) => mutateMock(...args),
}));
const fetchMock = vi.fn();
vi.mock("@/lib/api", () => ({
  apiFetch: (...args: unknown[]) => fetchMock(...args),
  apiHeaders: () => ({ Authorization: "Bearer t" }),
}));

import A2aView, { DELEGATIONS_URL, REMOTE_AGENTS_URL } from "./A2aView";

const AGENT = {
  id: "ag-1",
  name: "Intel agent",
  cardUrl: "https://intel.example/.well-known/agent-card.json",
  endpointUrl: "https://intel.example/rpc",
  protocolVersion: "1.0",
  hasToken: true,
  skills: [{ id: "ioc", name: "IOC lookup", description: "" }],
  createdAt: "2026-12-22T00:00:00Z",
};

describe("A2aView", () => {
  beforeEach(() => {
    for (const k of Object.keys(state)) delete state[k];
    fetchMock.mockReset();
    mutateMock.mockReset();
  });

  it("names empty and failed states", () => {
    state[REMOTE_AGENTS_URL] = { data: [] };
    state[DELEGATIONS_URL] = { error: new Error("500 Internal Server Error") };
    render(<A2aView />);
    expect(screen.getByText("No outside agent is registered.")).toBeInTheDocument();
    expect(screen.getByText(/Could not load delegated work/)).toBeInTheDocument();
    expect(screen.getByText(/\.well-known\/agent-card\.json/)).toBeInTheDocument();
  });

  it("registers from a card URL and shows a refusal", async () => {
    state[REMOTE_AGENTS_URL] = { data: [] };
    state[DELEGATIONS_URL] = { data: [] };
    fetchMock.mockResolvedValue({
      ok: false,
      status: 422,
      statusText: "x",
      json: async () => ({ detail: "refused to contact http://10.0.0.5/card" }),
    });
    render(<A2aView />);
    await userEvent.type(
      screen.getByPlaceholderText("https://agent.example.com/.well-known/agent-card.json"),
      "http://10.0.0.5/card"
    );
    await userEvent.click(screen.getByRole("button", { name: "Register" }));
    expect(await screen.findByText(/refused to contact/)).toBeInTheDocument();
    const [url, init] = fetchMock.mock.calls[0] as [string, { method: string; body: string }];
    expect(url).toBe(REMOTE_AGENTS_URL);
    expect(JSON.parse(init.body)).toEqual({ cardUrl: "http://10.0.0.5/card", token: null });
  });

  it("delegates on behalf of a case and lists the answer", async () => {
    state[REMOTE_AGENTS_URL] = { data: [AGENT] };
    state[DELEGATIONS_URL] = {
      data: [
        {
          id: "d-1",
          remoteAgentId: "ag-1",
          caseId: "c-1",
          requestText: "What about 45.9.148.99?",
          remoteTaskId: "t-1",
          contextId: null,
          state: "TASK_STATE_COMPLETED",
          responseText: "known C2 node",
          error: null,
          createdAt: "",
          updatedAt: "",
        },
      ],
    };
    fetchMock.mockResolvedValue({ ok: true, json: async () => ({}) });
    render(<A2aView />);
    expect(screen.getByText("known C2 node")).toBeInTheDocument();
    expect(screen.getByText("completed")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByRole("combobox"), "ag-1");
    await userEvent.type(screen.getByRole("textbox", { name: /Message/ }), "Look up this hash");
    await userEvent.type(screen.getByRole("textbox", { name: /Case ID/ }), "c-2");
    await userEvent.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const [url, init] = fetchMock.mock.calls[0] as [string, { body: string }];
    expect(url).toBe("/api/v1/a2a/remote-agents/ag-1/delegations");
    expect(JSON.parse(init.body)).toEqual({ text: "Look up this hash", caseId: "c-2" });
    expect(mutateMock).toHaveBeenCalledWith(DELEGATIONS_URL);
  });
});
