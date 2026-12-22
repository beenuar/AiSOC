/**
 * CaseSharesPanel and SharedCaseView: the link is shown once, the grant sends
 * what the form shows, the recipient's page sends the fragment as a header and
 * renders only what came back.
 */
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const swrState: { data: unknown; error: unknown } = { data: undefined, error: undefined };
const mutateMock = vi.fn();
vi.mock("swr", () => ({
  __esModule: true,
  default: () => ({ data: swrState.data, error: swrState.error, mutate: mutateMock }),
}));
const apiFetchMock = vi.fn();
vi.mock("@/lib/api", () => ({
  apiFetch: (...args: unknown[]) => apiFetchMock(...args),
  apiHeaders: () => ({ Authorization: "Bearer t" }),
}));

import { CaseSharesPanel } from "./CaseSharesPanel";
import SharedCaseView from "./SharedCaseView";

describe("CaseSharesPanel", () => {
  beforeEach(() => {
    swrState.data = [];
    swrState.error = undefined;
    apiFetchMock.mockReset();
    mutateMock.mockReset();
  });

  it("creates a grant and shows the link once", async () => {
    apiFetchMock.mockResolvedValue({ ok: true, json: async () => ({ url: "https://soc.example/shared/case#aisoc_share_abc" }) });
    render(<CaseSharesPanel caseId="c-1" />);
    await userEvent.click(screen.getByRole("button", { name: "Share this case" }));
    await userEvent.type(screen.getByLabelText("Recipient email"), "ir@partner.example");
    await userEvent.click(screen.getByLabelText(/Let them add comments/));
    await userEvent.click(screen.getByRole("button", { name: "Create link" }));
    expect(await screen.findByText("https://soc.example/shared/case#aisoc_share_abc")).toBeInTheDocument();
    expect(screen.getByText(/will not be shown again/)).toBeInTheDocument();
    const [url, init] = apiFetchMock.mock.calls[0] as [string, { method: string; body: string }];
    expect(url).toBe("/api/v1/cases/c-1/shares");
    expect(JSON.parse(init.body)).toEqual({ recipientEmail: "ir@partner.example", recipientOrg: null, scopes: ["alerts", "iocs", "comment"], expiresInHours: 72 });
  });

  it("lists grants and revokes an active one", async () => {
    swrState.data = [
      { id: "s-1", recipientEmail: "ir@partner.example", recipientOrg: "Partner IR", scopes: ["alerts"], expiresAt: "2099-01-01T00:00:00Z", revokedAt: null, active: true, lastUsedAt: null, useCount: 2 },
      { id: "s-2", recipientEmail: "old@partner.example", recipientOrg: null, scopes: [], expiresAt: "2020-01-01T00:00:00Z", revokedAt: "2020-01-01T00:00:00Z", active: false, lastUsedAt: null, useCount: 0 },
    ];
    apiFetchMock.mockResolvedValue({ ok: true, json: async () => ({}) });
    render(<CaseSharesPanel caseId="c-1" />);
    expect(screen.getByText("1 active link")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Share this case" }));
    expect(screen.getByText("revoked")).toBeInTheDocument();
    expect(screen.getByText("used 2 times")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(apiFetchMock).toHaveBeenCalledWith("/api/v1/cases/c-1/shares/s-1", expect.objectContaining({ method: "DELETE" })));
  });

  it("does not break on data that is not a list", () => {
    swrState.data = { not: "a list" };
    render(<CaseSharesPanel caseId="c-1" />);
    expect(screen.getByText("0 active links")).toBeInTheDocument();
  });
});

describe("SharedCaseView", () => {
  const fetchMock = vi.fn();
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
    window.location.hash = "#aisoc_share_tok";
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    window.location.hash = "";
  });

  it("sends the fragment as a header and renders only what came back", async () => {
    fetchMock.mockResolvedValue({
      ok: true,
      json: async () => ({
        case: { caseNumber: "INC-7", title: "C2 on WS-12", description: "Beaconing", severity: "high", status: "investigating", updatedAt: null },
        grant: { recipient: "ir@partner.example", organisation: null, scopes: ["iocs"], expiresAt: "2099-01-01T00:00:00Z", canComment: false },
        iocs: [{ type: "ip", value: "45.9.148.99" }],
      }),
    });
    render(<SharedCaseView />);
    expect(await screen.findByText("INC-7: C2 on WS-12")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/shared/case", expect.objectContaining({ headers: { "X-AiSOC-Share-Token": "aisoc_share_tok" } }));
    expect(screen.getByText("45.9.148.99")).toBeInTheDocument();
    expect(screen.queryByText("Alerts")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send comment" })).not.toBeInTheDocument();
  });

  it("shows the API's refusal", async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 404, json: async () => ({ detail: "This link does not give access to a case." }) });
    render(<SharedCaseView />);
    expect(await screen.findByRole("alert")).toHaveTextContent("This link does not give access to a case.");
  });
});
