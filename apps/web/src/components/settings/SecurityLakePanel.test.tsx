/**
 * SecurityLakePanel: off reads as off, a failure shows its reason, and saving
 * sends the source location with keys only when typed.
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
  SECURITY_LAKE_DELIVERIES_URL,
  SECURITY_LAKE_SETTINGS_URL,
  SecurityLakePanel,
} from "./SecurityLakePanel";

const off = {
  configured: false,
  enabled: false,
  sourceLocation: "",
  region: "",
  accountId: "external",
  roleArn: "",
  externalId: "",
  s3Endpoint: "",
  keysStored: false,
  lastExportedAt: null,
};

describe("SecurityLakePanel", () => {
  beforeEach(() => {
    for (const k of Object.keys(state)) delete state[k];
    fetchMock.mockReset();
  });

  it("says off and that nothing was delivered", () => {
    state[SECURITY_LAKE_SETTINGS_URL] = { data: off };
    state[SECURITY_LAKE_DELIVERIES_URL] = { data: { items: [] } };
    render(<SecurityLakePanel />);
    expect(screen.getByText("Off")).toBeInTheDocument();
    expect(screen.getByText("Nothing has been delivered.")).toBeInTheDocument();
    expect(screen.queryByText("Deliver now")).not.toBeInTheDocument();
  });

  it("shows a failed delivery with its reason", () => {
    state[SECURITY_LAKE_SETTINGS_URL] = { data: { ...off, configured: true, enabled: true } };
    state[SECURITY_LAKE_DELIVERIES_URL] = {
      data: {
        items: [
          {
            id: "1",
            status: "failed",
            eventDay: "2026-12-21",
            objectKey: null,
            rows: 0,
            sha256: null,
            error: "NoSuchBucket: gone",
            createdAt: "",
          },
        ],
      },
    };
    render(<SecurityLakePanel />);
    expect(screen.getByText("NoSuchBucket: gone")).toBeInTheDocument();
    expect(screen.getByText("Delivering, nothing delivered yet")).toBeInTheDocument();
  });

  it("saves the source without keys unless typed", async () => {
    state[SECURITY_LAKE_SETTINGS_URL] = { data: off };
    state[SECURITY_LAKE_DELIVERIES_URL] = { data: { items: [] } };
    fetchMock.mockResolvedValue({ ok: true, json: async () => ({}) });
    render(<SecurityLakePanel />);
    await userEvent.type(
      screen.getByPlaceholderText(/aws-security-data-lake/),
      "s3://aws-security-data-lake-us-east-1-x/ext/aisoc/"
    );
    await userEvent.type(screen.getByPlaceholderText("us-east-1"), "us-east-1");
    await userEvent.click(screen.getByText("Save and deliver"));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const [url, init] = fetchMock.mock.calls[0] as [string, { method: string; body: string }];
    expect(url).toBe(SECURITY_LAKE_SETTINGS_URL);
    expect(JSON.parse(init.body)).toMatchObject({
      enabled: true,
      sourceLocation: "s3://aws-security-data-lake-us-east-1-x/ext/aisoc/",
      region: "us-east-1",
      accessKey: "",
      secretKey: "",
    });
  });
});
