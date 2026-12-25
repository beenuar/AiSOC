/** ArchiveIcebergPanel: no table is said as such; a table shows how to read it. */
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
  apiHeaders: () => ({}),
}));

import { ARCHIVE_ICEBERG_URL, ArchiveIcebergPanel } from "./ArchiveIcebergPanel";

describe("ArchiveIcebergPanel", () => {
  beforeEach(() => {
    for (const k of Object.keys(state)) delete state[k];
    fetchMock.mockReset();
  });

  it("says there is no table yet rather than showing zero rows", () => {
    state[ARCHIVE_ICEBERG_URL] = {
      data: {
        metadataLocation: null,
        months: [],
        rowCount: null,
        lastRegisteredAt: null,
        lastError: null,
        read: null,
      },
    };
    render(<ArchiveIcebergPanel />);
    expect(screen.getByText(/No table yet/)).toBeInTheDocument();
    expect(screen.queryByText(/rows/)).not.toBeInTheDocument();
  });

  it("shows the metadata location, how to read it, and a failed commit", async () => {
    const loc =
      "s3://archive/aisoc-archive/iceberg/tenant=t/aisoc_archive/events/metadata/00002.metadata.json";
    state[ARCHIVE_ICEBERG_URL] = {
      data: {
        metadataLocation: loc,
        months: ["2026-09", "2026-10"],
        rowCount: 5,
        lastRegisteredAt: null,
        lastError: "FileNotFoundError: month=2026-07",
        read: { duckdb: `SELECT count(*) FROM iceberg_scan('${loc}');` },
      },
    };
    fetchMock.mockResolvedValue({ ok: true, json: async () => ({ added: ["2026-11"] }) });
    render(<ArchiveIcebergPanel />);
    expect(screen.getByText("2 months, 5 rows")).toBeInTheDocument();
    expect(screen.getByText(loc)).toBeInTheDocument();
    expect(screen.getByText(/Last commit failed: FileNotFoundError/)).toBeInTheDocument();
    await userEvent.click(screen.getByText("Add verified months now"));
    await waitFor(() => expect(screen.getByText("Added 2026-11.")).toBeInTheDocument());
  });
});
