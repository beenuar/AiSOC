/** ScaleReportPanel: measured figures show with their run; unmeasured ones never read as zero. */
import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const state: Record<string, { data?: unknown; error?: unknown }> = {};
vi.mock("swr", () => ({
  __esModule: true,
  default: (key: string) => ({ data: state[key]?.data, error: state[key]?.error }),
}));
vi.mock("@/lib/api", () => ({ apiFetch: vi.fn(), apiHeaders: () => ({}) }));

import { SCALE_REPORT_URL, ScaleReportPanel } from "./ScaleReportPanel";

const report = {
  latest_measured_at: "2026-10-11T06:01:33+00:00",
  slo_disclaimer: "These are measurements of one deployment.",
  headlines: {
    compose: {
      label: "docker-compose",
      highest_ingest_accepted_eps: {
        measured: true,
        value: 397.64,
        run: "docs/perf/results/2026-10-07-compose-depth-baseline.json",
      },
      highest_pipeline_eps: {
        measured: true,
        value: 176.86,
        run: "docs/perf/results/2026-09-27-compose-saturation.json",
      },
      steady_latency_p95_ms: { measured: false, reason: "no steady run" },
    },
  },
  cost: {
    storage_usd_per_raw_tb: { measured: false, modeled: true, value: 30.07 },
    compute_usd_per_gb_ingested: {
      measured: false,
      reason: "no run records the bytes it ingested",
    },
  },
  reference_hardware: {
    measured: false,
    reason: "no reference result is committed yet",
    profile: { name: "aisoc-reference-v1", vcpus: 8, memory_gib: 32 },
  },
};

describe("ScaleReportPanel", () => {
  beforeEach(() => {
    for (const k of Object.keys(state)) delete state[k];
  });

  it("shows each measured figure with the run behind it", () => {
    state[SCALE_REPORT_URL] = { data: report };
    render(<ScaleReportPanel />);
    const cell = screen.getByText("397.64 events/s");
    expect(cell).toHaveAttribute("title", "2026-10-07-compose-depth-baseline.json");
    expect(screen.getByText(/modeled from reference list prices/)).toBeInTheDocument();
    expect(screen.getByText(/Latest run: 2026-10-11/)).toBeInTheDocument();
  });

  it("says not measured, with the reason, and never zero", () => {
    state[SCALE_REPORT_URL] = { data: report };
    render(<ScaleReportPanel />);
    expect(screen.getByText("Not measured")).toBeInTheDocument();
    expect(screen.getByText(/Compute per GB ingested: Not measured/)).toBeInTheDocument();
    expect(screen.getByText(/32 GiB\): Not measured/)).toBeInTheDocument();
    expect(screen.getByText(/no run records the bytes it ingested/)).toBeInTheDocument();
    expect(screen.getByText(/no reference result is committed yet/)).toBeInTheDocument();
    expect(screen.queryByText(/^0 /)).not.toBeInTheDocument();
  });
});
