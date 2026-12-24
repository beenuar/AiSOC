/** ExecutableGapPanel: totals and per-source reasons, and a named failure. */
import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const state: Record<string, { data?: unknown; error?: unknown }> = {};
vi.mock("swr", () => ({
  __esModule: true,
  default: (key: string) => ({ data: state[key]?.data, error: state[key]?.error }),
}));
vi.mock("@/lib/api", () => ({ apiFetch: vi.fn(), apiHeaders: () => ({}) }));

import { EXECUTABLE_GAP_URL, ExecutableGapPanel } from "./ExecutableGapPanel";

describe("ExecutableGapPanel", () => {
  beforeEach(() => {
    for (const k of Object.keys(state)) delete state[k];
  });

  it("shows the totals and why a source does not run", () => {
    state[EXECUTABLE_GAP_URL] = {
      data: {
        onDisk: 7409,
        executable: 3524,
        notExecutable: 3885,
        sources: [
          {
            source: "splunk-imports",
            onDisk: 2005,
            executable: 0,
            notExecutable: 2005,
            reasons: [{ reason: "no SPL translator", rules: 2005 }],
          },
          { source: "endpoint", onDisk: 296, executable: 291, notExecutable: 5, reasons: [] },
        ],
      },
    };
    render(<ExecutableGapPanel />);
    expect(screen.getByText(/3,524 of 7,409 rules on disk run/)).toBeInTheDocument();
    expect(screen.getByText("no SPL translator (2005)")).toBeInTheDocument();
    expect(screen.getByText("0 / 2005")).toBeInTheDocument();
  });

  it("names a failed read instead of showing zeros", () => {
    state[EXECUTABLE_GAP_URL] = { error: new Error("503 Service Unavailable") };
    render(<ExecutableGapPanel />);
    expect(screen.getByText(/Could not load the rule counts/)).toBeInTheDocument();
    expect(screen.queryByText(/rules on disk run/)).not.toBeInTheDocument();
  });
});
