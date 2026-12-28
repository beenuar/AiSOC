import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { SWRConfig } from "swr";

const maturity = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, agenticApi: { maturity: () => maturity() } };
});

import { ReadinessPanel } from "./ReadinessPanel";

function renderIt() {
  return render(
    <SWRConfig
      value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}
    >
      <ReadinessPanel />
    </SWRConfig>
  );
}

beforeEach(() => maturity.mockReset());

describe("ReadinessPanel", () => {
  it("shows each measured dimension with its evidence and next step, and says what was not measured", async () => {
    maturity.mockResolvedValue({
      score: 56,
      stage: "defined",
      measured: 2,
      of: 3,
      assessed_at: "x",
      next_steps: [],
      dimensions: [
        {
          key: "see",
          label: "See AI agents",
          level: 3,
          of: 3,
          evidence: ["1 edge connector enabled"],
          next_step: null,
        },
        {
          key: "contain",
          label: "Contain at machine speed",
          level: 1,
          of: 3,
          evidence: ["1 scenario in preview"],
          next_step: "Move a scenario to live.",
        },
        {
          key: "govern_own_ai",
          label: "Govern our own AI",
          level: null,
          of: 3,
          evidence: ["Not measured: the AI inventory is empty"],
          next_step: "Connect an AI discovery source.",
        },
      ],
    });
    renderIt();
    expect(await screen.findByText("56/100")).toBeTruthy();
    expect(screen.getByText("defined, over 2 of 3 dimensions measured")).toBeTruthy();
    expect(screen.getByText("not measured")).toBeTruthy();
    expect(screen.getByText("Next: Move a scenario to live.")).toBeTruthy();
    expect(screen.queryByText(/Next: .*See AI agents/)).toBeNull();
  });

  it("says so when readiness cannot be measured", async () => {
    maturity.mockRejectedValueOnce(new Error("HTTP 500"));
    renderIt();
    expect(await screen.findByText("Readiness could not be measured.")).toBeTruthy();
  });
});
