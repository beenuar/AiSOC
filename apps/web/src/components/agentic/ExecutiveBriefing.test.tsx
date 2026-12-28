import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { SWRConfig } from "swr";

const briefing = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, agenticApi: { briefing: (days: number) => briefing(days) } };
});

import { ExecutiveBriefing } from "./ExecutiveBriefing";

function renderIt() {
  return render(
    <SWRConfig
      value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}
    >
      <ExecutiveBriefing />
    </SWRConfig>
  );
}

const body = {
  tenant_id: "t",
  period: { from: "2026-12-21T00:00:00+00:00", to: "2026-12-28T00:00:00+00:00", days: 7 },
  headline: "2 AI attack agents in the last 7 days: 1 contained, 1 not contained.",
  agents: {
    sources: 3,
    ai_agents: 2,
    confirmed: 2,
    likely: 0,
    automated: 1,
    inconclusive: 0,
    authorised_tests: 0,
  },
  response: {
    ai_agents_contained: 1,
    ai_agents_kept_acting_after_containment: 0,
    ai_agents_not_contained: 1,
    ai_agents_not_read: 0,
    containment_runs: 1,
    median_time_to_contain_seconds: 300,
    ahead_of_attacker_rate: null,
    furthest_stage_uncontained: "initial-access",
  },
  exposure: { measured: false, assets_scored: 0, critical: null, high: null, top: [] },
  own_ai: { unreviewed_ai_assets: 1, refused_still_running: 0, prompt_infections: 1 },
  decisions: [
    {
      kind: "turn_on_containment",
      title: "Turn on containment, in preview",
      detail: "1 AI agent went uncontained.",
      count: 1,
    },
  ],
  readiness: {
    score: 43,
    stage: "developing",
    measured: 6,
    of: 7,
    next_steps: [{ key: "deceive", label: "Deceive them", step: "Plant a decoy." }],
  },
  markdown: "# AI attack agents: executive briefing\n",
};

beforeEach(() => briefing.mockReset());

describe("ExecutiveBriefing", () => {
  it("answers the four questions and lists the decisions, saying what was not measured", async () => {
    briefing.mockResolvedValue(body);
    renderIt();
    expect(await screen.findByText(body.headline)).toBeTruthy();
    expect(briefing).toHaveBeenCalledWith(7);
    expect(screen.getByText("5 minutes")).toBeTruthy();
    expect(screen.getAllByText("Not measured").length).toBeGreaterThan(0);
    expect(screen.getByText(/no exposed asset has been discovered and scored/)).toBeTruthy();
    expect(screen.getByText("initial-access")).toBeTruthy();
    expect(screen.getByText("Turn on containment, in preview.")).toBeTruthy();
    expect(screen.getByText(/Readiness 43\/100 \(developing\), over 6 of 7 dimensions/)).toBeTruthy();
    expect(screen.getByText("Deceive them: Plant a decoy.")).toBeTruthy();
  });

  it("asks for another period", async () => {
    briefing.mockResolvedValue(body);
    renderIt();
    await screen.findByText(body.headline);
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "30" } });
    await vi.waitFor(() => expect(briefing).toHaveBeenCalledWith(30));
  });

  it("shows no figures when the briefing cannot be built", async () => {
    briefing.mockRejectedValueOnce(new Error("HTTP 500"));
    renderIt();
    expect(await screen.findByText(/The briefing could not be built: HTTP 500/)).toBeTruthy();
    expect(screen.queryByText("AI attack agents")).toBeNull();
  });
});
