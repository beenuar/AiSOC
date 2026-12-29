import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { SWRConfig } from "swr";

const lab = vi.fn();
const labDrill = vi.fn();
const labAttempt = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    agenticApi: {
      lab: () => lab(),
      labDrill: (id: string) => labDrill(id),
      labAttempt: (id: string, a: unknown) => labAttempt(id, a),
    },
  };
});

import { TrainingLab } from "./TrainingLab";

function renderIt() {
  return render(
    <SWRConfig
      value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}
    >
      <TrainingLab />
    </SWRConfig>
  );
}

const drill = {
  id: "mutation-after-block",
  title: "The payload that kept changing",
  difficulty: "starter",
  summary: "A blocked injection attempt comes back in a new form.",
  synthetic: true,
  briefing: "The WAF blocked a SQL injection attempt.",
  evidence: [
    { id: "mutation", text: "After the first block, the payload came back URL-encoded." },
    { id: "hours", text: "The activity started at 03:10 local time." },
  ],
  questions: {
    verdict: [
      { value: "ai_agent", label: "ai agent" },
      { value: "automated", label: "automated" },
    ],
    scenario: [
      { value: "none", label: "None of these" },
      { value: "tempo_intrusion", label: "An AI agent's tempo against your services" },
    ],
    action: [
      { value: "block_ip", label: "Block the source address at the firewall" },
      { value: "watch", label: "Watch: no containment action yet" },
    ],
  },
};

beforeEach(() => {
  lab.mockReset();
  labDrill.mockReset();
  labAttempt.mockReset();
  lab.mockResolvedValue({
    synthetic: true,
    drills: [drill],
    attempts: [{ id: "a", scenario_id: drill.id, score: 60, created_at: "x" }],
  });
  labDrill.mockResolvedValue(drill);
});

describe("TrainingLab", () => {
  it("lists drills with the learner best score", async () => {
    renderIt();
    expect(await screen.findByText(drill.title)).toBeTruthy();
    expect(screen.getByText("best 60/100")).toBeTruthy();
  });

  it("takes a drill, labels it synthetic, sends the answers and shows the score and why", async () => {
    labAttempt.mockResolvedValue({
      id: "r",
      scenario_id: drill.id,
      score: 80,
      synthetic: true,
      key: {
        verdict: "ai_agent",
        scenario: "tempo_intrusion",
        action: "block_ip",
        evidence: ["mutation"],
      },
      explanation: "Each block changed what came next.",
      breakdown: {
        verdict: { given: "ai_agent", expected: "ai_agent", points: 40, of: 40 },
        scenario: { given: "tempo_intrusion", expected: "tempo_intrusion", points: 20, of: 20 },
        action: { given: "watch", expected: "block_ip", points: 0, of: 20 },
        evidence: { given: ["mutation"], expected: ["mutation"], points: 20, of: 20 },
      },
    });
    renderIt();
    fireEvent.click(await screen.findByText(drill.title));
    expect(await screen.findByText(/Training scenario: synthetic data/)).toBeTruthy();
    const submit = screen.getByRole("button", { name: "Submit answers" }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText(drill.evidence[0].text));
    fireEvent.click(screen.getByLabelText("ai agent"));
    fireEvent.click(screen.getByLabelText("An AI agent's tempo against your services"));
    fireEvent.click(screen.getByLabelText("Watch: no containment action yet"));
    expect(submit.disabled).toBe(false);
    fireEvent.click(submit);
    expect(await screen.findByText("Score: 80 / 100")).toBeTruthy();
    expect(labAttempt).toHaveBeenCalledWith(drill.id, {
      verdict: "ai_agent",
      scenario: "tempo_intrusion",
      action: "watch",
      evidence: ["mutation"],
    });
    expect(screen.getByText("Each block changed what came next.")).toBeTruthy();
    expect(screen.getByText(/First action: 0\/20/)).toBeTruthy();
  });
});
