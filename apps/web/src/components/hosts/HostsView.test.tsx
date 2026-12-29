import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { SWRConfig } from "swr";

const inventory = vi.fn();
const addExpected = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    hostsApi: {
      inventory: (p: unknown) => inventory(p),
      addExpected: (b: unknown) => addExpected(b),
      removeExpected: vi.fn(),
    },
  };
});

import { HostsView } from "./HostsView";

function renderIt() {
  return render(
    <SWRConfig
      value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}
    >
      <HostsView />
    </SWRConfig>
  );
}

const body = {
  window_hours: 24,
  totals: {
    hosts: 2,
    events: 14,
    events_without_host: 1,
    collectors: 1,
    expected: 2,
    reporting: 1,
    quiet: 0,
    stale: 0,
    silent: 1,
  },
  hosts: [
    {
      host: "WS-01",
      events: 11,
      first_seen: "2026-12-28T09:00:00Z",
      last_seen: "2026-12-28T10:00:00Z",
      sources: ["inbox:generic-json"],
      collectors: ["fluentbit-site-a"],
      alerts: 1,
      explore: "/explore?host=WS-01",
    },
    {
      host: "WS-02",
      events: 3,
      first_seen: null,
      last_seen: "2026-12-28T09:40:00Z",
      sources: ["inbox:generic-json"],
      collectors: ["fluentbit-site-a"],
      alerts: 0,
      explore: "/explore?host=WS-02",
    },
  ],
  collectors: [
    {
      name: "fluentbit-site-a",
      kind: "inbox",
      hosts: 2,
      events: 14,
      last_seen: "2026-12-28T10:00:00Z",
    },
  ],
  expected: [
    {
      id: "e1",
      kind: "host",
      name: "WS-03",
      stale_after_minutes: 60,
      note: "",
      status: "silent",
      explanation: "Nothing received in the last 7 days.",
      last_seen: null,
      usual_gap_minutes: null,
    },
  ],
};

beforeEach(() => {
  inventory.mockReset();
  addExpected.mockReset();
});

describe("HostsView", () => {
  it("lists hosts without alerts, the collector that relays them, and a silent expected host", async () => {
    inventory.mockResolvedValue(body);
    renderIt();
    expect(await screen.findByText("WS-02")).toBeTruthy();
    expect((screen.getByText("WS-01").closest("a") as HTMLAnchorElement).getAttribute("href")).toBe(
      "/explore?host=WS-01"
    );
    expect(screen.getByText("silent")).toBeTruthy();
    expect(screen.getByText("Nothing received in the last 7 days.")).toBeTruthy();
    expect(screen.getAllByText("fluentbit-site-a").length).toBeGreaterThan(0);
  });

  it("registers an expected host", async () => {
    inventory.mockResolvedValue(body);
    addExpected.mockResolvedValue({ id: "e2" });
    renderIt();
    await screen.findByText("WS-02");
    fireEvent.change(screen.getByPlaceholderText("WS-01 or the collector's token label"), {
      target: { value: "DB-01" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Expect it" }));
    await vi.waitFor(() =>
      expect(addExpected).toHaveBeenCalledWith({
        kind: "host",
        name: "DB-01",
        stale_after_minutes: 60,
      })
    );
  });

  it("says how to get hosts when there are none", async () => {
    inventory.mockResolvedValue({
      ...body,
      totals: { ...body.totals, hosts: 0 },
      hosts: [],
      collectors: [],
      expected: [],
    });
    renderIt();
    expect(await screen.findByText(/No host sent telemetry in this window/)).toBeTruthy();
    expect(screen.getByText(/give each forwarder its own token/)).toBeTruthy();
  });
});
