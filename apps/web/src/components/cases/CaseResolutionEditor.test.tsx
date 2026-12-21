import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import useSWR, { SWRConfig, useSWRConfig } from "swr";
import type { Case } from "@/lib/api";
import { NavigationTestProvider } from "@/test/NavigationTestProvider";
import { CaseWorkspace } from "./CaseWorkspace";

const toasts = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("react-hot-toast", () => ({ default: Object.assign(vi.fn(), toasts) }));
vi.mock("@/lib/demoFallback", () => ({ canUseDemoData: () => false }));
vi.mock("./InvestigationLedger", () => ({ InvestigationLedger: () => null }));
vi.mock("./RelatedCasesPanel", () => ({ RelatedCasesPanel: () => null }));
vi.mock("./WarRoomPanel", () => ({ WarRoomPanel: () => null }));
vi.mock("./RegulatoryClocksPanel", () => ({ RegulatoryClocksPanel: () => null }));
vi.mock("@/components/copilot/ContextualActions", () => ({ ContextualActions: () => null }));

const A = "00000000-0000-4000-8000-00000000a001";
const B = "00000000-0000-4000-8000-00000000b002";
const routeA = A.toUpperCase();
const date = "2026-12-16T04:00:00Z";
const task = { id: "fixture-task", title: "New task from another action", status: "todo" as const, createdAt: date };
const note = {
  id: "fixture-note", type: "comment" as const, title: "Note", description: "A newer cached note", timestamp: date,
};
const originals: Record<string, string> = { [A]: "Original resolution A", [B]: "Original resolution B" };
function wire(id: string, extras = {}) {
  return {
    id, case_number: "INC-FIXTURE", title: id === A ? "Synthetic case A" : "Synthetic case B",
    status: "investigating", severity: "medium", created_at: date, updated_at: date,
    tags: { labels: [] }, alert_ids: [], timeline: [], resolution: originals[id], ...extras,
  };
}

function setup() {
  const writes: { id: string; body: { resolution: string } }[] = [];
  const persisted = new Map(Object.entries(originals));
  const replies = new Map<string, Array<Promise<Response>>>();
  const hold = (id: string) => {
    let release!: (response: Response) => void;
    const promise = new Promise<Response>((resolve) => { release = resolve; });
    const queue = replies.get(id) ?? [];
    queue.push(promise);
    replies.set(id, queue);
    return release;
  };
  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    const { pathname } = new URL(input, "http://synthetic.test");
    const method = init?.method ?? "GET";
    if (method === "GET" && pathname.endsWith("/timeline")) return Response.json({ events: [] });
    if (method === "GET" && pathname.endsWith("/tasks")) return Response.json([]);
    const match = /^\/api\/v1\/cases\/([^/]+)$/.exec(pathname);
    if (match && method === "GET") {
      const id = match[1].toLowerCase();
      return Response.json(wire(id, { resolution: persisted.get(id) }));
    }
    if (match && method === "PATCH") {
      const id = match[1];
      writes.push({ id, body: JSON.parse(String(init?.body)) });
      const response = replies.get(id)?.shift();
      if (response) {
        const result = await response;
        if (result.ok) {
          const ack = await result.clone().json();
          if (ack.id === id && typeof ack.resolution === "string") persisted.set(id, ack.resolution);
        }
        return result;
      }
    }
    throw new Error("Unexpected synthetic request: " + method + " " + pathname);
  }));
  return { writes, hold };
}

function Harness() {
  const [route, setRoute] = useState(routeA);
  const { mutate } = useSWRConfig();
  const a = useSWR<Case>(["case", routeA], null).data;
  const b = useSWR<Case>(["case", B], null).data;
  return (
    <>
      <button type="button" onClick={() => setRoute(B)}>Open B</button>
      <button type="button" onClick={() => setRoute(routeA)}>Open A</button>
      {[
        ["Observe newer resolution", "2026-12-16T04:06:00Z"],
        ["Observe older resolution", "2026-12-16T04:03:00.123455Z"],
        ["Observe equal-version resolution", date],
      ].map(([label, updatedAt]) => (
        <button key={label} type="button" onClick={() => void mutate<Case>(
          ["case", routeA],
          (current) => current && { ...current, resolution: "Different server resolution", updatedAt },
          { revalidate: false },
        )}>{label}</button>
      ))}
      <button type="button" onClick={() => void mutate<Case>(
        ["case", routeA],
        (current) => current && {
          ...current, title: "Updated A metadata", tasks: [task], timeline: [note],
        },
        { revalidate: false },
      )}>Apply unrelated case update</button>
      <output data-testid="cached-case-a">{JSON.stringify(a ?? null)}</output>
      <output data-testid="cached-case-b">{JSON.stringify(b ?? null)}</output>
      <CaseWorkspace caseId={route} />
    </>
  );
}

async function open() {
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
    <NavigationTestProvider><Harness /></NavigationTestProvider>
  </SWRConfig>);
  await screen.findByRole("heading", { name: "Synthetic case A" });
  return editor();
}
function editor() { return screen.getByPlaceholderText(/Final summary/); }
function write(value: string) { fireEvent.change(editor(), { target: { value } }); }
function save() { fireEvent.click(screen.getByRole("button", { name: "Save resolution" })); }
function caseCache(id: "a" | "b") {
  return JSON.parse(screen.getByTestId("cached-case-" + id).textContent ?? "null");
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.clearAllMocks(); });

describe("Case resolution saves", () => {
  it("keeps a newer draft and does not send it until the analyst explicitly saves", async () => {
    const f = setup();
    const release = f.hold(A);
    await open();
    write("First resolution");
    save();
    fireEvent.click(await screen.findByRole("button", { name: "Saving…" }));
    write("More evidence while saving");
    await act(async () => release(Response.json(wire(A, { resolution: "First resolution" }))));
    expect(editor()).toHaveValue("More evidence while saving");
    expect(caseCache("a").resolution).toBe("First resolution");
    expect(f.writes).toEqual([{ id: A, body: { resolution: "First resolution" } }]);
    expect(screen.getByRole("button", { name: "Save resolution" })).toBeEnabled();
    const second = f.hold(A);
    save();
    await act(async () => second(Response.json(wire(A, { resolution: "More evidence while saving" }))));
    expect(f.writes[1]).toEqual({ id: A, body: { resolution: "More evidence while saving" } });
    expect(screen.getByRole("button", { name: "Save resolution" })).toBeDisabled();
  });

  it("keeps a deliberate clear made during save and allows it to be saved explicitly", async () => {
    const f = setup();
    const release = f.hold(A);
    await open();
    write("Brief update");
    save();
    write("");
    await act(async () => release(Response.json(wire(A, { resolution: "Brief update" }))));
    expect(editor()).toHaveValue("");
    expect(f.writes).toHaveLength(1);
    const second = f.hold(A);
    save();
    await act(async () => second(Response.json(wire(A, { resolution: "" }))));
    expect(f.writes[1]).toEqual({ id: A, body: { resolution: "" } });
    expect(caseCache("a").resolution).toBe("");
    expect(editor()).toHaveValue("");
    expect(screen.getByRole("button", { name: "Save resolution" })).toBeDisabled();
  });

  it("uses only the confirmed resolution from PATCH and keeps newer task, note, and title data", async () => {
    const f = setup();
    const release = f.hold(A);
    await open();
    write("Submitted text");
    save();
    fireEvent.click(screen.getByRole("button", { name: "Apply unrelated case update" }));
    await screen.findByRole("heading", { name: "Updated A metadata" });
    await act(async () => release(Response.json(wire(A, { resolution: "Confirmed server text" }))));
    expect(editor()).toHaveValue("Confirmed server text");
    expect(caseCache("a")).toMatchObject({
      title: "Updated A metadata", resolution: "Confirmed server text", tasks: [task], timeline: [note],
    });
    expect(toasts.success).toHaveBeenCalledWith("Resolution saved");
  });

  it("treats a 503 as unconfirmed, keeping the newer draft and never automatically retrying", async () => {
    const f = setup();
    const release = f.hold(A);
    await open();
    write("Unconfirmed attempt");
    save();
    write("New notes during save");
    await act(async () => release(Response.json({ detail: "Gateway could not deliver a response" }, { status: 503 })));
    expect(editor()).toHaveValue("New notes during save");
    expect(caseCache("a").resolution).toBe(originals[A]);
    expect(f.writes).toHaveLength(1);
    expect(toasts.success).not.toHaveBeenCalled();
    expect(toasts.error).toHaveBeenCalledWith(expect.stringContaining("Resolution save could not be confirmed"));
  });

  it("reports a definitive 422 rejection and keeps the unsaved draft", async () => {
    const f = setup();
    const release = f.hold(A);
    await open();
    write("Rejected by validation");
    save();
    await act(async () => release(Response.json({ detail: "Validation failed" }, { status: 422 })));
    expect(editor()).toHaveValue("Rejected by validation");
    expect(caseCache("a").resolution).toBe(originals[A]);
    expect(f.writes).toHaveLength(1);
    expect(toasts.error).toHaveBeenCalledWith(expect.stringContaining("Resolution not saved"));
  });

  it("an A response after navigation updates A's cache only, not B's text, pending save, or toast", async () => {
    const f = setup();
    const releaseA = f.hold(A);
    const releaseB = f.hold(B);
    await open();
    write("Saved A");
    save();
    fireEvent.click(screen.getByRole("button", { name: "Open B" }));
    await screen.findByRole("heading", { name: "Synthetic case B" });
    expect(editor()).toHaveValue(originals[B]);
    write("Saved B");
    save();
    write("B follow-up draft");

    await act(async () => releaseA(Response.json(wire(A, { resolution: "Saved A" }))));
    expect(caseCache("a").resolution).toBe("Saved A");
    expect(caseCache("b").resolution).toBe(originals[B]);
    expect(editor()).toHaveValue("B follow-up draft");
    expect(screen.getByRole("button", { name: "Saving…" })).toBeDisabled();
    expect(toasts.success).not.toHaveBeenCalled();
    await act(async () => releaseB(Response.json(wire(B, { resolution: "Saved B" }))));
    expect(editor()).toHaveValue("B follow-up draft");
    expect(caseCache("b").resolution).toBe("Saved B");
    await waitFor(() => expect(toasts.success).toHaveBeenCalledTimes(1));
    expect(f.writes).toEqual([
      { id: A, body: { resolution: "Saved A" } },
      { id: B, body: { resolution: "Saved B" } },
    ]);
  });

  it("saves a single unchanged draft and displays the persisted resolution", async () => {
    const f = setup();
    const release = f.hold(A);
    await open();
    write("Single confirmed draft");
    save();
    await act(async () => release(Response.json(wire(A, { resolution: "Single confirmed draft" }))));
    expect(editor()).toHaveValue("Single confirmed draft");
    expect(caseCache("a").resolution).toBe("Single confirmed draft");
    expect(screen.getByRole("button", { name: "Save resolution" })).toBeDisabled();
    expect(toasts.success).toHaveBeenCalledTimes(1);
    expect(f.writes).toEqual([{ id: A, body: { resolution: "Single confirmed draft" } }]);
  });

  it("keeps an unsent draft across Overview and Ledger", async () => {
    const f = setup();
    await open();
    write("Unsent resolution draft for A");
    fireEvent.click(screen.getByRole("button", { name: /Ledger/i }));
    expect(screen.queryByPlaceholderText(/Final summary/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Overview/i }));
    expect(editor()).toHaveValue("Unsent resolution draft for A");
    expect(f.writes).toHaveLength(0);
  });

  it("retains the newer text and in-flight guard on A after A–B–A and tab changes", async () => {
    const f = setup();
    const release = f.hold(A);
    await open();
    write("First A submission");
    save();
    write("Newer A draft");
    fireEvent.click(screen.getByRole("button", { name: "Open B" }));
    await screen.findByRole("heading", { name: "Synthetic case B" });
    expect(editor()).toHaveValue(originals[B]);
    fireEvent.click(screen.getByRole("button", { name: "Open A" }));
    await screen.findByRole("heading", { name: "Synthetic case A" });
    fireEvent.click(screen.getByRole("button", { name: /Ledger/i }));
    fireEvent.click(screen.getByRole("button", { name: /Overview/i }));
    expect(editor()).toHaveValue("Newer A draft");
    const busy = screen.getByRole("button", { name: "Saving…" });
    expect(busy).toBeDisabled();
    fireEvent.click(busy);
    expect(f.writes).toHaveLength(1);
    await act(async () => release(Response.json(wire(A, { resolution: "First A submission" }))));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save resolution" })).toBeEnabled());
    expect(editor()).toHaveValue("Newer A draft");
    expect(caseCache("a").resolution).toBe("First A submission");
  });

  it.each([
    ["Observe newer resolution", date, "Different server resolution", "a newer value is shown"],
    ["Observe older resolution", "2026-12-16T04:03:00.123456+00:00", "Acknowledged text", null],
    ["Observe equal-version resolution", date, "Different server resolution", "a different value is shown"],
  ])("%s: reconcile only if the acknowledged value can take precedence", async (label, ackAt, expected, notice) => {
    const f = setup();
    const release = f.hold(A);
    await open();
    write("Acknowledged text");
    save();
    fireEvent.click(screen.getByRole("button", { name: label }));
    await waitFor(() => expect(caseCache("a").resolution).toBe("Different server resolution"));
    await act(async () => release(Response.json(wire(A, { resolution: "Acknowledged text", updated_at: ackAt }))));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save resolution" })).toBeDisabled());
    expect(editor()).toHaveValue(expected);
    expect(caseCache("a").resolution).toBe(expected);
    expect(toasts.success).toHaveBeenCalledWith(notice ? "Resolution saved; " + notice : "Resolution saved");
  });

  it("preserves a newer authoritative read that deliberately restored the original resolution", async () => {
    const f = setup();
    const release = f.hold(A);
    const request = vi.mocked(fetch).getMockImplementation();
    if (!request) throw new Error("missing request fixture");
    let newerGet = false;
    vi.mocked(fetch).mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (newerGet && (init?.method ?? "GET") === "GET" &&
          new URL(String(input), "http://synthetic.test").pathname === "/api/v1/cases/" + routeA) {
        return Response.json(wire(A, { resolution: originals[A], updated_at: "2026-12-16T04:04:00Z" }));
      }
      return request(input, init);
    });
    await open();
    write("Previously saved but superseded text");
    save();
    newerGet = true;
    fireEvent.click(screen.getByRole("button", { name: "Open B" }));
    await screen.findByRole("heading", { name: "Synthetic case B" });
    fireEvent.click(screen.getByRole("button", { name: "Open A" }));
    await screen.findByRole("heading", { name: "Synthetic case A" });
    await waitFor(() => expect(caseCache("a").updatedAt).toBe("2026-12-16T04:04:00Z"));
    await act(async () => release(Response.json(wire(A, {
      resolution: "Previously saved but superseded text", updated_at: "2026-12-16T04:03:00Z",
    }))));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save resolution" })).toBeDisabled());
    expect(editor()).toHaveValue(originals[A]);
    expect(caseCache("a").resolution).toBe(originals[A]);
    expect(caseCache("a").updatedAt).toBe("2026-12-16T04:04:00Z");
    expect(f.writes).toHaveLength(1);
  });

  it.each([
    ["wrong record", wire(B, { resolution: "Wrong response" })],
    ["unconfirmed field", wire(A, { resolution: null })],
  ])("does not report a saved resolution for a %s despite an HTTP 200", async (_name, response) => {
    const f = setup();
    const release = f.hold(A);
    await open();
    write("Keep this draft");
    save();
    await act(async () => release(Response.json(response)));
    expect(caseCache("a").resolution).toBe(originals[A]);
    expect(editor()).toHaveValue("Keep this draft");
    expect(f.writes).toHaveLength(1);
    expect(toasts.success).not.toHaveBeenCalled();
    expect(toasts.error).toHaveBeenCalledWith(expect.stringContaining("Resolution save could not be confirmed"));
  });
});
