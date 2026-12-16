import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { SWRConfig, useSWRConfig } from "swr";
import type { Alert } from "@/lib/api";
import { CreateCaseModal } from "./CreateCaseModal";

const router = vi.hoisted(() => ({ push: vi.fn() }));
vi.mock("next/navigation", () => ({
  useRouter: () => router, usePathname: () => "/alerts", useSearchParams: () => new URLSearchParams(),
}));
const alertId = "00000000-0000-4000-8100-000000000099";
const date = "2026-12-16T02:00:00Z";
const data = Array.from({ length: 51 }, (_, i) => ({
  id: "00000000-0000-4000-8200-"+String(i+1).padStart(12,"0"),
  case_number: "INC-"+String(i+1).padStart(4,"0"),
  title: i===50 ? "Older open network incident" : "Open case " + (i+1),
  status: "investigating", severity: i===50 ? "critical" : "medium",
  assignee: i===50 ? "analyst@example.invalid" : "other@example.invalid",
  created_at: date, updated_at: date,
}));

function setup() {
  let records = data;
  let failRead = false;
  let readGate: Promise<void> | undefined;
  const calls: { path:string; query:URLSearchParams; method:string; body:unknown }[]=[];
  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    const url = new URL(input, "http://synthetic.test");
    calls.push({path:url.pathname,query:url.searchParams,method:init?.method??"GET",
      body:init?.body ? JSON.parse(String(init.body)) : null});
    if (url.pathname === "/api/v1/cases") {
      if (readGate) await readGate;
      if(failRead) return Response.json({detail:"synthetic outage"},{status:503});
      // Real GET /cases: only limit/offset (not pageSize), and with open
      // matching active stored statuses. Stable synthetic newest-first input.
      const status = url.searchParams.get("status");
      const filtered = status==="open" ? records.filter(r=>["new","triaged","investigating","contained"].includes(r.status)) : records;
      const offset = Number(url.searchParams.get("offset")??0);
      const limit = Number(url.searchParams.get("limit")??50);
      return Response.json(filtered.slice(offset,offset+limit));
    }
    if (url.pathname.endsWith("/alerts") && init?.method === "POST") {
      const selection = records.find(c => url.pathname === "/api/v1/cases/"+c.id+"/alerts");
      if(selection) return Response.json(selection);
    }
    throw new Error("Unexpected synthetic request: "+url.pathname);
  }));
  return {
    calls,
    setRecords: (next: typeof records) => { records = next; },
    fail: () => { failRead = true; },
    recover: () => { failRead = false; },
    holdRead: () => {
      let release!: () => void;
      readGate = new Promise<void>((resolve) => { release = resolve; });
      return () => { readGate = undefined; release(); };
    },
  };
}

function picker() {
  let revalidate: ReturnType<typeof useSWRConfig>["mutate"];
  function Component() {
    revalidate=useSWRConfig().mutate;
    return <CreateCaseModal open onClose={vi.fn()} alert={{id:alertId,title:"Local alert",severity:"high"} as Alert} />;
  }
  render(<SWRConfig value={{provider:()=>new Map(),dedupingInterval:0,shouldRetryOnError:false}}><Component /></SWRConfig>);
  fireEvent.click(screen.getByRole("button",{name:"Add to existing case"}));
  const refresh = () => revalidate(["cases-open", "open"]).catch(() => {});
  return { refresh: () => act(async () => { await refresh(); }), startRefresh: refresh };
}

afterEach(()=>{vi.unstubAllGlobals(); vi.clearAllMocks();});

describe("alert-to-case selection validity", () => {
  it("cannot attach to a case after revalidation removes its option", async () => {
    const fixture = setup();
    const { refresh } = picker();
    const first = data[0];
    await screen.findByRole("option", { name: /Open case 50$/ });
    const select = screen.getByRole("combobox", { name: "Open case" });
    const attach = screen.getByRole("button", { name: "Add to case" });
    fireEvent.change(select, { target: { value: first.id } });
    expect(attach).toBeEnabled();

    // Another analyst resolves the selection just before a normal refresh.
    fixture.setRecords([{ ...first, status: "resolved" }, ...data.slice(1)]);
    await refresh();
    await screen.findByRole("option", { name: /Older open network incident/ });
    expect(select).toHaveValue("");
    expect(attach).toBeDisabled();
    fireEvent.click(attach);
    expect(fixture.calls.filter((call) => call.method === "POST")).toHaveLength(0);

    // Explicitly selecting a different still-open case continues to work.
    const current = data[1];
    fireEvent.change(select, { target: { value: current.id } });
    expect(attach).toBeEnabled();
    fireEvent.click(attach);
    await waitFor(() => expect(router.push).toHaveBeenCalledWith(`/cases/${current.id}`));
    expect(fixture.calls.filter((call) => call.method === "POST").map((call) => [call.path, call.body])).toEqual([
      [`/api/v1/cases/${current.id}/alerts`, { alert_ids: [alertId] }],
    ]);
  });

  it("pauses attachment during a held refresh without losing a still-visible valid selection", async () => {
    const fixture = setup();
    const { startRefresh } = picker();
    await screen.findByRole("option", { name: /Open case 50$/ });
    const select = screen.getByRole("combobox", { name: "Open case" });
    const attach = screen.getByRole("button", { name: "Add to case" });
    fireEvent.change(select, { target: { value: data[0].id } });
    expect(attach).toBeEnabled();

    const release = fixture.holdRead();
    let pending: Promise<unknown> | undefined;
    try {
      await act(async () => { pending = startRefresh(); });
      expect(select).toHaveValue(data[0].id);
      expect(attach).toBeDisabled();
      fireEvent.click(attach);
      expect(fixture.calls.filter((call) => call.method === "POST")).toHaveLength(0);
    } finally {
      release();
      await act(async () => { await pending; });
    }
    expect(select).toHaveValue(data[0].id);
    expect(attach).toBeEnabled();
  });

  it("does not treat a row missing an ID as the empty selection", async () => {
    const fixture = setup();
    fixture.setRecords([{ ...data[0], id: "" }, data[1]]);
    picker();
    await screen.findByRole("option", { name: /Open case 2$/ });
    const select = screen.getByRole("combobox", { name: "Open case" });
    const attach = screen.getByRole("button", { name: "Add to case" });
    expect(select).toHaveValue("");
    expect(within(select).getAllByRole("option")).toHaveLength(2);
    expect(screen.queryByRole("option", { name: /Open case 1$/ })).toBeNull();
    expect(attach).toBeDisabled();
    fireEvent.click(attach);
    expect(fixture.calls.filter((call) => call.method === "POST")).toHaveLength(0);
  });

  it("keeps a failed lookup distinct from no open cases and allows retry", async () => {
    const fixture = setup();
    fixture.fail();
    picker();
    const error = await screen.findByRole("alert");
    expect(error).toHaveTextContent("Could not load open cases.");
    expect(screen.queryByText(/No open cases yet/)).toBeNull();
    expect(screen.getByRole("button", { name: "Add to case" })).toBeDisabled();

    fixture.recover();
    fireEvent.click(within(error).getByRole("button", { name: "Retry" }));
    await screen.findByRole("option", { name: /Open case 50$/ });
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("button", { name: "Add to case" })).toBeDisabled();
  });

  it("does not submit a stale option during a failed refresh", async () => {
    const fixture = setup();
    const { refresh } = picker();
    await screen.findByRole("option", { name: /Open case 50$/ });
    const select = screen.getByRole("combobox", { name: "Open case" });
    const attach = screen.getByRole("button", { name: "Add to case" });
    fireEvent.change(select, { target: { value: data[0].id } });
    expect(attach).toBeEnabled();

    fixture.fail();
    await refresh();
    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(select).toBeDisabled();
    expect(select).toHaveValue("");
    expect(attach).toBeDisabled();
    fireEvent.click(attach);
    expect(fixture.calls.filter((call) => call.method === "POST")).toHaveLength(0);
  });
});
