import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { SWRConfig, unstable_serialize, useSWRConfig } from "swr";
import { __setDemoModeForTests } from "@/lib/demoMode";
import { NavigationTestProvider } from "@/test/NavigationTestProvider";
import { CaseWorkspace } from "./CaseWorkspace";
import type { CaseTask } from "@/lib/api";

const spies = vi.hoisted(() => ({ push: vi.fn(), success: vi.fn(), error: vi.fn() }));
vi.mock("react-hot-toast", () => ({ default: Object.assign(vi.fn(), { success: spies.success, error: spies.error }) }));
vi.mock("next/navigation", async (original) => ({
  ...(await original<typeof import("next/navigation")>()),
  useRouter: () => ({ push: spies.push, replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => "/cases/synthetic",
}));
vi.mock("./InvestigationLedger", () => ({ InvestigationLedger: () => null }));
vi.mock("./RelatedCasesPanel", () => ({ RelatedCasesPanel: () => null }));
vi.mock("./WarRoomPanel", () => ({ WarRoomPanel: () => null }));
vi.mock("./RegulatoryClocksPanel", () => ({ RegulatoryClocksPanel: () => null }));
vi.mock("@/components/copilot/ContextualActions", () => ({ ContextualActions: () => null }));

const ID = "00000000-0000-4000-8200-000000000043";
const TASK = "00000000-0000-4000-8200-000000000054";
const CASE_NUMBER = "INC-FIXTURE-43";
const SECOND = "00000000-0000-4000-8200-000000000088";
const OTHER = "00000000-0000-4000-8200-000000000076";
const date = "2026-12-16T04:00:00Z";
const baseCase = {
  id: ID, case_number: CASE_NUMBER, title: "Analyst case fixture",
  status: "investigating", severity: "medium", description: "", created_at: date, updated_at: date,
  tags: {labels:[]}, alert_ids: [], timeline: [], resolution: "",
};

function setup(initial: CaseTask[] = []) {
  __setDemoModeForTests(false);
  const cases = new Map<string, CaseTask[]>([[ID, initial], [OTHER, []]]);
  const calls: { path: string; method: string; body: Record<string, string> }[] = [];
  const gates = new Map<string, Promise<Response>>();
  const hold = (key: string) => {
    let release!: (r: Response) => void;
    gates.set(key, new Promise<Response>((resolve) => { release = resolve; }));
    return release;
  };

  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    const path = new URL(input, "http://synthetic.test").pathname;
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    const [, , , , routeId, resource, taskId] = path.split("/");
    const id = routeId === CASE_NUMBER ? ID : routeId;
    const tasks = cases.get(id) ?? [];
    calls.push({ path, method, body });
    if (method === "GET" && !resource) {
      // Real CaseResponse omits tasks; only the dedicated tasks GET has them.
      const key = `case-${id}`;
      const pending = gates.get(key);
      gates.delete(key);
      return pending ?? Response.json({ ...baseCase, id, title: id === OTHER ? "Other local case" : baseCase.title });
    }
    if (method === "GET" && resource === "tasks" && !taskId) {
      const key = `list-${id}`;
      const pending = gates.get(key);
      gates.delete(key);
      return pending ?? Response.json(tasks.map((task) => ({ assignee: null, dueAt: null, ...task })));
    }
    if (method === "GET" && resource === "timeline") return Response.json({ events: [] });
    if (method === "POST" && resource === "tasks") {
      const task: CaseTask = { id: TASK, title: body.title, status: "todo", createdAt: date };
      const response = await (gates.get("create") ?? Response.json(task, { status: 201 }));
      if (response.ok) {
        const saved: CaseTask = await response.clone().json();
        if (saved.id) tasks.push(saved);
      }
      return response;
    }
    if (method === "PATCH" && !resource) {
      const response = gates.get(`status-${id}`);
      if (response) return response;
    }
    if (method === "PATCH" && resource === "tasks") {
      const task = tasks.find((item) => item.id === taskId);
      if (!task) return Response.json({ detail: "task_id must be a UUID" }, { status: 422 });
      const response = await (gates.get(taskId) ?? Response.json({ ...task, status: body.status }));
      if (response.ok) {
        const saved: CaseTask = await response.clone().json();
        task.status = saved.status;
      }
      return response;
    }
    throw new Error("Unexpected synthetic request: " + method + " " + path);
  }));
  return { calls, cases, hold };
}

function RefreshFixtureCase({ caseId }: { caseId: string }) {
  const { mutate } = useSWRConfig();
  return <>
    <button onClick={() => { void mutate(["case", caseId]); }}>Refresh fixture case</button>
    <button onClick={() => { void mutate(["case-tasks", caseId]); }}>Refresh fixture tasks</button>
  </>;
}

function View({ caseId = ID, cache }: { caseId?: string; cache?: Map<string, { data?: unknown }> }) {
  return <SWRConfig value={{ provider: () => cache ?? new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
    <NavigationTestProvider>
      <CaseWorkspace caseId={caseId} />
      <RefreshFixtureCase caseId={caseId} />
    </NavigationTestProvider>
  </SWRConfig>;
}

async function workspace() {
  const view = render(<View />);
  await screen.findByRole("heading", { name: baseCase.title });
  await waitFor(() => expect(taskInput()).toBeEnabled());
  return view;
}

function taskInput() {
  return screen.getByPlaceholderText("Add task and press ↵");
}

function add(title: string) {
  fireEvent.change(taskInput(), { target: { value: title } });
  fireEvent.click(screen.getByRole("button", { name: "Add" }));
}

function rowButton(title: string, action: string) {
  return within(screen.getByText(title).closest("li")!).getByRole("button", { name: action });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
  __setDemoModeForTests(null);
});

describe("persisted task identity and truthful task status", () => {
  it("loads durable task rows and progress on a fresh case visit, independent of case-detail refreshes", async () => {
    const task: CaseTask = { id: TASK, title: "Saved before page load", status: "done", createdAt: date };
    const f = setup([task]);
    const release = f.hold(`list-${ID}`);
    render(<View caseId={CASE_NUMBER} />);

    await screen.findByRole("heading", { name: baseCase.title });
    expect(screen.getByText("Loading tasks…")).toBeInTheDocument();
    expect(screen.queryByText("No tasks yet")).toBeNull();
    expect(screen.queryByText("0/0")).toBeNull();
    expect(taskInput()).toBeDisabled();

    await act(async () => { release(Response.json([{ ...task, assignee: null, dueAt: null }])); });
    expect(rowButton(task.title, "Mark task todo")).toBeEnabled();
    expect(screen.getByText("1/1")).toBeInTheDocument();
    expect(f.calls.filter((call) => call.path.endsWith("/tasks")).map((call) => call.path)).toEqual([ `/api/v1/cases/${ID}/tasks` ]);

    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Refresh fixture case" })); });
    expect(rowButton(task.title, "Mark task todo")).toBeEnabled();
    expect(screen.getByText("1/1")).toBeInTheDocument();
  });

  it("offers a read retry without calling a failed task list empty", async () => {
    const task: CaseTask = { id: TASK, title: "Saved during earlier visit", status: "todo", createdAt: date };
    const f = setup([task]);
    const release = f.hold(`list-${ID}`);
    render(<View />);
    await screen.findByRole("heading", { name: baseCase.title });
    await act(async () => { release(Response.json({ detail: "synthetic list failure" }, { status: 503 })); });

    expect(screen.getByText("Couldn't load tasks.")).toBeVisible();
    expect(screen.queryByText("No tasks yet")).toBeNull();
    expect(screen.queryByText("0/0")).toBeNull();
    expect(taskInput()).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Retry tasks" }));
    await screen.findByText(task.title);
    expect(rowButton(task.title, "Mark task in_progress")).toBeEnabled();
    expect(taskInput()).toBeEnabled();
    expect(f.calls.filter((call) => call.path.endsWith("/tasks")).map((call) => call.method)).toEqual(["GET", "GET"]);
  });

  it.each([
    { tasks: [] },
    [{ id: TASK, title: "Malformed task timestamp", status: "todo", createdAt: "not-a-date" }],
  ])("shows a retry for malformed 200 task data without breaking the workspace", async (reply) => {
    const f = setup([]);
    const release = f.hold(`list-${ID}`);
    render(<View />);
    await screen.findByRole("heading", { name: baseCase.title });
    await act(async () => { release(Response.json(reply)); });

    expect(screen.getByText("Couldn't load tasks.")).toBeVisible();
    expect(screen.queryByText("No tasks yet")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Retry tasks" }));
    expect(await screen.findByText("No tasks yet")).toBeVisible();
  });

  it("isolates hosted demo tasks from the backend when case data is a fallback", async () => {
    const f = setup();
    __setDemoModeForTests(true);
    const release = f.hold(`case-${ID}`);
    render(<View />);
    await act(async () => { release(Response.json({ detail: "synthetic inaccessible case" }, { status: 503 })); });
    await screen.findByText("Rotate svc_backup credentials");
    await waitFor(() => expect(taskInput()).toBeEnabled());
    add("Demo task only");
    expect(rowButton("Demo task only", "Mark task in_progress")).toBeEnabled();
    fireEvent.click(rowButton("Demo task only", "Mark task in_progress"));
    expect(rowButton("Demo task only", "Mark task done")).toBeEnabled();
    act(() => window.history.pushState(null, "", "/cases/synthetic?tab=ledger"));
    expect(screen.queryByText("Demo task only")).toBeNull();
    act(() => window.history.replaceState(null, "", "/cases/synthetic"));
    expect(rowButton("Demo task only", "Mark task done")).toBeEnabled();
    expect(f.calls.filter((call) => call.path.includes("/tasks"))).toEqual([]);
  });

  it("retains cached rows after a failed refresh, without making them writable or reporting current progress", async () => {
    const task: CaseTask = { id: TASK, title: "Last loaded task", status: "done", createdAt: date };
    const f = setup([task]);
    await workspace();
    const release = f.hold(`list-${ID}`);
    fireEvent.click(screen.getByRole("button", { name: "Refresh fixture tasks" }));
    await act(async () => { release(Response.json({ detail: "synthetic refresh failure" }, { status: 503 })); });

    expect(screen.getByText("Couldn't refresh tasks. Showing the last loaded tasks.")).toBeVisible();
    expect(rowButton(task.title, "Mark task todo")).toBeDisabled();
    expect(screen.queryByText("1/1")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Retry tasks" }));
    await waitFor(() => expect(rowButton(task.title, "Mark task todo")).toBeEnabled());
    expect(screen.getByText("1/1")).toBeInTheDocument();
  });
  it("only allows changing status after the server assigns a UUID, and uses it for both changes", async () => {
    const f = setup();
    const release = f.hold("create");
    await workspace();
    add("Collect workstation notes");
    await screen.findByText("Collect workstation notes");
    const pending = rowButton("Collect workstation notes", "Mark task in_progress");
    try {
      expect(pending).toBeDisabled();
      fireEvent.click(pending);
      expect(f.calls.filter((call) => call.method === "PATCH")).toHaveLength(0);
      fireEvent.keyDown(taskInput(), { key: "Enter" });
      expect(f.calls.filter((call) => call.method === "POST")).toHaveLength(1);
    } finally {
      const task: CaseTask = { id: TASK, title: "Collect workstation notes", status: "todo", createdAt: date };
      await act(async () => { release(Response.json(task, { status: 201 })); });
    }

    expect(rowButton("Collect workstation notes", "Mark task in_progress")).toBeEnabled();
    fireEvent.click(rowButton("Collect workstation notes", "Mark task in_progress"));
    await waitFor(() => expect(rowButton("Collect workstation notes", "Mark task done")).toBeEnabled());
    fireEvent.click(rowButton("Collect workstation notes", "Mark task done"));
    await waitFor(() => expect(rowButton("Collect workstation notes", "Mark task todo")).toBeEnabled());
    expect(f.calls.filter((call) => call.method === "PATCH").map((call) => [call.path, call.body])).toEqual([
      [`/api/v1/cases/${ID}/tasks/${TASK}`, { status: "in_progress" }],
      [`/api/v1/cases/${ID}/tasks/${TASK}`, { status: "done" }],
    ]);
    expect(f.cases.get(ID)?.[0].status).toBe("done");
    expect(screen.getByText("1/1")).toBeInTheDocument();
  });

  it.each([422, 503])("restores only the rejected task status after HTTP %s, not a concurrently saved task", async (status) => {
    const f = setup([
      { id: TASK, title: "First action", status: "in_progress", createdAt: date },
      { id: SECOND, title: "Second action", status: "in_progress", createdAt: date },
    ]);
    const reject = f.hold(TASK);
    await workspace();
    fireEvent.click(rowButton("First action", "Mark task done"));
    fireEvent.click(rowButton("Second action", "Mark task done"));
    await waitFor(() => expect(f.cases.get(ID)?.[1].status).toBe("done"));
    await act(async () => { reject(Response.json({ detail: "synthetic write refused" }, { status })); });

    expect(rowButton("First action", "Mark task done")).toBeEnabled();
    expect(rowButton("Second action", "Mark task todo")).toBeEnabled();
    expect(f.cases.get(ID)?.map((task) => task.status)).toEqual(["in_progress", "done"]);
    expect(screen.getByText("1/2")).toBeInTheDocument();
    expect(spies.error).toHaveBeenCalledWith(expect.stringContaining(
      status === 422 ? "Task status not saved" : "Could not confirm the task status"
    ));
  });

  it("reconciles acknowledged status after a refresh returned the previous status", async () => {
    const task: CaseTask = { id: TASK, title: "Refresh during write", status: "todo", createdAt: date };
    const f = setup([task]);
    const release = f.hold(TASK);
    await workspace();
    fireEvent.click(rowButton(task.title, "Mark task in_progress"));
    expect(rowButton(task.title, "Mark task done")).toBeDisabled();

    // While the PATCH is held, a real SWR fetch overwrites the optimistic row
    // with a freshly decoded object carrying the old server status.
    fireEvent.click(screen.getByRole("button", { name: "Refresh fixture tasks" }));
    await waitFor(() => expect(rowButton(task.title, "Mark task in_progress")).toBeDisabled());
    await act(async () => { release(Response.json({ ...task, status: "in_progress" })); });

    expect(f.cases.get(ID)?.[0].status).toBe("in_progress");
    expect(rowButton(task.title, "Mark task done")).toBeEnabled();
  });

  it("does not overwrite a distinct newer snapshot observed while saving", async () => {
    const task: CaseTask = { id: TASK, title: "Updated from another workspace", status: "todo", createdAt: date };
    const f = setup([task]);
    const release = f.hold(TASK);
    await workspace();
    fireEvent.click(rowButton(task.title, "Mark task in_progress"));
    // The held response represents a commit that happened earlier. Another
    // client moved this task to done before the current workspace reread it.
    f.cases.get(ID)![0] = { ...task, status: "done" };
    fireEvent.click(screen.getByRole("button", { name: "Refresh fixture tasks" }));
    await waitFor(() => expect(rowButton(task.title, "Mark task todo")).toBeDisabled());
    await act(async () => { release(Response.json({ ...task, status: "in_progress" })); });

    expect(f.cases.get(ID)?.[0].status).toBe("done");
    expect(rowButton(task.title, "Mark task todo")).toBeEnabled();
  });

  it("does not let rapid clicks queue contradictory status writes for the same task", async () => {
    const task: CaseTask = { id: TASK, title: "Rapid controls", status: "todo", createdAt: date };
    const f = setup([task]);
    const release = f.hold(TASK);
    await workspace();
    fireEvent.click(rowButton("Rapid controls", "Mark task in_progress"));
    try {
      const stillPending = rowButton("Rapid controls", "Mark task done");
      expect(stillPending).toBeDisabled();
      fireEvent.click(stillPending);
      expect(f.calls.filter((call) => call.method === "PATCH")).toHaveLength(1);
    } finally {
      await act(async () => { release(Response.json({ ...task, status: "in_progress" })); });
    }
    expect(rowButton("Rapid controls", "Mark task done")).toBeEnabled();
    expect(f.cases.get(ID)?.[0].status).toBe("in_progress");
  });

  it("reconciles a late create to its original case without touching the new case draft", async () => {
    const f = setup();
    const release = f.hold("create");
    const cache = new Map<string, { data?: unknown }>();
    const view = render(<View cache={cache} />);
    await screen.findByRole("heading", { name: baseCase.title });
    await waitFor(() => expect(taskInput()).toBeEnabled());
    add("Filed for the first case");
    view.rerender(<View caseId={OTHER} cache={cache} />);
    await screen.findByRole("heading", { name: "Other local case" });
    expect(taskInput()).toHaveValue("");
    fireEvent.change(taskInput(), { target: { value: "Other case draft" } });
    await act(async () => {
      release(Response.json({ id: TASK, title: "Filed for the first case", status: "todo", createdAt: date }, { status: 201 }));
    });
    expect(taskInput()).toHaveValue("Other case draft");
    expect(screen.queryByText("Filed for the first case")).toBeNull();
    expect(f.cases.get(OTHER)).toEqual([]);
    expect(f.calls.filter((call) => call.method === "POST").map((call) => call.path)).toEqual([`/api/v1/cases/${ID}/tasks`]);

    // Check A's cached value while B is still mounted, before any fresh GET
    // can hide whether the late completion was applied to A's cache key.
    const original = cache.get(unstable_serialize(["case-tasks", ID]))?.data as CaseTask[] | undefined;
    expect(original?.map((task) => task.id)).toEqual([TASK]);
    view.rerender(<View caseId={ID} cache={cache} />);
    await screen.findByRole("heading", { name: baseCase.title });
    expect(rowButton("Filed for the first case", "Mark task in_progress")).toBeEnabled();
  });

  it("rechecks acknowledged storage after an ambiguous create response, without automatically retrying", async () => {
    const f = setup();
    const release = f.hold("create");
    await workspace();
    add("Committed before gateway timeout");
    // A request may already have committed before a gateway returned 503.
    f.cases.get(ID)!.push({ id: TASK, title: "Committed before gateway timeout", status: "todo", createdAt: date });
    await act(async () => { release(Response.json({ detail: "synthetic gateway failure" }, { status: 503 })); });

    await waitFor(() => expect(rowButton("Committed before gateway timeout", "Mark task in_progress")).toBeEnabled());
    expect(f.calls.filter((call) => call.method === "POST")).toHaveLength(1);
    expect(taskInput()).toHaveValue("Committed before gateway timeout");
    expect(spies.error).toHaveBeenCalledWith(expect.stringContaining("Check the task list before retrying"));
  });

  it("removes an unconfirmed temporary item and preserves the typed draft on failed create", async () => {
    const f = setup();
    const reject = f.hold("create");
    await workspace();
    add("Retry this task");
    expect(taskInput()).toHaveValue("Retry this task");
    await act(async () => { reject(Response.json({ detail: "synthetic create failure" }, { status: 503 })); });
    expect(screen.queryByText("Retry this task")).toBeNull();
    expect(taskInput()).toHaveValue("Retry this task");
    expect(taskInput()).toBeEnabled();
    expect(f.cases.get(ID)).toEqual([]);
    expect(spies.error).toHaveBeenCalledWith(expect.stringContaining("Could not confirm the task was saved"));
  });
});

describe("case status writes in the task workspace", () => {
  const status = () => screen.getByRole("combobox", { name: "Change case status" });

  it("rolls back only the original case when a delayed rejection arrives after navigation", async () => {
    const f = setup();
    const reject = f.hold(`status-${ID}`);
    const cache = new Map<string, { data?: unknown }>();
    const view = render(<View caseId={CASE_NUMBER} cache={cache} />);
    await screen.findByRole("heading", { name: baseCase.title });
    fireEvent.change(status(), { target: { value: "resolved" } });
    expect(status()).toHaveValue("resolved");
    expect(f.calls.filter((c) => c.method === "PATCH")).toEqual([
      { method: "PATCH", path: `/api/v1/cases/${ID}`, body: { status: "resolved" } },
    ]);

    f.hold(`case-${OTHER}`)(Response.json({ ...baseCase, id: OTHER, title: "Other case", status: "new" }));
    view.rerender(<View caseId={OTHER} cache={cache} />);
    await screen.findByRole("heading", { name: "Other case" });
    await act(async () => { reject(Response.json({ detail: "Outstanding work" }, { status: 422 })); });

    expect(status()).toHaveValue("new");
    const original = cache.get(unstable_serialize(["case", CASE_NUMBER]))?.data;
    expect(original).toMatchObject({ id: ID, status: "investigating" });
  });

  it.each([
    { observed: "investigating", accepted: true, expected: "resolved" },
    { observed: "contained", accepted: false, expected: "contained" },
    { observed: "resolved", accepted: false, expected: "resolved", updated: "2026-12-16T04:00:00.000001Z" },
    { observed: "investigating", accepted: true, expected: "investigating", updated: "2026-12-16T04:00:00.000001Z" },
  ])("reconciles a refresh showing $observed with the response ($expected)", async ({ observed, accepted, expected, updated }) => {
    const f = setup();
    const release = f.hold(`status-${ID}`);
    await workspace();
    fireEvent.change(status(), { target: { value: "resolved" } });
    expect(status()).toHaveValue("resolved");
    f.hold(`case-${ID}`)(Response.json({ ...baseCase, title: "Refreshed case", status: observed, updated_at: updated ?? date }));
    fireEvent.click(screen.getByRole("button", { name: "Refresh fixture case" }));
    await screen.findByRole("heading", { name: "Refreshed case" });
    expect(status()).toHaveValue(observed);

    await act(async () => {
      release(accepted
        ? Response.json({ ...baseCase, status: "resolved" })
        : Response.json({ detail: "Outstanding work" }, { status: 422 }));
    });
    expect(status()).toBeEnabled();
    expect(status()).toHaveValue(expected);
    expect(screen.getByRole("heading", { name: "Refreshed case" })).toBeVisible();
  });
});
