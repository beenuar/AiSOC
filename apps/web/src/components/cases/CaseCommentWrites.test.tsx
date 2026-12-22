import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { SWRConfig } from "swr";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { Case, CaseTimelineEvent } from "@/lib/api";
import { CaseWorkspace } from "./CaseWorkspace";

const { api, toast } = vi.hoisted(() => ({
  api: { get: vi.fn(), getTimeline: vi.fn(), listTasks: vi.fn(), addComment: vi.fn(), update: vi.fn() },
  toast: { success: vi.fn(), error: vi.fn() },
}));
vi.mock("@/lib/api", () => ({
  apiFetch: vi.fn(async () => ({ ok: false })),
  casesApi: api,
  graphApi: {},
  realtimeApi: {},
}));
vi.mock("@/lib/demoFallback", () => ({ canUseDemoData: () => false }));
vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams() }));
vi.mock("react-hot-toast", () => ({ __esModule: true, default: toast }));
vi.mock("@/hooks/useUrlTab", () => ({
  useUrlTab: (_tabs: string[], initial: string) => useState(initial),
}));
vi.mock("./IncidentTimeline", () => ({ IncidentTimelineView: () => null }));
vi.mock("./InvestigationLedger", () => ({ InvestigationLedger: () => null }));
vi.mock("./RelatedCasesPanel", () => ({ RelatedCasesPanel: () => null }));
vi.mock("./WarRoomPanel", () => ({ WarRoomPanel: () => null }));
vi.mock("./RegulatoryClocksPanel", () => ({ RegulatoryClocksPanel: () => null }));
vi.mock("@/components/copilot/ContextualActions", () => ({ ContextualActions: () => null }));

const date = "2026-12-16T04:00:00Z";
const noteId = "01548e6a-56b8-4414-990d-b573353af981";
const fixture: Case = {
  id: "synthetic-case-a",
  title: "Synthetic case A",
  status: "investigating",
  severity: "medium",
  createdAt: date,
  updatedAt: date,
  timeline: [],
  tasks: [],
  alertIds: [],
};

type SavedComment = {
  id: string;
  case_id: string;
  body: string;
  author: string | null;
  created_at: string;
  is_system: boolean;
};

const saved = (body: string, id = noteId, caseId = fixture.id): SavedComment => ({
  id, case_id: caseId, body, author: "Analyst", created_at: date, is_system: false,
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

let record: Case;

beforeEach(() => {
  vi.resetAllMocks();
  record = { ...fixture };
  api.get.mockImplementation(async (id: string) =>
    id === fixture.id ? record : { ...fixture, id, title: "Synthetic case B" },
  );
  api.getTimeline.mockResolvedValue({ events: [] });
  api.listTasks.mockResolvedValue([]);
  api.update.mockImplementation(async (_id: string, fields: Partial<Case>) => {
    record = { ...record, ...fields };
    return record;
  });
  api.addComment.mockImplementation(async (id: string, body: string) => saved(body, noteId, id));
});

afterEach(() => cleanup());

const box = () => screen.getByPlaceholderText(/Drop your findings/);
const button = (name: string) => screen.getByRole("button", { name });
const change = (value: string) => fireEvent.change(box(), { target: { value } });
const post = (value: string) => {
  change(value);
  fireEvent.click(button("Post"));
};
const timeline = () => {
  const panel = screen.getByRole("heading", { name: "Timeline", level: 2 }).parentElement?.parentElement;
  if (!panel) throw new Error("Missing timeline");
  return within(panel);
};

async function mount() {
  const view = render(
    <CaseWorkspace caseId={fixture.id} />,
    { wrapper: ({ children }) => (
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        {children}
      </SWRConfig>
    ) },
  );
  await screen.findByRole("heading", { name: "Synthetic case A" });
  return view;
}

it("keeps the later saved comment and unsent draft; recovers a failed note without another POST", async () => {
  const first = deferred<SavedComment>();
  api.addComment.mockImplementationOnce(() => first.promise);
  await mount();

  post("First note");
  post("Second note saved");
  await waitFor(() => expect(toast.success).toHaveBeenCalledWith("Comment added"));
  expect(timeline().getByText("Second note saved")).toBeTruthy();

  change("Third draft not submitted");
  await act(async () => { first.reject(new Error("503 comment unavailable")); });

  expect(timeline().getByText("Second note saved")).toBeTruthy();
  expect(timeline().queryByText("First note")).toBeNull();
  expect(box()).toHaveProperty("value", "Third draft not submitted");
  expect(button("Restore failed draft")).toHaveProperty("disabled", true);
  fireEvent.click(button("Restore failed draft"));
  expect(box()).toHaveProperty("value", "Third draft not submitted");

  fireEvent.click(button("Check timeline"));
  await waitFor(() => expect(button("Check timeline")).toHaveProperty("disabled", false));
  expect(button("Restore failed draft")).toHaveProperty("disabled", true);
  fireEvent.click(button("Clear"));
  fireEvent.click(button("Restore failed draft"));
  expect(box()).toHaveProperty("value", "First note");
  expect(api.addComment.mock.calls).toEqual([
    [fixture.id, "First note"],
    [fixture.id, "Second note saved"],
  ]);
});

it("does not revert a confirmed case transition when a pending comment fails", async () => {
  const first = deferred<SavedComment>();
  api.addComment.mockImplementationOnce(() => first.promise);
  await mount();
  post("Note pending");

  const status = screen.getByRole("combobox", { name: "Change case status" });
  fireEvent.change(status, { target: { value: "contained" } });
  await waitFor(() => expect(record.status).toBe("contained"));
  await act(async () => { first.reject(new Error("503 comment unavailable")); });

  expect(status).toHaveProperty("value", "contained");
  expect(box()).toHaveProperty("value", "");
  expect(within(screen.getByRole("complementary", { name: "Notes and comments" })).getByText("Note pending")).toBeTruthy();
  expect(timeline().queryByText("Note pending")).toBeNull();
});

it("does not duplicate a saved comment when the timeline read includes the same server item", async () => {
  const late = deferred<{ events: CaseTimelineEvent[] }>();
  api.getTimeline.mockImplementationOnce(() => late.promise);
  await mount();
  post("One note");
  await waitFor(() => expect(toast.success).toHaveBeenCalledWith("Comment added"));

  await act(async () => {
    late.resolve({ events: [{
      id: `comment-${noteId}`, type: "comment", title: "Comment", description: "One note",
      actor: "Analyst", timestamp: date,
    }] });
  });

  expect(timeline().getAllByText("One note")).toHaveLength(1);
});

it("does not replace another case's draft if the old note fails after navigation", async () => {
  const first = deferred<SavedComment>();
  api.addComment.mockImplementationOnce(() => first.promise);
  const view = await mount();
  post("Note from case A");

  view.rerender(<CaseWorkspace caseId="synthetic-case-b" />);
  await screen.findByRole("heading", { name: "Synthetic case B" });
  change("Local draft for case B");
  await act(async () => { first.reject(new Error("503 comment unavailable")); });

  expect(box()).toHaveProperty("value", "Local draft for case B");
  expect(screen.queryByText("Note from case A")).toBeNull();
  expect(api.addComment.mock.calls).toEqual([[fixture.id, "Note from case A"]]);
});

it("lets the operator check a possibly committed comment without posting it again", async () => {
  const acknowledgedLate = deferred<SavedComment>();
  api.addComment.mockImplementationOnce(() => acknowledgedLate.promise);
  await mount();
  post("Possibly committed note");
  change("Keep this draft");

  // The note was saved in the fixture, but the server response never arrived.
  api.getTimeline.mockResolvedValueOnce({ events: [{
    id: "comment-server-committed", type: "comment", title: "Comment",
    description: "Possibly committed note", actor: "Analyst", timestamp: date,
  }] });
  await act(async () => { acknowledgedLate.reject(new Error("Response lost after commit")); });

  expect(screen.getByText("Could not confirm comment")).toBeTruthy();
  expect(timeline().queryByText("Possibly committed note")).toBeNull();
  expect(button("Restore failed draft")).toHaveProperty("disabled", true);
  fireEvent.click(button("Check timeline"));
  await timeline().findByText("Possibly committed note");
  expect(box()).toHaveProperty("value", "Keep this draft");
  expect(api.addComment.mock.calls).toEqual([[fixture.id, "Possibly committed note"]]);
});

it("keeps independent failed comments and the current draft if checking the timeline also fails", async () => {
  const first = deferred<SavedComment>();
  const second = deferred<SavedComment>();
  api.addComment.mockImplementationOnce(() => first.promise).mockImplementationOnce(() => second.promise);
  await mount();
  post("First uncertain comment");
  post("Second uncertain comment");
  change("Current draft remains");
  await act(async () => { second.reject(new Error("503 second response")); });
  await act(async () => { first.reject(new Error("503 first response")); });

  const recovery = (text: string) => {
    const panel = screen.getByText(text).parentElement;
    if (!panel) throw new Error("Missing recovery panel");
    return within(panel);
  };
  api.getTimeline.mockRejectedValueOnce(new Error("503 timeline read"));
  fireEvent.click(recovery("First uncertain comment").getByRole("button", { name: "Check timeline" }));
  await waitFor(() => expect(toast.error).toHaveBeenCalledWith(
    "Could not refresh the timeline. Check it again before reposting.",
  ));

  expect(box()).toHaveProperty("value", "Current draft remains");
  for (const note of ["First uncertain comment", "Second uncertain comment"]) {
    expect(recovery(note).getByRole("button", { name: "Restore failed draft" })).toHaveProperty("disabled", true);
    expect(timeline().queryByText(note)).toBeNull();
  }
  expect(api.addComment.mock.calls).toEqual([
    [fixture.id, "First uncertain comment"],
    [fixture.id, "Second uncertain comment"],
  ]);

  fireEvent.click(button("Clear"));
  fireEvent.click(recovery("First uncertain comment").getByRole("button", { name: "Check timeline" }));
  await waitFor(() => expect(
    recovery("First uncertain comment").getByRole("button", { name: "Restore failed draft" }),
  ).toHaveProperty("disabled", false));
  fireEvent.click(recovery("First uncertain comment").getByRole("button", { name: "Restore failed draft" }));
  expect(box()).toHaveProperty("value", "First uncertain comment");
  expect(recovery("Second uncertain comment").getByRole("button", { name: "Restore failed draft" })).toHaveProperty("disabled", true);
  expect(api.addComment).toHaveBeenCalledTimes(2);
});

const event = (description: string): CaseTimelineEvent => ({
  id: `comment-${description}`, type: "comment", title: "Comment", description,
  actor: "Analyst", timestamp: date,
});

it("accepts newer activity after a manual check and never shows another case's timeline", async () => {
  const confirmed = event("Activity seen on manual check");
  const external = event("External note on revisit");
  const other = event("Activity from another case");
  api.getTimeline.mockResolvedValueOnce({ events: [] })
    .mockResolvedValueOnce({ events: [confirmed] })
    .mockResolvedValueOnce({ events: [other] })
    .mockResolvedValueOnce({ events: [confirmed, external] });
  api.addComment.mockRejectedValueOnce(new Error("Response lost after commit"));
  const view = await mount();
  post("Unconfirmed note");
  await screen.findByText("Could not confirm comment");

  fireEvent.click(button("Check timeline"));
  await timeline().findByText("Activity seen on manual check");
  view.rerender(<CaseWorkspace caseId="synthetic-case-b" />);
  await screen.findByRole("heading", { name: "Synthetic case B" });
  await timeline().findByText("Activity from another case");
  expect(timeline().queryByText("Activity seen on manual check")).toBeNull();

  view.rerender(<CaseWorkspace caseId={fixture.id} />);
  await screen.findByRole("heading", { name: "Synthetic case A" });
  await timeline().findByText("External note on revisit");
  expect(timeline().queryByText("Activity from another case")).toBeNull();
  expect(timeline().getByText("Activity seen on manual check")).toBeTruthy();
  expect(api.getTimeline.mock.calls).toEqual([
    [fixture.id], [fixture.id], ["synthetic-case-b"], [fixture.id],
  ]);
  expect(api.addComment).toHaveBeenCalledTimes(1);
});

it("does not replace newer activity when an older manual check finishes after a revisit", async () => {
  const check = deferred<{ events: CaseTimelineEvent[] }>();
  const external = event("External note on newer load");
  api.getTimeline.mockResolvedValueOnce({ events: [] })
    .mockImplementationOnce(() => check.promise)
    .mockResolvedValueOnce({ events: [] })
    .mockResolvedValueOnce({ events: [external] });
  api.addComment.mockRejectedValueOnce(new Error("Response lost after commit"));
  const view = await mount();
  post("Unconfirmed note");
  await screen.findByText("Could not confirm comment");
  fireEvent.click(button("Check timeline"));
  await waitFor(() => expect(api.getTimeline).toHaveBeenCalledTimes(2));

  view.rerender(<CaseWorkspace caseId="synthetic-case-b" />);
  await screen.findByRole("heading", { name: "Synthetic case B" });
  view.rerender(<CaseWorkspace caseId={fixture.id} />);
  await screen.findByRole("heading", { name: "Synthetic case A" });
  await timeline().findByText("External note on newer load");
  await act(async () => { check.resolve({ events: [event("Obsolete check snapshot")] }); });

  expect(timeline().getByText("External note on newer load")).toBeTruthy();
  expect(timeline().queryByText("Obsolete check snapshot")).toBeNull();
  expect(api.addComment).toHaveBeenCalledTimes(1);
});

const invalidResponses: [string, unknown][] = [
  ["missing response", null],
  ["invalid ID", { ...saved("Original note"), id: "not-a-comment-id" }],
  ["wrong case", { ...saved("Original note"), case_id: "synthetic-case-b" }],
  ["wrong body", { ...saved("Original note"), body: "Another note" }],
  ["invalid date", { ...saved("Original note"), created_at: "not a date" }],
];

for (const [name, response] of invalidResponses) {
  it(`keeps the draft recoverable and does not show success for malformed 2xx: ${name}`, async () => {
    const reply = deferred<unknown>();
    api.addComment.mockImplementationOnce(() => reply.promise);
    await mount();
    post("Original note");
    change("New unsubmitted draft");
    await act(async () => { reply.resolve(response); });

    expect(toast.success).not.toHaveBeenCalled();
    expect(screen.getByText("Could not confirm comment")).toBeTruthy();
    expect(timeline().queryByText("Original note")).toBeNull();
    expect(box()).toHaveProperty("value", "New unsubmitted draft");
    expect(button("Restore failed draft")).toHaveProperty("disabled", true);
    expect(api.addComment.mock.calls).toEqual([[fixture.id, "Original note"]]);
  });
}

it("accepts the server's documented nullable author without hiding a confirmed comment", async () => {
  api.addComment.mockResolvedValueOnce({ ...saved("Confirmed note without author"), author: null });
  await mount();
  post("Confirmed note without author");
  await waitFor(() => expect(toast.success).toHaveBeenCalledWith("Comment added"));
  expect(timeline().getByText("Confirmed note without author")).toBeTruthy();
  expect(screen.queryByText("Could not confirm comment")).toBeNull();
});
