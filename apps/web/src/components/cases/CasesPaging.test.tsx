import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { SWRConfig, useSWRConfig } from "swr";
import { casesApi, type Case } from "@/lib/api";
import { CasesView } from "./CasesView";

vi.mock("./AnalystWorkload", () => ({ AnalystWorkload: () => null }));
vi.mock("@/components/saved-views/SavedViewsBar", () => ({ SavedViewsBar: () => null }));

const date = "2026-12-10T10:00:00Z";
const records: Case[] = Array.from({ length: 51 }, (_, index) => ({
  id: `case-${index + 1}`,
  title: index === 50 ? "Archive: Escalation 100%_verified" : `Current case ${index + 1}`,
  status: index === 50 ? "closed" : "new",
  severity: index === 50 ? "critical" : "medium",
  createdAt: date,
  updatedAt: date,
  alertCount: 0,
}));

function mount(data = records) {
  const list = vi.spyOn(casesApi, "list").mockImplementation(async (filters = {}) => {
    const { status, severity, search, limit = 50, offset = 0 } = filters;
    const matching = data.filter(c =>
      (!status || c.status === status) && (!severity || c.severity === severity) &&
      (!search || c.title.toLowerCase().includes(search.toLowerCase()))
    );
    const cases = matching.slice(offset, offset + limit);
    return { cases, page: 1, pageSize: cases.length, total: cases.length };
  });
  let revalidate: ReturnType<typeof useSWRConfig>["mutate"];
  function View() {
    revalidate = useSWRConfig().mutate;
    return <CasesView />;
  }
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
    <View />
  </SWRConfig>);
  return Object.assign(list, {
    revalidate: () => act(async () => {
      await revalidate(["cases", "overview"]).catch(() => {});
    }),
  });
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("case list beyond the default 50 rows", () => {
  it("reaches case 51 and returns to cases 1–50 without counting the probe row", async () => {
    const list = mount();
    await screen.findByRole("link", { name: /Current case 50 Medium|Current case 50\b/ });
    expect(screen.queryByText(records[50].title)).not.toBeInTheDocument();
    const nav = within(screen.getByRole("navigation", { name: "Case pages" }));
    fireEvent.click(nav.getByRole("button", { name: "Next page" }));
    expect(await screen.findByText(records[50].title)).toBeInTheDocument();
    expect(list).toHaveBeenCalledWith(expect.objectContaining({ limit: 51, offset: 50 }));
    expect(nav.getByRole("button", { name: "Next page" })).toBeDisabled();
    fireEvent.click(nav.getByRole("button", { name: "Previous page" }));
    expect(await screen.findByText("Current case 1")).toBeInTheDocument();
  });

  it("searches the entire queue by literal title and resets a non-first page", async () => {
    const list = mount();
    await screen.findByText("Current case 50");
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    await screen.findByText(records[50].title);
    fireEvent.change(screen.getByRole("textbox", { name: "Search" }), { target: { value: "100%_VERIFIED" } });
    expect(await screen.findByText("1 cases")).toBeInTheDocument();
    expect(screen.getByText(records[50].title)).toBeInTheDocument();
    expect(list).toHaveBeenCalledWith(expect.objectContaining({ search: "100%_VERIFIED", offset: 0, limit: 51 }));
    expect(screen.queryByRole("navigation", { name: "Case pages" })).not.toBeInTheDocument();
  });

  it("includes an older critical case and keeps the recent status counts stable", async () => {
    const list = mount();
    await screen.findByText("Current case 50");
    expect(screen.getByText("Status counts show only the 50 newest cases.")).toBeInTheDocument();
    fireEvent.change(screen.getByRole("combobox", { name: "Filter cases by severity" }), { target: { value: "critical" } });
    expect(await screen.findByText(records[50].title)).toBeInTheDocument();
    expect(list).toHaveBeenCalledWith(expect.objectContaining({ severity: "critical", limit: 51, offset: 0 }));
    fireEvent.click(screen.getByRole("button", { name: /closed/i }));
    expect(await screen.findByText(records[50].title)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "50 All Cases" })).toBeInTheDocument();
  });

  it("does not present a retained page or its overview as current after a failed refresh", async () => {
    const list = mount();
    await screen.findByText("Current case 50");
    expect(screen.getByRole("button", { name: "Next page" })).toBeEnabled();
    list.mockRejectedValueOnce(new Error("503"));
    await list.revalidate();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
    expect(screen.getByText("— cases")).toBeInTheDocument();
    expect(screen.queryByText("Current case 50")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Next page" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "— All Cases" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Current case 50")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Next page" })).toBeEnabled();
  });

  it("does not show a next page for exactly 50 cases", async () => {
    mount(records.slice(0, 50));
    await screen.findByText("Current case 50");
    expect(screen.queryByRole("navigation", { name: "Case pages" })).not.toBeInTheDocument();
    expect(screen.getByText("50 cases")).toBeInTheDocument();
  });
});
