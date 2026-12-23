import { render, screen } from "@testing-library/react";
import { SWRConfig } from "swr";
import { afterEach, expect, it, vi } from "vitest";
import { NavigationTestProvider } from "@/test/NavigationTestProvider";
import { CaseWorkspace } from "./CaseWorkspace";

vi.mock("@/components/copilot/ContextualActions", () => ({ ContextualActions: () => null }));
vi.mock("./ForensicCollectionPanel", () => ({ ForensicCollectionPanel: () => null }));

const id = "00000000-0000-4000-8200-000000000043";
const caseNumber = "INC-2026-0043";

afterEach(() => {
  vi.unstubAllGlobals();
});

it.each([caseNumber, id])("opens UUID-only overview panels from /cases/%s", async (route) => {
  vi.stubGlobal("fetch", async (input: string) => {
    const path = new URL(input, window.location.origin).pathname;
    if (path === `/api/v1/cases/${route}`) {
      return Response.json({ id, case_number: caseNumber, title: "Example case", status: "new", severity: "medium" });
    }
    if (path === `/api/v1/war-rooms/cases/${id}`) return Response.json([]);
    if (path === `/api/v1/cases/${id}/shares`) return Response.json([{ active: true }]);
    if (path === `/api/v1/cases/${id}/regulatory-clocks`) return Response.json([]);
    if (path.endsWith("/tasks") || path.endsWith("/regulatory-regimes")) return Response.json([]);
    if (path.endsWith("/timeline")) return Response.json({ events: [] });
    if (path.endsWith("/related")) return Response.json({ related: [] });
    if (path.endsWith("/investigations")) return Response.json({ runs: [] });
    return new Response(null, { status: 422 });
  });

  render(
    <SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false }}>
      <NavigationTestProvider>
        <CaseWorkspace caseId={route} />
      </NavigationTestProvider>
    </SWRConfig>,
  );
  expect(await screen.findByText(/No war room yet/)).toBeInTheDocument();
  expect(await screen.findByText("1 active link")).toBeInTheDocument();
  expect(await screen.findByText("No reporting clocks started.")).toBeInTheDocument();
});
