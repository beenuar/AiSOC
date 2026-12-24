import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { RuleExceptions } from "./RuleExceptions";

afterEach(() => {
  vi.unstubAllGlobals();
});

it("previews typed conditions, saves the same draft, and revokes the returned exception", async () => {
  const url = "/api/v1/rules/test/exceptions";
  const draft = {
    name: "Build",
    reason: "Expected",
    conditions: { actor_id: 123, actor_is_bot: true },
    expires_at: null,
  };
  const fetchMock = vi.fn(async (path: string, options: RequestInit) => {
    if (path === `${url}/fields`)
      return Response.json({ actor_id: "Integer", actor_is_bot: "Boolean" });
    if (options.method === "DELETE") {
      expect(path).toBe(`${url}/saved`);
      return new Response(null, { status: 204 });
    }
    if (options.method === "POST") {
      if (path === `${url}/preview`) {
        expect(JSON.parse(options.body as string)).toEqual({ conditions: draft.conditions });
        return Response.json({ scanned: 3, matched: 1 });
      }
      expect(JSON.parse(options.body as string)).toEqual(draft);
      expect(path).toBe(url);
      return Response.json({ ...draft, id: "saved", created_by: "analyst", suppressed_count: 0 });
    }
    return Response.json([]);
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<RuleExceptions ruleId="test" />);
  fireEvent.click(await screen.findByText("Add exception"));
  const fill = (label: string, value: string) =>
    fireEvent.change(screen.getByLabelText(label), { target: { value } });
  await waitFor(() =>
    expect(document.querySelector('datalist option[value="actor_id"]')).not.toBeNull()
  );
  fill("Field 1", "actor_id");
  expect((screen.getByLabelText("Type 1") as HTMLSelectElement).value).toBe("Integer");
  fill("Value 1", "123");
  fireEvent.click(screen.getByText("Add condition"));
  fill("Field 2", "actor_is_bot");
  expect((screen.getByLabelText("Type 2") as HTMLSelectElement).value).toBe("Boolean");
  fill("Value 2", "true");
  fireEvent.click(screen.getByText("Preview impact"));
  await screen.findByText("1 of 3 recent alerts matched.");
  fireEvent.click(screen.getByText("Save exception"));
  await screen.findByText(/Enter an exception name and reason/);
  expect(fetchMock).toHaveBeenCalledTimes(3);
  fill("Exception name", "Build");
  fill("Reason", "Expected");
  fireEvent.click(screen.getByText("Save exception"));
  await screen.findByText("0 live matches suppressed");
  fireEvent.click(await screen.findByLabelText("Remove Build"));
  await waitFor(() => expect(screen.queryByLabelText("Remove Build")).toBeNull());
  expect(fetchMock).toHaveBeenCalledTimes(5);
});

it("totals live suppressions across saved exceptions", async () => {
  vi.stubGlobal("fetch", async () =>
    Response.json(
      [2, 5].map((count) => ({
        id: String(count),
        name: `Worker ${count}`,
        conditions: { worker: count },
        suppressed_count: count,
      }))
    )
  );
  render(<RuleExceptions ruleId="counted" />);
  await screen.findByText("7 suppressed");
  screen.getByText("2 live matches suppressed");
  screen.getByText("5 live matches suppressed");
});
