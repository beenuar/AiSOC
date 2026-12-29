/**
 * Unit tests for @aisoc/sdk AiSOCClient.
 *
 * All HTTP calls are intercepted via fetch mocking — no real server needed.
 */

import { describe, expect, it, vi, beforeEach } from "vitest";
import { AiSOCClient, AiSOCError } from "./client.js";

// ─── Helpers ─────────────────────────────────────────────────────────────────

function makeClient() {
  return new AiSOCClient({
    baseUrl: "https://aisoc.test",
    token: "aisoc_test_token",
  });
}

function mockFetch(body: unknown, status = 200) {
  const mockFn = vi.fn().mockResolvedValue({
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
    text: async () => JSON.stringify(body),
  });
  vi.stubGlobal("fetch", mockFn);
  return mockFn;
}

// ─── Tests ────────────────────────────────────────────────────────────────────

describe("AiSOCClient construction", () => {
  it("exposes all resource sub-clients", () => {
    const client = makeClient();
    expect(client.alerts).toBeDefined();
    expect(client.cases).toBeDefined();
    expect(client.detections).toBeDefined();
    expect(client.connectors).toBeDefined();
    expect(client.playbooks).toBeDefined();
    expect(client.apiKeys).toBeDefined();
    expect(client.hosts).toBeDefined();
  });
});

describe("hosts", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("reads the inventory and registers an expected source", async () => {
    const client = makeClient();
    let fetchMock = mockFetch({ hosts: [] });
    await client.hosts.inventory({ hours: 168, q: "WS" });
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/hosts/inventory?hours=168&limit=200&q=WS");
    fetchMock = mockFetch({ id: "e1" });
    await client.hosts.addExpected({ kind: "host", name: "WS-01" });
    expect(fetchMock.mock.calls[0][1].method).toBe("POST");
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ stale_after_minutes: 60, note: "", kind: "host", name: "WS-01" });
  });
});

describe("alerts", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("list() calls GET /api/v1/alerts", async () => {
    const page = { items: [], total: 0, page: 1, pageSize: 20 };
    const mock = mockFetch(page);

    const client = makeClient();
    const result = await client.alerts.list();

    expect(result).toEqual(page);
    const [url] = mock.mock.calls[0] as [string];
    expect(url).toContain("/api/v1/alerts");
  });

  it("list() appends query params", async () => {
    mockFetch({ items: [], total: 0, page: 1, pageSize: 20 });
    const client = makeClient();
    await client.alerts.list({ severity: "critical", status: "open", page: 2 });
    const [url] = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls[0] as [string];
    expect(url).toContain("severity=critical");
    expect(url).toContain("status=open");
    expect(url).toContain("page=2");
  });

  it("get() calls GET /api/v1/alerts/:id", async () => {
    const alert = { id: "abc", title: "Test", severity: "high" };
    const mock = mockFetch(alert);
    const client = makeClient();
    await client.alerts.get("abc");
    const [url] = mock.mock.calls[0] as [string];
    expect(url).toContain("/api/v1/alerts/abc");
  });
});

describe("cases", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("create() calls POST /api/v1/cases", async () => {
    const newCase = { id: "c1", title: "Incident" };
    const mock = mockFetch(newCase, 201);
    const client = makeClient();
    await client.cases.create({ title: "Incident" });
    const [url, opts] = mock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("/api/v1/cases");
    expect(opts.method).toBe("POST");
  });

  // This used to exercise `cases.delete`, which called a DELETE route the
  // API has never declared. Repointed at `playbooks.delete`, which is a real
  // 204 — mocking the transport meant the old test passed either way.
  it("a 204 DELETE resolves to void", async () => {
    const mock = vi.fn().mockResolvedValue({ ok: true, status: 204, json: async () => undefined, text: async () => "" });
    vi.stubGlobal("fetch", mock);
    const client = makeClient();
    const result = await client.playbooks.delete("p1");
    expect(result).toBeUndefined();
    const [url, opts] = mock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("/api/v1/playbooks/p1");
    expect(opts.method).toBe("DELETE");
  });
});

describe("error handling", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("throws AiSOCError on 4xx", async () => {
    mockFetch({ detail: "Not found" }, 404);
    const client = makeClient();
    await expect(client.alerts.get("missing")).rejects.toBeInstanceOf(AiSOCError);
  });

  it("AiSOCError carries status code", async () => {
    mockFetch({ detail: "Forbidden" }, 403);
    const client = makeClient();
    try {
      await client.alerts.get("x");
    } catch (e) {
      expect((e as AiSOCError).status).toBe(403);
    }
  });
});

describe("auth header", () => {
  it("includes Bearer token in every request", async () => {
    const mock = mockFetch({ items: [], total: 0, page: 1, pageSize: 20 });
    const client = new AiSOCClient({
      baseUrl: "https://aisoc.test",
      token: "aisoc_super_secret",
    });
    await client.alerts.list();
    const [, opts] = mock.mock.calls[0] as [string, RequestInit];
    const headers = opts.headers as Record<string, string>;
    expect(headers["Authorization"]).toBe("Bearer aisoc_super_secret");
  });
});

// ─── Responder namespaces ─────────────────────────────────────────────────────
//
// These exist because a responder client — the PWA, the native app, or
// anything a user writes — needs approvals, push and on-call, and the
// hand-written client covered none of them. They were in docs/openapi.yaml
// the whole time, which is why nobody noticed: the generated types were
// complete and the ergonomic surface was not.

describe("responder namespaces", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("exposes approvals, push, on-call and live actions", () => {
    const client = makeClient();
    expect(client.approvals).toBeDefined();
    expect(client.push).toBeDefined();
    expect(client.onCall).toBeDefined();
    expect(client.liveActions).toBeDefined();
  });

  it("lists approvals with filters", async () => {
    const fetchMock = mockFetch({ items: [], total: 0, page: 1, page_size: 25, pages: 1 });
    await makeClient().approvals.list({ status: "pending", mine: true });

    const url = new URL(fetchMock.mock.calls[0][0] as string);
    expect(url.pathname).toBe("/api/v1/approvals");
    expect(url.searchParams.get("status")).toBe("pending");
    expect(url.searchParams.get("mine")).toBe("true");
  });

  it("posts a decision with its comment", async () => {
    const fetchMock = mockFetch({ id: "a1", status: "approved" });
    await makeClient().approvals.decide("a1", "approve", "Confirmed with the host owner.");

    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toContain("/api/v1/approvals/a1/decide");
    expect(JSON.parse((init as RequestInit).body as string)).toEqual({
      decision: "approve",
      comment: "Confirmed with the host owner.",
    });
  });

  it("fetches the VAPID key a browser needs before it can subscribe", async () => {
    const fetchMock = mockFetch({ public_key: "BFake" });
    await makeClient().push.publicKey();

    expect(String(fetchMock.mock.calls[0][0])).toContain("/api/v1/push/public-key");
  });

  it("subscribes with the shape PushSubscription.toJSON() produces", async () => {
    const fetchMock = mockFetch({ status: "ok" });
    await makeClient().push.subscribe({
      endpoint: "https://push.example/abc",
      keys: { p256dh: "k", auth: "a" },
      topics: ["agent_approval"],
    });

    const body = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string);
    expect(body.endpoint).toBe("https://push.example/abc");
    expect(body.topics).toEqual(["agent_approval"]);
  });

  it("asks who is on call", async () => {
    const fetchMock = mockFetch({ user_id: "u1", name: "Dana" });
    await makeClient().onCall.me();

    expect(String(fetchMock.mock.calls[0][0])).toContain("/api/v1/oncall/me");
  });

  it("encodes a capability into the path rather than trusting it", async () => {
    const fetchMock = mockFetch([]);
    await makeClient().liveActions.vendorsFor("isolate/host");

    expect(String(fetchMock.mock.calls[0][0])).toContain("isolate%2Fhost");
  });

  it("offers dry-run and deliberately not dispatch", () => {
    // A live containment goes through the approval path so an approver is
    // bound to it; the API exposes no un-approved dispatch route to proxy.
    const liveActions = makeClient().liveActions as unknown as Record<string, unknown>;
    expect(typeof liveActions.dryRun).toBe("function");
    expect(liveActions.dispatch).toBeUndefined();
  });
});

describe("injected fetch", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("uses the fetch passed in options", async () => {
    // AiSOCClientOptions.fetch was documented and never threaded through, so
    // a caller could pass one and silently not get it. React Native is the
    // case that matters: its fetch is not the object this module closed over.
    const injected = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ items: [] }),
      text: async () => "{}",
    });
    const global = mockFetch({ items: [] });

    const client = new AiSOCClient({
      baseUrl: "https://aisoc.test",
      token: "t",
      fetch: injected as unknown as typeof globalThis.fetch,
    });
    await client.alerts.list();

    expect(injected).toHaveBeenCalledTimes(1);
    expect(global).not.toHaveBeenCalled();
  });

  it("falls back to the global resolved at call time", async () => {
    // Resolved per call, not captured at construction, so replacing the
    // global afterwards still works.
    const client = makeClient();
    const fetchMock = mockFetch({ items: [] });
    await client.alerts.list();

    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe("rule exceptions", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("creates an exception under the rule with the body the API requires", async () => {
    const fetchMock = mockFetch({ id: "e-1", suppressed_count: 0 }, 201);
    const client = makeClient();
    await client.ruleExceptions.create("r-1", {
      name: "backup host",
      reason: "nightly backup",
      conditions: { src_host: "bk-01", port: 445 },
    });
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("https://aisoc.test/api/v1/rules/r-1/exceptions");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body as string)).toEqual({
      name: "backup host",
      reason: "nightly backup",
      conditions: { src_host: "bk-01", port: 445 },
    });
  });

  it("previews conditions and deletes by id", async () => {
    let fetchMock = mockFetch({ scanned: 12, matched: 3 });
    const client = makeClient();
    expect(await client.ruleExceptions.preview("r-1", { port: 445 })).toEqual({ scanned: 12, matched: 3 });
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/rules/r-1/exceptions/preview");
    fetchMock = mockFetch(undefined, 204);
    expect(await client.ruleExceptions.delete("r-1", "e-1")).toBeUndefined();
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/rules/r-1/exceptions/e-1");
    expect((fetchMock.mock.calls[0][1] as RequestInit).method).toBe("DELETE");
  });
});

describe("expected activity", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("updates a duty with PUT and previews against a stored alert", async () => {
    let fetchMock = mockFetch({ id: "d-1", version: 2 });
    const client = makeClient();
    await client.expectedActivity.update("d-1", {
      actor: "jordan@example.com",
      actions: ["isolate_host"],
      target_patterns: ["lab-*"],
      reason: "lab rebuilds",
    });
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/expected-activity/d-1");
    expect((fetchMock.mock.calls[0][1] as RequestInit).method).toBe("PUT");
    fetchMock = mockFetch({ status: "match" });
    await client.expectedActivity.preview("a-9");
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/expected-activity/preview?alert_id=a-9");
  });

describe("agentic", () => {
  it("reads actors with a window and mode, and one actor's alerts with the key encoded", async () => {
    const client = makeClient();
    let fetchMock = mockFetch({ actors: [] });
    await client.agentic.actors({ hours: 168, mode: "agentic" });
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/actors?hours=168&mode=agentic");
    fetchMock = mockFetch({ alerts: [] });
    await client.agentic.actorAlerts("ip:2001:db8::7");
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/actors/ip%3A2001%3Adb8%3A%3A7/alerts?hours=24");
    fetchMock = mockFetch({ entries: [] });
    await client.agentic.timeline("fp:ab12");
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/actors/fp%3Aab12/timeline?hours=72");
    fetchMock = mockFetch({ verdict: "ai_agent" });
    await client.agentic.verdict("fp:ab12");
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/actors/fp%3Aab12/verdict?hours=72");
    fetchMock = mockFetch({ verdict: "inconclusive" });
    await client.agentic.alertVerdict("a-1");
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/alerts/a-1/verdict");
    fetchMock = mockFetch({ clusters: [] });
    await client.agentic.portfolioClusters();
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/mssp/portfolio/agentic-clusters?hours=168&min_tenants=2");
    fetchMock = mockFetch({ markdown: "# x" });
    await client.agentic.briefing(30);
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/briefing?days=30");
    fetchMock = mockFetch({ score: 100 });
    await client.agentic.labAttempt("too-little", { verdict: "inconclusive", scenario: "none", action: "watch", evidence: ["few_requests"] });
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/lab/too-little/attempts");
    expect(fetchMock.mock.calls[0][1].method).toBe("POST");
    fetchMock = mockFetch({ score: 43 });
    await client.agentic.maturity();
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/maturity");
    fetchMock = mockFetch({ behaviours: [] });
    await client.agentic.behaviours(48);
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/behaviours?hours=48");
  });

  it("reads framework coverage and promotes an actor's addresses", async () => {
    const client = makeClient();
    let fetchMock = mockFetch({ frameworks: [] });
    await client.agentic.coverage();
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/coverage");
    fetchMock = mockFetch({ indicators: [] });
    await client.agentic.promote("fp:ab12", 72);
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/actors/fp%3Aab12/indicators?hours=72");
    expect((fetchMock.mock.calls[0][1] as RequestInit).method).toBe("POST");
  });

  it("reads decoy coverage for a window", async () => {
    const client = makeClient();
    const fetchMock = mockFetch({ deployed: true });
    await client.agentic.decoys(7);
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/decoys?days=7");
  });

  it("reads agent-reachable exposure with a limit", async () => {
    const client = makeClient();
    const fetchMock = mockFetch({ assets: [], summary: {}, next_step: "", note: "" });
    await client.agentic.exposure(10);
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/exposure?limit=10");
  });

  it("reads, schedules and runs the attacker's-eye view", async () => {
    const client = makeClient();
    const fetchMock = mockFetch({ snapshot: null });
    await client.agentic.attackerView();
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/attacker-view");
    await client.agentic.setAttackerView({ enabled: true });
    expect(JSON.parse(String((fetchMock.mock.calls[1][1] as RequestInit).body))).toEqual({
      interval_hours: 24,
      run_sweep: true,
      enabled: true,
    });
    await client.agentic.runAttackerView();
    expect(fetchMock.mock.calls[2][0]).toBe("https://aisoc.test/api/v1/agentic/attacker-view/run");
  });

  it("reads and runs the missing-login sweep", async () => {
    const client = makeClient();
    const fetchMock = mockFetch({ enabled: true, findings: [] });
    await client.agentic.authSweep();
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/auth-sweep");
    await client.agentic.runAuthSweep();
    expect((fetchMock.mock.calls[1][1] as RequestInit).method).toBe("POST");
  });

  it("reads shadow APIs and edits the API inventory", async () => {
    const client = makeClient();
    const fetchMock = mockFetch({ status: "measured" });
    await client.agentic.shadowApis(3);
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/shadow-apis?days=3");
    await client.agentic.declareApi({ host: "shop.example.com", path_template: "/api/x/{id}" });
    expect(JSON.parse(String((fetchMock.mock.calls[1][1] as RequestInit).body))).toEqual({
      note: null,
      host: "shop.example.com",
      path_template: "/api/x/{id}",
    });
    await client.agentic.importOpenApi({ paths: {} });
    expect(fetchMock.mock.calls[2][0]).toBe("https://aisoc.test/api/v1/agentic/api-inventory/openapi");
    expect(JSON.parse(String((fetchMock.mock.calls[2][1] as RequestInit).body))).toEqual({ spec: { paths: {} }, host: null });
  });

  it("reads exposed secrets for an organisation and contains one", async () => {
    const client = makeClient();
    const fetchMock = mockFetch({ read: true, secrets: [] });
    await client.agentic.exposedSecrets("acme");
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/exposed-secrets?org=acme");
    await client.agentic.containSecret({ secret_type: "anthropic_api_key", target: "key_1", reason: "r" });
    expect(JSON.parse(String((fetchMock.mock.calls[1][1] as RequestInit).body))).toEqual({
      params: {},
      secret_type: "anthropic_api_key",
      target: "key_1",
      reason: "r",
    });
  });

  it("places and removes an edge rule", async () => {
    const client = makeClient();
    const fetchMock = mockFetch({ id: "e1", state: "active" });
    await client.agentic.placeEdgeRule({ kind: "fingerprint", fingerprint: "t13d1516h2_8daaf6152771_02713d6af862", reason: "r" });
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/edge-rules");
    expect((fetchMock.mock.calls[0][1] as RequestInit).method).toBe("POST");
    await client.agentic.removeEdgeRule("e/1");
    expect(fetchMock.mock.calls[1][0]).toBe("https://aisoc.test/api/v1/agentic/edge-rules/e%2F1");
    expect((fetchMock.mock.calls[1][1] as RequestInit).method).toBe("DELETE");
  });

  it("reads containment speed for a window", async () => {
    const client = makeClient();
    const fetchMock = mockFetch({ runs: [] });
    await client.agentic.containmentTempo(7);
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/containment/tempo?days=7");
  });

  it("sets one containment scenario and registers and ends a test", async () => {
    const client = makeClient();
    const fetchMock = mockFetch({ mode: "live" });
    await client.agentic.setContainment("web_shell_chain", { mode: "live", actions: ["isolate_host"] });
    expect(fetchMock.mock.calls[0][0]).toBe("https://aisoc.test/api/v1/agentic/containment/web_shell_chain");
    expect((fetchMock.mock.calls[0][1] as RequestInit).method).toBe("PUT");
    expect(JSON.parse(String((fetchMock.mock.calls[0][1] as RequestInit).body))).toEqual({ mode: "live", actions: ["isolate_host"] });
    await client.agentic.registerTest({
      name: "Q1",
      tester: "red",
      source_networks: ["192.0.2.0/24"],
      target_patterns: ["web-*"],
      starts_at: "2026-12-28T00:00:00Z",
      ends_at: "2026-12-28T06:00:00Z",
    });
    expect(fetchMock.mock.calls[1][0]).toBe("https://aisoc.test/api/v1/agentic/authorised-tests");
    await client.agentic.endTest("t/1");
    expect(fetchMock.mock.calls[2][0]).toBe("https://aisoc.test/api/v1/agentic/authorised-tests/t%2F1");
    expect((fetchMock.mock.calls[2][1] as RequestInit).method).toBe("DELETE");
  });
});
});
