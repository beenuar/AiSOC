/**
 * AiSOCClient — typed HTTP client built on top of openapi-fetch.
 *
 * The client is structured around resource namespaces that mirror the REST API:
 *   client.alerts.*       – alert management
 *   client.cases.*        – case management
 *   client.detections.*   – detection rule management
 *   client.connectors.*   – connector management
 *   client.playbooks.*    – playbook management
 *   client.apiKeys.*      – API key management
 *   client.approvals.*   – action approvals awaiting a human decision
 *   client.push.*        – Web Push subscription management
 *   client.onCall.*      – on-call rota
 *   client.liveActions.* – what this deployment can actually do to the estate
 *
 * The responder namespaces exist because a responder client — the PWA, the
 * native app, or anything a user writes — needs approvals, push and on-call,
 * and the hand-written client covered none of them. They were in
 * docs/openapi.yaml the whole time, which is exactly why nobody noticed: the
 * generated types were complete and the ergonomic surface was not.
 */

import type {
  Alert,
  AlertFilters,
  ApiKey,
  ApiKeyCreateRequest,
  ApiKeyCreateResponse,
  Approval,
  ApprovalFilters,
  Case,
  CaseFilters,
  Connector,
  DetectionRule,
  LiveActionDiscovery,
  OnCallEntry,
  Page,
  PaginationParams,
  Playbook,
  PlaybookRun,
  PushSubscriptionPayload,
} from "./types.js";

export interface AiSOCClientOptions {
  /** Base URL of the AiSOC API, e.g. https://soc.example.com */
  baseUrl: string;
  /**
   * Authentication token.  Accepts either:
   *   - A JWT bearer token (from POST /auth/login)
   *   - A scoped API key (aisoc_…)
   */
  token: string;
  /** Additional headers merged into every request. */
  headers?: Record<string, string>;
  /** Fetch implementation — defaults to global fetch. */
  fetch?: typeof globalThis.fetch;
}

// ─── Error class ─────────────────────────────────────────────────────────────

export class AiSOCError extends Error {
  constructor(
    public readonly status: number,
    public readonly body: string,
  ) {
    super(`AiSOC API error ${status}: ${body}`);
    this.name = "AiSOCError";
  }
}

// ─── Resource sub-clients ─────────────────────────────────────────────────────

class ResourceClient {
  constructor(
    protected readonly baseUrl: string,
    protected readonly token: string,
    protected readonly extraHeaders: Record<string, string> = {},
    /**
     * `AiSOCClientOptions.fetch` was documented as "Fetch implementation —
     * defaults to global fetch" and then never threaded through: every
     * request called the global directly. So a caller could pass one and
     * silently not get it, which matters most in the two places it exists
     * for — a test double, and a React Native runtime whose fetch is not the
     * same object the module closed over.
     *
     * Left undefined rather than defaulted, and resolved per call, so that
     * replacing the global after construction still works.
     */
    protected readonly fetchImpl?: typeof globalThis.fetch,
  ) {}

  protected async request<T>(
    method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE",
    path: string,
    body?: unknown,
    query?: Record<string, unknown>,
  ): Promise<T> {
    const url = new URL(path, this.baseUrl);
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null) {
          url.searchParams.set(k, String(v));
        }
      }
    }
    const doFetch = this.fetchImpl ?? globalThis.fetch;
    const res = await doFetch(url.toString(), {
      method,
      headers: {
        Authorization: `Bearer ${this.token}`,
        "Content-Type": "application/json",
        ...this.extraHeaders,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) {
      throw new AiSOCError(res.status, await res.text());
    }
    if (res.status === 204) return undefined as unknown as T;
    return res.json() as Promise<T>;
  }
}

class AlertsClient extends ResourceClient {
  async list(filters?: AlertFilters): Promise<Page<Alert>> {
    return this.request<Page<Alert>>("GET", "/api/v1/alerts", undefined, filters as Record<string, unknown>);
  }

  async get(id: string): Promise<Alert> {
    return this.request<Alert>("GET", `/api/v1/alerts/${id}`);
  }

  async update(id: string, data: Partial<Alert>): Promise<Alert> {
    return this.request<Alert>("PATCH", `/api/v1/alerts/${id}`, data);
  }
}

class CasesClient extends ResourceClient {
  async list(filters?: CaseFilters): Promise<Page<Case>> {
    return this.request<Page<Case>>("GET", "/api/v1/cases", undefined, filters as Record<string, unknown>);
  }

  async get(id: string): Promise<Case> {
    return this.request<Case>("GET", `/api/v1/cases/${id}`);
  }

  async create(data: Partial<Case>): Promise<Case> {
    return this.request<Case>("POST", "/api/v1/cases", data);
  }

  async update(id: string, data: Partial<Case>): Promise<Case> {
    return this.request<Case>("PATCH", `/api/v1/cases/${id}`, data);
  }

  // There is no `delete`. The API serves no DELETE on a case — a case is
  // closed by patching its status, and the method that used to be here
  // called a route `services/api` has never declared.
}

class DetectionsClient extends ResourceClient {
  // The route is `/detection/rules`, singular, and this client asked for
  // `/detections` — so every method here answered 404 against a real
  // deployment while its mocked test passed.
  async list(params?: PaginationParams): Promise<Page<DetectionRule>> {
    return this.request<Page<DetectionRule>>("GET", "/api/v1/detection/rules", undefined, params as Record<string, unknown>);
  }

  async get(id: string): Promise<DetectionRule> {
    return this.request<DetectionRule>("GET", `/api/v1/detection/rules/${id}`);
  }
}

/** A tenant-scoped exception on a built-in single-event detection rule. */
export interface RuleException {
  id: string;
  name: string;
  reason: string;
  /** Every condition must match exactly, including its type: "443" does not match 443. */
  conditions: Record<string, string | number | boolean>;
  expires_at?: string | null;
  created_by?: string;
  suppressed_count: number;
}

class RuleExceptionsClient extends ResourceClient {
  async list(ruleId: string): Promise<RuleException[]> {
    return this.request<RuleException[]>("GET", `/api/v1/rules/${ruleId}/exceptions`);
  }

  async create(
    ruleId: string,
    data: { name: string; reason: string; conditions: RuleException["conditions"]; expires_at?: string },
  ): Promise<RuleException> {
    return this.request<RuleException>("POST", `/api/v1/rules/${ruleId}/exceptions`, data);
  }

  async delete(ruleId: string, exceptionId: string): Promise<void> {
    return this.request<void>("DELETE", `/api/v1/rules/${ruleId}/exceptions/${exceptionId}`);
  }

  /** Field names seen on the tenant's recent alerts for the rule, with their types. */
  async fields(ruleId: string): Promise<Record<string, string>> {
    return this.request<Record<string, string>>("GET", `/api/v1/rules/${ruleId}/exceptions/fields`);
  }

  /** How many of up to 500 alerts from the last 30 days the conditions would have suppressed. */
  async preview(ruleId: string, conditions: RuleException["conditions"]): Promise<{ scanned: number; matched: number }> {
    return this.request<{ scanned: number; matched: number }>("POST", `/api/v1/rules/${ruleId}/exceptions/preview`, { conditions });
  }
}

/** A duty triage checks findings against: who is expected to do what, to which targets. */
export interface ExpectedActivityDuty {
  id: string;
  actor: string;
  actions: string[];
  target_patterns: string[];
  target_exclude: string[];
  source_networks: string[];
  reason: string;
  expires_at: string | null;
  enabled: boolean;
  version: number;
  expired: boolean;
}

export type ExpectedActivityInput = Omit<ExpectedActivityDuty, "id" | "version" | "expired" | "target_exclude" | "source_networks" | "expires_at" | "enabled"> &
  Partial<Pick<ExpectedActivityDuty, "target_exclude" | "source_networks" | "expires_at" | "enabled">>;

class ExpectedActivityClient extends ResourceClient {
  async list(): Promise<ExpectedActivityDuty[]> {
    return this.request<ExpectedActivityDuty[]>("GET", "/api/v1/expected-activity");
  }

  async create(data: ExpectedActivityInput): Promise<ExpectedActivityDuty> {
    return this.request<ExpectedActivityDuty>("POST", "/api/v1/expected-activity", data);
  }

  /** Replaces the duty and increments its version. */
  async update(id: string, data: ExpectedActivityInput): Promise<ExpectedActivityDuty> {
    return this.request<ExpectedActivityDuty>("PUT", `/api/v1/expected-activity/${id}`, data);
  }

  async delete(id: string): Promise<void> {
    return this.request<void>("DELETE", `/api/v1/expected-activity/${id}`);
  }

  /** What triage would record for a stored alert with the duties as they are now. */
  async preview(alertId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>("GET", "/api/v1/expected-activity/preview", undefined, { alert_id: alertId });
  }
}

export type AgenticMode = "agentic" | "automated" | "unknown";

export interface AgenticSignal {
  kind: string;
  label: string;
  detail: string;
  weight: number;
}

export interface AgenticActor {
  actor_key: string;
  key_kind: string;
  mode: AgenticMode;
  score: number;
  threshold: number;
  signals: AgenticSignal[];
  addresses: string[];
  requests_in_window: number;
  think_cycles: number;
  mutations: number;
  distinct_paths: number;
  user_agent_family: string;
  tls_kind: string;
  host: string;
  mutation_examples: { blocked: string; retried_as: string }[];
  alerts: number;
  tempo_alerts: number;
  stories: number;
  machine_speed_stories: number;
  parallel_chains: number;
  highest_severity: string;
  first_alert_at: string;
  last_alert_at: string;
  recent_alert_ids: string[];
}

export interface AgenticOverview {
  window_hours: number;
  totals: Record<"actors" | "agentic" | "automated" | "unknown" | "tempo_alerts" | "machine_speed_stories" | "rotating_actors", number>;
  actors: AgenticActor[];
}

/**
 * Sources whose requests show an AI attack agent's tempo, measured by fusion.
 * `agentic` only when the source adapted; a source that is only fast is
 * `automated`.
 */
class AgenticClient extends ResourceClient {
  async actors(params: { hours?: number; mode?: AgenticMode } = {}): Promise<AgenticOverview> {
    const query: Record<string, unknown> = { hours: params.hours ?? 24 };
    if (params.mode) query.mode = params.mode;
    return this.request<AgenticOverview>("GET", "/api/v1/agentic/actors", undefined, query);
  }

  /** What agents did once in, by kind, with counts and recent alerts. */
  async behaviours(hours = 24): Promise<{ window_hours: number; behaviours: Record<string, unknown>[] }> {
    return this.request("GET", "/api/v1/agentic/behaviours", undefined, { hours });
  }

  /** Every alert one actor caused in the window, newest first. */
  async actorAlerts(actorKey: string, hours = 24): Promise<{ actor_key: string; window_hours: number; alerts: Record<string, unknown>[] }> {
    return this.request("GET", `/api/v1/agentic/actors/${encodeURIComponent(actorKey)}/alerts`, undefined, { hours });
  }

  /** One actor's actions and our responses on one clock, with whether and how fast it was contained. */
  async timeline(actorKey: string, hours = 72): Promise<{ actor_key: string; summary: Record<string, unknown>; entries: Record<string, unknown>[] }> {
    return this.request("GET", `/api/v1/agentic/actors/${encodeURIComponent(actorKey)}/timeline`, undefined, { hours });
  }

  /** Is this actor an AI agent? The answer, its confidence, the evidence for and against, and what would change it. */
  async verdict(actorKey: string, hours = 72): Promise<{ verdict: string; confidence: string; headline: string; [k: string]: unknown }> {
    return this.request("GET", `/api/v1/agentic/actors/${encodeURIComponent(actorKey)}/verdict`, undefined, { hours });
  }

  /** Is the source of this alert an AI agent? Inconclusive, with what to send, when the alert carries no actor. */
  async alertVerdict(alertId: string): Promise<{ verdict: string; confidence: string; headline: string; [k: string]: unknown }> {
    return this.request("GET", `/api/v1/agentic/alerts/${encodeURIComponent(alertId)}/verdict`);
  }

  /** For an MSSP operator: one AI attack agent across customers, in the order it reached them, and who it has not reached yet. */
  async portfolioClusters(hours = 168, minTenants = 2): Promise<{ totals: Record<string, number>; clusters: Record<string, unknown>[] }> {
    return this.request("GET", "/api/v1/mssp/portfolio/agentic-clusters", undefined, { hours, min_tenants: minTenants });
  }

  /** The executive briefing on AI attack agents, with a `markdown` rendering. */
  async briefing(days = 7): Promise<{ headline: string; decisions: Record<string, unknown>[]; markdown: string; [k: string]: unknown }> {
    return this.request("GET", "/api/v1/agentic/briefing", undefined, { days });
  }

  /** The AI attack agent training drills (synthetic, labelled as such) and your attempts. */
  async lab(): Promise<{ drills: Record<string, unknown>[]; attempts: Record<string, unknown>[] }> {
    return this.request("GET", "/api/v1/agentic/lab");
  }

  /** One drill: briefing, evidence and questions, without the answer. */
  async labDrill(drillId: string): Promise<Record<string, unknown>> {
    return this.request("GET", `/api/v1/agentic/lab/${encodeURIComponent(drillId)}`);
  }

  /** Answer a drill; returns the score, the key and why. */
  async labAttempt(
    drillId: string,
    answers: { verdict: string; scenario: string; action: string; evidence: string[] },
  ): Promise<{ score: number; explanation: string; [k: string]: unknown }> {
    return this.request("POST", `/api/v1/agentic/lab/${encodeURIComponent(drillId)}/attempts`, answers);
  }

  /** Readiness against AI attack agents: seven measured dimensions with evidence and next steps. */
  async maturity(): Promise<{ score: number; stage: string; dimensions: Record<string, unknown>[]; [k: string]: unknown }> {
    return this.request("GET", "/api/v1/agentic/maturity");
  }

  /** Each agentic framework's ATT&CK techniques: covered, indirect (parent only) or gap. */
  async coverage(): Promise<{ frameworks: Record<string, unknown>[]; fusion_detections: Record<string, string[]>; rulesets: string[] }> {
    return this.request("GET", "/api/v1/agentic/coverage");
  }

  /** Important assets with and without a decoy beside them, and each decoy's touches and fake wins. */
  async decoys(days = 30): Promise<{ deployed: boolean; totals: Record<string, number | null>; assets: Record<string, unknown>[]; decoys: Record<string, unknown>[] }> {
    return this.request("GET", "/api/v1/agentic/decoys", undefined, { days });
  }

  /** Each agentic intrusion scenario: off, preview or live, with its actions and approval timing. */
  async containment(): Promise<{ actions: Record<string, string>; scenarios: Record<string, unknown>[] }> {
    return this.request("GET", "/api/v1/agentic/containment");
  }

  /** Turns containment for one scenario off, to preview, or live. Needs settings:write; audited. */
  async setContainment(
    scenario: string,
    change: {
      mode: "off" | "preview" | "live";
      actions?: string[];
      require_approval?: boolean;
      approval_minutes?: number;
      escalate_after_minutes?: number | null;
      /** Release the scenario's blocks after this many minutes (5 to 43200); null leaves them standing. */
      block_expires_minutes?: number | null;
    },
  ): Promise<Record<string, unknown>> {
    return this.request("PUT", `/api/v1/agentic/containment/${encodeURIComponent(scenario)}`, change);
  }

  /** Each live containment run beside the attacker's pace: ahead, behind, not_contained or not_measured. */
  async containmentTempo(days = 30): Promise<{ window_days: number; totals: Record<string, number | null>; scenarios: Record<string, Record<string, number | null>>; runs: Record<string, unknown>[] }> {
    return this.request("GET", "/api/v1/agentic/containment/tempo", undefined, { days });
  }

  /** Fingerprint blocks and virtual patches placed at the edge, with where each stands. */
  async edgeRules(): Promise<{ rules: Record<string, unknown>[] }> {
    return this.request("GET", "/api/v1/agentic/edge-rules");
  }

  /** Blocks a JA4/JA3 client fingerprint or closes a path on one host at the edge, through governed dispatch. */
  async placeEdgeRule(rule: {
    kind: "fingerprint" | "virtual_patch";
    reason: string;
    fingerprint?: string;
    host?: string;
    path?: string;
    methods?: string[];
    expires_minutes?: number | null;
  }): Promise<Record<string, unknown>> {
    return this.request("POST", "/api/v1/agentic/edge-rules", rule);
  }

  /** Removes an edge rule by the handle the vendor returned for it. */
  async removeEdgeRule(ruleId: string): Promise<{ id: string; state: string }> {
    return this.request("DELETE", `/api/v1/agentic/edge-rules/${encodeURIComponent(ruleId)}`);
  }

  /** Internet-facing assets ranked by what an AI attack agent gets from reaching them, with each point's reason. */
  async exposure(limit = 50): Promise<{ assets: Record<string, unknown>[]; summary: Record<string, unknown>; next_step: string; note: string }> {
    return this.request("GET", "/api/v1/agentic/exposure", undefined, { limit: String(limit) });
  }

  /** The schedule and the latest attacker's-eye snapshot. */
  async attackerView(): Promise<{ settings: Record<string, unknown>; snapshot: Record<string, unknown> | null }> {
    return this.request("GET", "/api/v1/agentic/attacker-view");
  }

  /** Turns the scheduled attacker's-eye view on or off. Needs settings:write. */
  async setAttackerView(body: { enabled: boolean; interval_hours?: number; run_sweep?: boolean }): Promise<Record<string, unknown>> {
    return this.request("PUT", "/api/v1/agentic/attacker-view/settings", { interval_hours: 24, run_sweep: true, ...body });
  }

  /** Takes a snapshot now; each item not in the previous one raises an alert. */
  async runAttackerView(): Promise<Record<string, unknown>> {
    return this.request("POST", "/api/v1/agentic/attacker-view/run", {});
  }

  /** What the missing-authentication sweep last saw on each exposed service. */
  async authSweep(): Promise<{ enabled: boolean; probed_services: string[]; findings: Record<string, unknown>[] }> {
    return this.request("GET", "/api/v1/agentic/auth-sweep");
  }

  /** Asks each exposed no-login-by-default service one read-only question without a credential. Needs settings:write. */
  async runAuthSweep(): Promise<{ checked: number; by_state: Record<string, number>; findings: Record<string, unknown>[] }> {
    return this.request("POST", "/api/v1/agentic/auth-sweep", {});
  }

  /** API endpoints the lake saw traffic on, undeclared ones first, with the requests an AI agent made to each. */
  async shadowApis(days = 7): Promise<{ status: string; reason: string; endpoints: Record<string, unknown>[]; totals: Record<string, number> | null }> {
    return this.request("GET", "/api/v1/agentic/shadow-apis", undefined, { days: String(days) });
  }

  /** The API endpoints this tenant says it serves. */
  async apiInventory(): Promise<{ endpoints: Record<string, unknown>[] }> {
    return this.request("GET", "/api/v1/agentic/api-inventory");
  }

  /** Declares one endpoint ({param} segments match any value). Needs settings:write. */
  async declareApi(body: { host: string; path_template: string; note?: string | null }): Promise<Record<string, unknown>> {
    return this.request("POST", "/api/v1/agentic/api-inventory", { note: null, ...body });
  }

  /** Imports every path of an OpenAPI 3 or Swagger 2 document. Needs settings:write. */
  async importOpenApi(spec: Record<string, unknown>, host?: string): Promise<Record<string, unknown>> {
    return this.request("POST", "/api/v1/agentic/api-inventory/openapi", { spec, host: host ?? null });
  }

  /** The GitHub organisation's open secret-scanning alerts, reachable ones first, with what takes each away. */
  async exposedSecrets(org: string): Promise<{ org: string; read: boolean; secrets: Record<string, unknown>[]; totals: Record<string, number> | null }> {
    return this.request("GET", "/api/v1/agentic/exposed-secrets", undefined, { org });
  }

  /** Takes one exposed credential away through governed dispatch. Needs actions:execute. */
  async containSecret(body: { secret_type: string; target: string; reason: string; params?: Record<string, string> }): Promise<Record<string, unknown>> {
    return this.request("POST", "/api/v1/agentic/exposed-secrets/contain", { params: {}, ...body });
  }

  /** Registered test windows, each with its state and whether its signed scope still verifies. */
  async authorisedTests(): Promise<{ tests: Record<string, unknown>[] }> {
    return this.request("GET", "/api/v1/agentic/authorised-tests");
  }

  /** Registers a signed test window (at most 31 days); containment stands down inside its scope. */
  async registerTest(test: {
    name: string;
    tester: string;
    source_networks: string[];
    target_patterns: string[];
    starts_at: string;
    ends_at: string;
  }): Promise<Record<string, unknown>> {
    return this.request("POST", "/api/v1/agentic/authorised-tests", test);
  }

  /** Ends a test window early. */
  async endTest(testId: string): Promise<void> {
    await this.request("DELETE", `/api/v1/agentic/authorised-tests/${encodeURIComponent(testId)}`);
  }

  /** Records the actor's addresses as indicators, tagged agentic-offensive-framework. Needs threat_intel:write. */
  async promote(
    actorKey: string,
    hours = 24,
  ): Promise<{ actor_key: string; mode: string; tags: string[]; confidence: number; indicators: { id: string; value: string; created: boolean }[] }> {
    return this.request("POST", `/api/v1/agentic/actors/${encodeURIComponent(actorKey)}/indicators`, undefined, { hours });
  }
}

class ConnectorsClient extends ResourceClient {
  async list(params?: PaginationParams): Promise<Page<Connector>> {
    return this.request<Page<Connector>>("GET", "/api/v1/connectors", undefined, params as Record<string, unknown>);
  }

  async get(id: string): Promise<Connector> {
    return this.request<Connector>("GET", `/api/v1/connectors/${id}`);
  }
}

/** Hosts that send telemetry, the collectors that relay them, and expected sources. */
class HostsClient extends ResourceClient {
  /** Hosts heard from in the window whether or not they alerted, their collectors, and expected sources' status. */
  async inventory(params: { hours?: number; q?: string; limit?: number } = {}): Promise<{
    totals: Record<string, number>;
    hosts: Record<string, unknown>[];
    collectors: Record<string, unknown>[];
    expected: Record<string, unknown>[];
  }> {
    const query: Record<string, unknown> = { hours: params.hours ?? 24, limit: params.limit ?? 200 };
    if (params.q) query.q = params.q;
    return this.request("GET", "/api/v1/hosts/inventory", undefined, query);
  }

  /** Register a host or collector that should keep reporting. */
  async addExpected(body: { kind: "host" | "collector"; name: string; stale_after_minutes?: number; note?: string }): Promise<{ id: string }> {
    return this.request("POST", "/api/v1/hosts/expected", { stale_after_minutes: 60, note: "", ...body });
  }

  /** Stop expecting a host or collector. */
  async removeExpected(id: string): Promise<void> {
    return this.request("DELETE", `/api/v1/hosts/expected/${encodeURIComponent(id)}`);
  }
}

class PlaybooksClient extends ResourceClient {
  async list(params?: PaginationParams): Promise<Page<Playbook>> {
    return this.request<Page<Playbook>>("GET", "/api/v1/playbooks", undefined, params as Record<string, unknown>);
  }

  async get(id: string): Promise<Playbook> {
    return this.request<Playbook>("GET", `/api/v1/playbooks/${id}`);
  }

  async create(data: Partial<Playbook>): Promise<Playbook> {
    return this.request<Playbook>("POST", "/api/v1/playbooks", data);
  }

  // PUT, not PATCH: `playbooks.py` declares `@router.put("/{playbook_id}")`
  // and no patch route, so the previous verb returned 405.
  async update(id: string, data: Partial<Playbook>): Promise<Playbook> {
    return this.request<Playbook>("PUT", `/api/v1/playbooks/${id}`, data);
  }

  async delete(id: string): Promise<void> {
    return this.request<void>("DELETE", `/api/v1/playbooks/${id}`);
  }

  async run(id: string, triggerData?: Record<string, unknown>): Promise<PlaybookRun> {
    return this.request<PlaybookRun>("POST", `/api/v1/playbooks/${id}/run`, { trigger_data: triggerData });
  }

  async getRun(runId: string): Promise<PlaybookRun> {
    return this.request<PlaybookRun>("GET", `/api/v1/playbooks/runs/${runId}`);
  }
}

class ApiKeysClient extends ResourceClient {
  async list(): Promise<Page<ApiKey>> {
    return this.request<Page<ApiKey>>("GET", "/api/v1/api-keys");
  }

  async create(data: ApiKeyCreateRequest): Promise<ApiKeyCreateResponse> {
    return this.request<ApiKeyCreateResponse>("POST", "/api/v1/api-keys", data);
  }

  async revoke(id: string): Promise<void> {
    return this.request<void>("DELETE", `/api/v1/api-keys/${id}`);
  }
}

// ─── Responder namespaces ────────────────────────────────────────────────────

class ApprovalsClient extends ResourceClient {
  /** Pending by default, because that is the whole point of the queue. */
  async list(filters?: ApprovalFilters): Promise<Page<Approval>> {
    return this.request<Page<Approval>>("GET", "/api/v1/approvals", undefined, filters as Record<string, unknown>);
  }

  async get(id: string): Promise<Approval> {
    return this.request<Approval>("GET", `/api/v1/approvals/${id}`);
  }

  /**
   * Approve or deny.
   *
   * Deciding carries the action through to the execution service, so a
   * non-2xx here can mean "your decision was recorded and the action was
   * refused" rather than "nothing happened". The thrown `AiSOCError` body
   * says which.
   */
  async decide(id: string, decision: "approve" | "deny", comment?: string): Promise<Approval> {
    return this.request<Approval>("POST", `/api/v1/approvals/${id}/decide`, { decision, comment });
  }
}

class PushClient extends ResourceClient {
  /** VAPID public key. Required before a browser can subscribe at all. */
  async publicKey(): Promise<{ public_key: string }> {
    return this.request<{ public_key: string }>("GET", "/api/v1/push/public-key");
  }

  async subscribe(subscription: PushSubscriptionPayload): Promise<{ status: string }> {
    return this.request<{ status: string }>("POST", "/api/v1/push/subscribe", subscription);
  }

  async unsubscribe(endpoint: string): Promise<{ status: string }> {
    return this.request<{ status: string }>("POST", "/api/v1/push/unsubscribe", { endpoint });
  }

  /** Send yourself one, to prove delivery works before relying on it. */
  async test(): Promise<{ status: string }> {
    return this.request<{ status: string }>("POST", "/api/v1/push/test");
  }
}

class OnCallClient extends ResourceClient {
  async list(): Promise<Page<OnCallEntry>> {
    return this.request<Page<OnCallEntry>>("GET", "/api/v1/oncall");
  }

  async me(): Promise<OnCallEntry> {
    return this.request<OnCallEntry>("GET", "/api/v1/oncall/me");
  }
}

class LiveActionsClient extends ResourceClient {
  /** What this deployment can do to the estate, and with which vendor. */
  async discover(filters?: { vendor_id?: string; capability?: string }): Promise<LiveActionDiscovery> {
    return this.request<LiveActionDiscovery>("GET", "/api/v1/live-actions", undefined, filters);
  }

  async vendorsFor(capability: string): Promise<string[]> {
    return this.request<string[]>("GET", `/api/v1/live-actions/by-capability/${encodeURIComponent(capability)}`);
  }

  async capabilitiesFor(vendorId: string): Promise<string[]> {
    return this.request<string[]>("GET", `/api/v1/live-actions/by-vendor/${encodeURIComponent(vendorId)}`);
  }

  /**
   * Preview an action. There is deliberately no `dispatch` here: a live
   * containment goes through the approval path so an approver is bound to
   * it, and the API exposes no un-approved dispatch route to proxy.
   */
  async dryRun(request: Record<string, unknown>): Promise<unknown> {
    return this.request<unknown>("POST", "/api/v1/live-actions/dry-run", request);
  }
}

// ─── Main client ─────────────────────────────────────────────────────────────

export class AiSOCClient {
  /** Alert management — list, get, update alerts. */
  readonly alerts: AlertsClient;
  /** Case management — full CRUD. */
  readonly cases: CasesClient;
  /** Detection rule management. */
  readonly detections: DetectionsClient;
  /** Connector management. */
  readonly connectors: ConnectorsClient;
  /** Playbook management and execution. */
  readonly playbooks: PlaybooksClient;
  /** Scoped API key management. */
  readonly apiKeys: ApiKeysClient;
  /** Action approvals awaiting a human decision. */
  readonly approvals: ApprovalsClient;
  /** Web Push subscription management. */
  readonly push: PushClient;
  /** On-call rota. */
  readonly onCall: OnCallClient;
  /** The live-action registry: discovery and dry-run. */
  readonly liveActions: LiveActionsClient;
  /** Tenant-scoped exceptions on built-in single-event rules. */
  readonly ruleExceptions: RuleExceptionsClient;
  /** Duties triage checks findings against. */
  readonly expectedActivity: ExpectedActivityClient;
  readonly agentic: AgenticClient;
  /** Hosts that send telemetry, their collectors, and expected sources. */
  readonly hosts: HostsClient;

  constructor(opts: AiSOCClientOptions) {
    const args: [string, string, Record<string, string>, (typeof globalThis.fetch) | undefined] = [
      opts.baseUrl,
      opts.token,
      opts.headers ?? {},
      opts.fetch,
    ];
    this.alerts = new AlertsClient(...args);
    this.cases = new CasesClient(...args);
    this.detections = new DetectionsClient(...args);
    this.connectors = new ConnectorsClient(...args);
    this.playbooks = new PlaybooksClient(...args);
    this.apiKeys = new ApiKeysClient(...args);
    this.approvals = new ApprovalsClient(...args);
    this.push = new PushClient(...args);
    this.onCall = new OnCallClient(...args);
    this.liveActions = new LiveActionsClient(...args);
    this.ruleExceptions = new RuleExceptionsClient(...args);
    this.expectedActivity = new ExpectedActivityClient(...args);
    this.agentic = new AgenticClient(...args);
    this.hosts = new HostsClient(...args);
  }

  /**
   * Send an introspection query to the GraphQL endpoint.
   * Useful for verifying connectivity and auth.
   */
  async graphql<T = unknown>(
    query: string,
    variables?: Record<string, unknown>,
  ): Promise<{ data: T; errors?: Array<{ message: string }> }> {
    const sub = new ResourceClient(
      (this.alerts as unknown as { baseUrl: string }).baseUrl,
      (this.alerts as unknown as { token: string }).token,
    );
    return sub["request"]("POST", "/graphql", { query, variables });
  }
}
