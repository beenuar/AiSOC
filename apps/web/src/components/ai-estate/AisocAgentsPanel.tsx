"use client";

/**
 * AiSOC's own agents, as AiSOC's AI runtime rules see them.
 *
 * Every model call and tool call the agents service makes is reported to
 * ingest as AI runtime telemetry under the tenant it ran for, so the same
 * rules that watch a customer's agents watch these: a credential that leaves
 * in a prompt, or a tool call the agent's scope refused, raises an alert.
 *
 * Three states, kept apart: a failed read says so; nothing seen yet says how
 * the reporting is switched on rather than showing a quiet, healthy list; and
 * seen agents list what they called and the alerts raised on them.
 */

import Link from "next/link";
import useSWR from "swr";
import { apiFetch, apiHeaders } from "@/lib/api";

export const AISOC_AGENTS_URL = "/api/v1/ai-security/aisoc-agents";

interface ObservedAgent {
  agent: string;
  externalId: string;
  models: string[];
  tools: string[];
  risk: number;
  riskReasons: string[];
  firstSeen: string;
  lastSeen: string;
  observationCount: number;
}

interface RuleCount {
  ruleId: string | null;
  ruleName: string | null;
  open: number;
  total: number;
}

interface ObservedAlert {
  id: string;
  title: string;
  severity: string;
  status: string;
  ruleId: string | null;
  ruleName: string | null;
  createdAt: string | null;
}

export interface AisocAgentsObserved {
  connectorId: string;
  seen: boolean;
  agents: ObservedAgent[];
  rules: RuleCount[];
  recentAlerts: ObservedAlert[];
}

async function getJson<T>(url: string): Promise<T> {
  const res = await apiFetch(url, { baseUrl: "", headers: apiHeaders() });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return (await res.json()) as T;
}

const SEVERITY_CLASS: Record<string, string> = {
  critical: "bg-red-900/50 text-red-300",
  high: "bg-orange-900/40 text-orange-300",
  medium: "bg-amber-900/40 text-amber-300",
  low: "bg-blue-900/40 text-blue-300",
  info: "bg-gray-800 text-gray-400",
};

export function AisocAgentsPanel() {
  const { data, error, isLoading } = useSWR<AisocAgentsObserved>(AISOC_AGENTS_URL, getJson, { refreshInterval: 30_000 });

  return (
    <section className="p-6 max-w-7xl mx-auto" aria-labelledby="aisoc-agents-heading">
      <h2 id="aisoc-agents-heading" className="text-lg font-semibold text-gray-100">
        AiSOC&apos;s own agents
      </h2>
      <p className="text-sm text-gray-500 mt-1 mb-4">
        The agents that triage and investigate for you report each model and tool call here, and the AI runtime rules
        watch them the way they watch yours. Prompt text is never sent: only a hash and the kinds of secret found.
      </p>

      {isLoading ? (
        <p className="text-sm text-gray-500">Loading…</p>
      ) : error ? (
        <p className="text-sm text-red-400">Could not load AiSOC&apos;s own agent activity ({String(error.message ?? error)}).</p>
      ) : !data || !data.seen ? (
        <div className="text-sm text-gray-400 border border-gray-700 rounded-lg p-4 bg-gray-900/60">
          <p>Nothing has been seen from AiSOC&apos;s own agents for this tenant yet.</p>
          <p className="text-gray-500 mt-1">
            They report once they run a triage or an investigation, provided the agents service has{" "}
            <code className="text-gray-300">AISOC_INGEST_BASE_URL</code> and a service token, and{" "}
            <code className="text-gray-300">AISOC_AGENT_SELF_OBSERVATION</code> is not 0.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          <div className="bg-gray-900/60 border border-gray-700 rounded-lg overflow-hidden">
            <table className="w-full text-sm">
              <thead className="bg-gray-800 border-b border-gray-700">
                <tr>
                  <th className="px-4 py-2 text-left font-medium text-gray-400">Agent</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-400">Models</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-400">Tools called</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-400">Calls</th>
                  <th className="px-4 py-2 text-left font-medium text-gray-400">Last seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800">
                {data.agents.map((a) => (
                  <tr key={a.externalId}>
                    <td className="px-4 py-2 text-gray-100">{a.agent}</td>
                    <td className="px-4 py-2 text-gray-400">{a.models.length ? a.models.join(", ") : "none reported"}</td>
                    <td className="px-4 py-2 text-gray-400">{a.tools.length ? a.tools.join(", ") : "none reported"}</td>
                    <td className="px-4 py-2 text-gray-400">{a.observationCount}</td>
                    <td className="px-4 py-2 text-gray-500" suppressHydrationWarning>
                      {new Date(a.lastSeen).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div>
            <h3 className="text-sm font-medium text-gray-300 mb-2">Rules that fired on them</h3>
            {data.rules.length === 0 ? (
              <p className="text-sm text-gray-500">No AI runtime rule has fired on AiSOC&apos;s own agents.</p>
            ) : (
              <ul className="space-y-1 text-sm">
                {data.rules.map((r) => (
                  <li key={r.ruleId ?? "unknown"} className="text-gray-300">
                    {r.ruleName ?? r.ruleId ?? "Unnamed rule"}{" "}
                    <span className="text-gray-500">
                      {r.open} open of {r.total}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {data.recentAlerts.length > 0 && (
            <div>
              <h3 className="text-sm font-medium text-gray-300 mb-2">Recent alerts</h3>
              <ul className="space-y-1 text-sm">
                {data.recentAlerts.map((al) => (
                  <li key={al.id} className="flex items-center gap-2">
                    <span className={`px-2 py-0.5 rounded text-xs ${SEVERITY_CLASS[al.severity] ?? SEVERITY_CLASS.info}`}>
                      {al.severity}
                    </span>
                    <Link href={`/alerts/${al.id}`} className="text-blue-400 hover:underline">
                      {al.title}
                    </Link>
                    <span className="text-gray-500">{al.status}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
