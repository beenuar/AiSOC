"use client";

/**
 * What threat intelligence led to. When an alert's enrichment says a user's
 * credentials are exposed, AiSOC proposes a password reset for an analyst to
 * approve; when it says a domain impersonates the brand, AiSOC opens a
 * takedown case. This panel lists both with their current state, and holds
 * the tenant's switches for each. Nothing here executes a response.
 */

import Link from "next/link";
import { useState } from "react";
import useSWR, { mutate } from "swr";
import { apiFetch, apiHeaders } from "@/lib/api";

export const INTEL_SETTINGS_URL = "/api/v1/intel-actions/settings";
export const INTEL_ACTIONS_URL = "/api/v1/intel-actions";

interface Settings {
  leakedCredentials: boolean;
  brandImpersonation: boolean;
  lastSweptAt: string | null;
}

interface IntelAction {
  id: string;
  alertId: string;
  kind: "leaked_credential" | "brand_impersonation";
  subject: string;
  source: string;
  outcome: "approval_proposed" | "case_opened" | "linked_existing";
  approvalId: string | null;
  approvalStatus: string | null;
  caseId: string | null;
  caseStatus: string | null;
  createdAt: string;
}

async function getJson<T>(url: string): Promise<T> {
  const res = await apiFetch(url, { baseUrl: "", headers: apiHeaders() });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return (await res.json()) as T;
}

const OUTCOME: Record<IntelAction["outcome"], string> = {
  approval_proposed: "password reset proposed",
  case_opened: "takedown case opened",
  linked_existing: "linked to the open one",
};

export function IntelActionsPanel() {
  const settings = useSWR<Settings>(INTEL_SETTINGS_URL, getJson);
  const actions = useSWR<{ items: IntelAction[] }>(INTEL_ACTIONS_URL, getJson);
  const [problem, setProblem] = useState<string | null>(null);

  async function toggle(key: "leakedCredentials" | "brandImpersonation") {
    if (!settings.data) return;
    setProblem(null);
    const next = { leakedCredentials: settings.data.leakedCredentials, brandImpersonation: settings.data.brandImpersonation, [key]: !settings.data[key] };
    const res = await apiFetch(INTEL_SETTINGS_URL, {
      baseUrl: "",
      method: "PUT",
      headers: { ...apiHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify(next),
    });
    if (!res.ok) {
      setProblem(res.status === 403 ? "Changing these needs settings:write." : `Could not save (${res.status}).`);
      return;
    }
    void mutate(INTEL_SETTINGS_URL);
  }

  return (
    <section aria-labelledby="intel-actions-heading" className="rounded-lg border border-gray-700 bg-gray-900/60 p-4 text-sm space-y-3">
      <div>
        <h2 id="intel-actions-heading" className="text-lg font-semibold text-gray-100">
          Intelligence to action
        </h2>
        <p className="text-gray-500 mt-1">
          Exposed credentials become a password reset waiting for approval; a domain imitating your brand becomes a
          takedown case. Read from each alert&apos;s enrichment, including Cyble Vision&apos;s brand and dark-web
          context.
        </p>
      </div>

      {settings.error ? (
        <p className="text-red-400">Could not load the settings ({String(settings.error.message)}).</p>
      ) : settings.data ? (
        <div className="flex flex-wrap gap-4 text-gray-300">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={settings.data.leakedCredentials} onChange={() => void toggle("leakedCredentials")} />
            Propose password resets for exposed credentials
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={settings.data.brandImpersonation} onChange={() => void toggle("brandImpersonation")} />
            Open takedown cases for brand impersonation
          </label>
          <span className="text-gray-500">
            {settings.data.lastSweptAt ? `last checked ${new Date(settings.data.lastSweptAt).toLocaleString()}` : "not checked yet"}
          </span>
        </div>
      ) : null}
      {problem && <p className="text-red-400">{problem}</p>}

      {actions.error ? (
        <p className="text-red-400">Could not load what intelligence led to ({String(actions.error.message)}).</p>
      ) : !actions.data ? null : actions.data.items.length === 0 ? (
        <p className="text-gray-400">No exposed credential or brand impersonation has been seen on an alert.</p>
      ) : (
        <ul className="divide-y divide-gray-800">
          {actions.data.items.map((a) => (
            <li key={a.id} className="py-2 flex flex-wrap items-center gap-3">
              <span className="text-gray-100">{a.subject}</span>
              <span className="text-gray-400">{OUTCOME[a.outcome]}</span>
              <span className="text-gray-500">from {a.source}</span>
              {a.approvalId && <span className="text-gray-500">approval {a.approvalStatus ?? "unknown"}</span>}
              {a.caseId && (
                <Link href={`/cases/${a.caseId}`} className="text-blue-400 hover:underline">
                  case {a.caseStatus ?? ""}
                </Link>
              )}
              <Link href={`/alerts/${a.alertId}`} className="ml-auto text-blue-400 hover:underline">
                alert
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
