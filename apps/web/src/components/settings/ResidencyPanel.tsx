"use client";

/**
 * Per-tenant data residency.
 *
 * Shows the tenant's region, whether it is enforced, and where each place its
 * data can go sits against it: this deployment's storage, the model endpoints
 * and the archive bucket. A destination whose region is not known reads as
 * "region unknown", never as in region, because an unknown region satisfies
 * nothing once residency is enforced. Refusals are listed below.
 */

import { useState } from "react";
import useSWR, { mutate } from "swr";
import { apiFetch, apiHeaders } from "@/lib/api";

export const RESIDENCY_URL = "/api/v1/governance/residency";
export const RESIDENCY_VIOLATIONS_URL = "/api/v1/governance/residency/violations";

interface Destination {
  destination: string;
  region: string | null;
  inRegion: boolean;
  reason: string;
}

interface Posture {
  dataRegion: string | null;
  enforced: boolean;
  deployment: { dataRegion: string | null; llmRegion: string | null };
  destinations: Destination[];
}

interface Violation {
  id: string;
  expectedRegion: string;
  actualRegion: string;
  operation: string;
  at: string;
}

async function getJson<T>(url: string): Promise<T> {
  const res = await apiFetch(url, { baseUrl: "", headers: apiHeaders() });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return (await res.json()) as T;
}

export function ResidencyPanel() {
  const posture = useSWR<Posture>(RESIDENCY_URL, getJson);
  const violations = useSWR<{ items: Violation[] }>(RESIDENCY_VIOLATIONS_URL, getJson);
  const [region, setRegion] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const current = posture.data;
  const shownRegion = region ?? current?.dataRegion ?? "";

  async function save(enforced: boolean) {
    setMessage(null);
    const res = await apiFetch(RESIDENCY_URL, {
      baseUrl: "",
      method: "PUT",
      headers: { ...apiHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ dataRegion: shownRegion, enforced }),
    });
    if (!res.ok) {
      const detail = await res.json().catch(() => null);
      setMessage(
        res.status === 403
          ? "Changing this needs settings:write."
          : `Not saved: ${typeof detail?.detail === "string" ? detail.detail : res.status}`
      );
      return;
    }
    setRegion(null);
    setMessage("Saved.");
    void mutate(RESIDENCY_URL);
  }

  const items = Array.isArray(violations.data?.items) ? violations.data.items : [];

  return (
    <section
      aria-labelledby="residency-heading"
      className="mt-6 rounded-lg border border-gray-800 bg-gray-900/60 p-4 text-sm space-y-3"
    >
      <div>
        <h3 id="residency-heading" className="text-base font-semibold text-gray-100">
          Data residency
        </h3>
        <p className="text-gray-500 mt-1">
          Pin this tenant&apos;s data to a region (such as eu-west-1) or a geography (such as eu).
          When enforced, model calls, BYOK endpoints and exports outside it are refused and counted.
        </p>
      </div>

      {posture.error ? (
        <p className="text-red-400">
          Could not load the residency settings ({String(posture.error.message)}).
        </p>
      ) : !current ? null : (
        <>
          <p className="text-gray-300">
            {current.enforced ? `Enforced: data stays in ${current.dataRegion}` : "Not enforced"}
          </p>
          <div className="flex flex-wrap items-end gap-2">
            <label className="space-y-1">
              <span className="text-gray-400">Region or geography</span>
              <input
                className="w-48 rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-gray-100"
                placeholder="eu"
                value={shownRegion}
                onChange={(e) => setRegion(e.target.value)}
              />
            </label>
            <button
              type="button"
              onClick={() => void save(true)}
              className="rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white"
            >
              Enforce
            </button>
            <button
              type="button"
              onClick={() => void save(false)}
              className="rounded-lg bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-200"
            >
              Save without enforcing
            </button>
          </div>
          <table className="w-full text-left">
            <thead className="text-gray-500">
              <tr>
                <th className="py-1 font-medium">Destination</th>
                <th className="py-1 font-medium">Region</th>
                <th className="py-1 font-medium">Against this tenant</th>
              </tr>
            </thead>
            <tbody>
              {current.destinations.map((d) => (
                <tr key={d.destination} className="border-t border-gray-800">
                  <td className="py-1 text-gray-200">{d.destination}</td>
                  <td className="py-1 text-gray-400">{d.region ?? "region unknown"}</td>
                  <td className={d.inRegion ? "py-1 text-emerald-300" : "py-1 text-amber-300"}>
                    {d.inRegion
                      ? "in region"
                      : current.dataRegion
                        ? "outside or unknown"
                        : "no region set"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {message && <p className="text-gray-300">{message}</p>}

      {violations.error ? (
        <p className="text-red-400">
          Could not load the refusals ({String(violations.error.message)}).
        </p>
      ) : violations.data && items.length === 0 ? (
        <p className="text-gray-500">Nothing has been refused.</p>
      ) : items.length > 0 ? (
        <ul className="divide-y divide-gray-800">
          {items.map((v) => (
            <li key={v.id} className="py-2 flex flex-wrap gap-3">
              <span className="text-amber-300">{v.operation}</span>
              <span className="text-gray-400">
                to {v.actualRegion}, region {v.expectedRegion}
              </span>
              <span className="text-gray-500">{new Date(v.at).toLocaleString()}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
