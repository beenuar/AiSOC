"use client";

/**
 * Rules on disk versus rules the engine runs, per source.
 *
 * "Runs" is the index's executable flag: compiled and, for imported rules,
 * replayed through the connector and the engine and watched to fire. The
 * reasons the rest cannot run are the recorded ones, shown as given.
 */

import useSWR from "swr";
import { apiFetch, apiHeaders } from "@/lib/api";

export const EXECUTABLE_GAP_URL = "/api/v1/marketplace/executable-gap";

interface Source {
  source: string;
  onDisk: number;
  executable: number;
  notExecutable: number;
  reasons: { reason: string; rules: number }[];
}

interface Gap {
  onDisk: number;
  executable: number;
  notExecutable: number;
  sources: Source[];
}

async function getJson<T>(url: string): Promise<T> {
  const res = await apiFetch(url, { baseUrl: "", headers: apiHeaders() });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return (await res.json()) as T;
}

export function ExecutableGapPanel() {
  const { data, error } = useSWR<Gap>(EXECUTABLE_GAP_URL, getJson);
  return (
    <section
      aria-labelledby="executable-gap-heading"
      className="rounded-lg border border-gray-800 bg-gray-900/60 p-4 text-sm space-y-3"
    >
      <div>
        <h2 id="executable-gap-heading" className="text-lg font-semibold text-gray-100">
          Rules the engine runs
        </h2>
        <p className="text-gray-500 mt-1">
          A rule runs once it is compiled and, if imported, replayed through its connector and
          watched to fire. That proves it is reachable, not that it detects an attack.
        </p>
      </div>
      {error ? (
        <p className="text-red-400">Could not load the rule counts ({String(error.message)}).</p>
      ) : !data ? null : (
        <>
          <p className="text-gray-300">
            {data.executable.toLocaleString()} of {data.onDisk.toLocaleString()} rules on disk run;{" "}
            {data.notExecutable.toLocaleString()} do not yet.
          </p>
          <table className="w-full text-left">
            <thead className="text-gray-500">
              <tr>
                <th className="py-1 font-medium">Source</th>
                <th className="py-1 font-medium">Run</th>
                <th className="py-1 font-medium">Not yet</th>
                <th className="py-1 font-medium">Main reason</th>
              </tr>
            </thead>
            <tbody>
              {data.sources.map((s) => (
                <tr key={s.source} className="border-t border-gray-800 align-top">
                  <td className="py-1 text-gray-200">{s.source}</td>
                  <td className="py-1 text-gray-300">
                    {s.executable} / {s.onDisk}
                  </td>
                  <td className="py-1 text-gray-300">{s.notExecutable}</td>
                  <td className="py-1 text-gray-400">
                    {s.reasons[0] ? `${s.reasons[0].reason} (${s.reasons[0].rules})` : "-"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </section>
  );
}
