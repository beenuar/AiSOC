"use client";

/**
 * The dated scale report: how far each measured deployment went, the run
 * behind every figure, and what is not measured yet.
 *
 * Every number links back to its run and date. A figure no run took reads
 * "Not measured" with the reason, never zero. Not a service-level objective.
 */

import useSWR from "swr";
import { apiFetch, apiHeaders } from "@/lib/api";

export const SCALE_REPORT_URL = "/api/v1/performance/scale-report";

interface Figure {
  measured: boolean;
  modeled?: boolean;
  value?: number;
  unit?: string;
  run?: string;
  measured_at?: string;
  reason?: string;
  basis?: string;
}

interface Headline {
  label: string;
  highest_ingest_accepted_eps: Figure;
  highest_pipeline_eps: Figure;
  steady_latency_p95_ms: Figure;
}

interface ScaleReport {
  latest_measured_at: string;
  slo_disclaimer: string;
  headlines: Record<string, Headline>;
  cost: Record<string, Figure>;
  reference_hardware: Figure & { profile: { name: string; vcpus: number; memory_gib: number } };
}

async function getJson<T>(url: string): Promise<T> {
  const res = await apiFetch(url, { baseUrl: "", headers: apiHeaders() });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return (await res.json()) as T;
}

function show(figure: Figure, unit: string): string {
  if (figure.value === undefined || (!figure.measured && !figure.modeled)) return "Not measured";
  return `${figure.value.toLocaleString()} ${unit}`;
}

function runName(path?: string): string {
  return path ? (path.split("/").pop() ?? path) : "";
}

export function ScaleReportPanel() {
  const { data, error } = useSWR<ScaleReport>(SCALE_REPORT_URL, getJson);

  return (
    <section
      aria-labelledby="scale-report-heading"
      className="mt-6 rounded-lg border border-gray-800 bg-gray-900/60 p-4 text-sm space-y-3"
    >
      <div>
        <h3 id="scale-report-heading" className="text-base font-semibold text-gray-100">
          Scale report
        </h3>
        <p className="text-gray-500 mt-1">
          Built from the committed performance runs. Each figure names the run it came from. Not a
          service-level objective.
        </p>
      </div>
      {error ? (
        <p className="text-red-400">Could not load the scale report ({String(error.message)}).</p>
      ) : !data ? null : (
        <>
          <p className="text-gray-400">Latest run: {data.latest_measured_at.slice(0, 10)}</p>
          <table className="w-full text-left">
            <thead className="text-gray-500">
              <tr>
                <th className="py-1">Deployment</th>
                <th>Highest ingest</th>
                <th>Highest pipeline</th>
                <th>Steady p95</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(data.headlines).map(([key, h]) => (
                <tr key={key} className="border-t border-gray-800 text-gray-200">
                  <td className="py-1">{h.label}</td>
                  <td title={runName(h.highest_ingest_accepted_eps.run)}>
                    {show(h.highest_ingest_accepted_eps, "events/s")}
                  </td>
                  <td title={runName(h.highest_pipeline_eps.run)}>
                    {show(h.highest_pipeline_eps, "events/s")}
                  </td>
                  <td title={runName(h.steady_latency_p95_ms.run)}>
                    {show(h.steady_latency_p95_ms, "ms")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="space-y-1 text-gray-300">
            <p>
              Storage: {show(data.cost.storage_usd_per_raw_tb, "USD per raw TB")}
              {data.cost.storage_usd_per_raw_tb.modeled && (
                <span className="text-gray-500">
                  {" "}
                  (modeled from reference list prices, not measured)
                </span>
              )}
            </p>
            <p>
              Compute per GB ingested: {show(data.cost.compute_usd_per_gb_ingested, "USD")}
              {data.cost.compute_usd_per_gb_ingested.reason && (
                <span className="text-gray-500">
                  {" "}
                  ({data.cost.compute_usd_per_gb_ingested.reason})
                </span>
              )}
            </p>
            <p>
              Reference hardware ({data.reference_hardware.profile.vcpus} vCPU,{" "}
              {data.reference_hardware.profile.memory_gib} GiB):{" "}
              {data.reference_hardware.measured ? "Measured" : "Not measured"}
              {data.reference_hardware.reason && (
                <span className="text-gray-500"> ({data.reference_hardware.reason})</span>
              )}
            </p>
          </div>
          <p className="text-xs text-gray-500">{data.slo_disclaimer}</p>
        </>
      )}
    </section>
  );
}
