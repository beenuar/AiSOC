"use client";

import useSWR from "swr";
import { msspApi, type PortfolioHosts } from "@/lib/api";

/** Hosts that sent telemetry, per customer. The same machine name in two customers is two machines. */
export function HostsPerCustomerPanel() {
  const { data, error } = useSWR<PortfolioHosts>(
    "mssp-portfolio-hosts",
    () => msspApi.listPortfolioHosts(24),
    {
      refreshInterval: 300_000,
    }
  );
  return (
    <section
      className="rounded-xl border border-gray-800/60 bg-gray-900/40 overflow-hidden"
      aria-label="Hosts sending telemetry per customer"
    >
      <div className="px-5 py-4 border-b border-gray-800/60">
        <h2 className="text-lg font-semibold text-white">Hosts sending telemetry, per customer</h2>
      </div>
      {error ? (
        <p className="px-5 py-6 text-sm text-gray-400">
          Host counts could not be read from the event lake.
        </p>
      ) : !data ? (
        <p className="px-5 py-6 text-sm text-gray-500" role="status">
          Loading…
        </p>
      ) : (
        <table className="w-full text-sm">
          <thead className="text-left text-xs text-gray-500">
            <tr>
              <th className="px-5 py-2">Customer</th>
              <th>Hosts (24 h)</th>
              <th>Collectors</th>
              <th>Expected</th>
              <th>Stale</th>
              <th>Silent</th>
            </tr>
          </thead>
          <tbody>
            {data.tenants.map((t) => (
              <tr key={t.tenant_id} className="border-t border-gray-800/40 text-gray-200">
                <td className="px-5 py-2">{t.tenant_name}</td>
                <td className={t.hosts === 0 ? "text-amber-300" : undefined}>
                  {t.events === 0 ? "no telemetry" : t.hosts}
                </td>
                <td>{t.collectors}</td>
                <td>{t.expected}</td>
                <td className={t.stale ? "text-amber-300" : undefined}>{t.stale}</td>
                <td className={t.silent ? "text-red-300" : undefined}>{t.silent}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
