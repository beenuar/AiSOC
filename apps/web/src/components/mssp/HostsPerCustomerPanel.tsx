"use client";

import useSWR from "swr";
import { msspApi, type PortfolioHosts } from "@/lib/api";
import { useLocale } from "@/components/i18n/LocaleProvider";

/** Hosts that sent telemetry, per customer. The same machine name in two customers is two machines. */
export function HostsPerCustomerPanel() {
  const { t } = useLocale();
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
      aria-label={t("msspHosts.title")}
    >
      <div className="px-5 py-4 border-b border-gray-800/60">
        <h2 className="text-lg font-semibold text-white">{t("msspHosts.title")}</h2>
      </div>
      {error || (data && !Array.isArray(data.tenants)) ? (
        <p className="px-5 py-6 text-sm text-gray-400">
          {t("msspHosts.loadFailed")}
        </p>
      ) : !data ? (
        <p className="px-5 py-6 text-sm text-gray-500" role="status">
          {t("common.loading")}
        </p>
      ) : (
        <table className="w-full text-sm">
          <thead className="text-left text-xs text-gray-500">
            <tr>
              <th className="px-5 py-2">{t("msspHosts.customer")}</th>
              <th>{t("msspHosts.hosts24h")}</th>
              <th>{t("msspHosts.collectors")}</th>
              <th>{t("msspHosts.expected")}</th>
              <th>{t("msspHosts.stale")}</th>
              <th>{t("msspHosts.silent")}</th>
            </tr>
          </thead>
          <tbody>
            {data.tenants.map((row) => (
              <tr key={row.tenant_id} className="border-t border-gray-800/40 text-gray-200">
                <td className="px-5 py-2">{row.tenant_name}</td>
                <td className={row.hosts === 0 ? "text-amber-300" : undefined}>
                  {row.events === 0 ? t("msspHosts.noTelemetry") : row.hosts}
                </td>
                <td>{row.collectors}</td>
                <td>{row.expected}</td>
                <td className={row.stale ? "text-amber-300" : undefined}>{row.stale}</td>
                <td className={row.silent ? "text-red-300" : undefined}>{row.silent}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
