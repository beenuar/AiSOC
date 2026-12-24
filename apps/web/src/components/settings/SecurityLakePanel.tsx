"use client";

/**
 * Findings delivered into the tenant's Amazon Security Lake.
 *
 * Security Lake gives a custom source an S3 location and, for writers in AWS,
 * a provider role with an external ID. This panel holds those, turns delivery
 * on or off, and lists every object written (with its row count and SHA-256)
 * or the reason a write failed. Keys are write-only: the API says whether
 * keys are stored and never returns them.
 */

import { useState } from "react";
import useSWR, { mutate } from "swr";
import { apiFetch, apiHeaders } from "@/lib/api";

export const SECURITY_LAKE_SETTINGS_URL = "/api/v1/security-lake/settings";
export const SECURITY_LAKE_DELIVERIES_URL = "/api/v1/security-lake/deliveries";

interface LakeSettings {
  configured: boolean;
  enabled: boolean;
  sourceLocation: string;
  region: string;
  accountId: string;
  roleArn: string;
  externalId: string;
  s3Endpoint: string;
  keysStored: boolean;
  lastExportedAt: string | null;
}

interface Delivery {
  id: string;
  status: "delivered" | "failed";
  eventDay: string | null;
  objectKey: string | null;
  rows: number;
  sha256: string | null;
  error: string | null;
  createdAt: string;
}

async function getJson<T>(url: string): Promise<T> {
  const res = await apiFetch(url, { baseUrl: "", headers: apiHeaders() });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return (await res.json()) as T;
}

const input =
  "w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm text-gray-100 placeholder-gray-600 focus:border-blue-500 focus:outline-none";

export function SecurityLakePanel() {
  const settings = useSWR<LakeSettings>(SECURITY_LAKE_SETTINGS_URL, getJson);
  const deliveries = useSWR<{ items: Delivery[] }>(SECURITY_LAKE_DELIVERIES_URL, getJson);
  const [draft, setDraft] = useState<
    Partial<LakeSettings> & { accessKey?: string; secretKey?: string }
  >({});
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const current = settings.data;
  const value = (k: keyof LakeSettings): string => String(draft[k] ?? current?.[k] ?? "");

  async function save(enabled: boolean) {
    setBusy(true);
    setMessage(null);
    const body = {
      enabled,
      sourceLocation: value("sourceLocation"),
      region: value("region"),
      accountId: value("accountId") || "external",
      roleArn: value("roleArn"),
      externalId: value("externalId"),
      s3Endpoint: value("s3Endpoint"),
      accessKey: draft.accessKey ?? "",
      secretKey: draft.secretKey ?? "",
    };
    const res = await apiFetch(SECURITY_LAKE_SETTINGS_URL, {
      baseUrl: "",
      method: "PUT",
      headers: { ...apiHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    setBusy(false);
    if (!res.ok) {
      const detail = await res.json().catch(() => null);
      setMessage(
        res.status === 403
          ? "Changing this needs settings:write."
          : `Not saved: ${typeof detail?.detail === "string" ? detail.detail : res.status}`
      );
      return;
    }
    setDraft({});
    setMessage("Saved.");
    void mutate(SECURITY_LAKE_SETTINGS_URL);
  }

  async function runNow() {
    setBusy(true);
    setMessage(null);
    const res = await apiFetch(`${SECURITY_LAKE_DELIVERIES_URL}/run`, {
      baseUrl: "",
      method: "POST",
      headers: apiHeaders(),
    });
    setBusy(false);
    setMessage(res.ok ? "Delivery ran." : `Delivery did not run (${res.status}).`);
    void mutate(SECURITY_LAKE_DELIVERIES_URL);
    void mutate(SECURITY_LAKE_SETTINGS_URL);
  }

  const items = Array.isArray(deliveries.data?.items) ? deliveries.data.items : [];

  return (
    <section
      aria-labelledby="security-lake-heading"
      className="rounded-lg border border-gray-800 bg-gray-900/60 p-4 text-sm space-y-3"
    >
      <div>
        <h3 id="security-lake-heading" className="text-base font-semibold text-gray-100">
          Amazon Security Lake
        </h3>
        <p className="text-gray-500 mt-1">
          Deliver AiSOC findings to a Security Lake custom source as OCSF 1.3 Detection Findings in
          Parquet. Use the location, provider role and external ID Security Lake gave you when you
          registered the source.
        </p>
      </div>

      {settings.error ? (
        <p className="text-red-400">
          Could not load the Security Lake settings ({String(settings.error.message)}).
        </p>
      ) : !current ? null : (
        <>
          <p className="text-gray-300">
            {current.enabled ? "Delivering" : "Off"}
            {current.lastExportedAt
              ? `, delivered up to ${new Date(current.lastExportedAt).toLocaleString()}`
              : current.enabled
                ? ", nothing delivered yet"
                : ""}
          </p>
          <div className="grid gap-2 md:grid-cols-2">
            <label className="space-y-1">
              <span className="text-gray-400">Source location</span>
              <input
                className={input}
                placeholder="s3://aws-security-data-lake-…/ext/aisoc/"
                value={value("sourceLocation")}
                onChange={(e) => setDraft({ ...draft, sourceLocation: e.target.value })}
              />
            </label>
            <label className="space-y-1">
              <span className="text-gray-400">Region</span>
              <input
                className={input}
                placeholder="us-east-1"
                value={value("region")}
                onChange={(e) => setDraft({ ...draft, region: e.target.value })}
              />
            </label>
            <label className="space-y-1">
              <span className="text-gray-400">Account (partition value)</span>
              <input
                className={input}
                placeholder="external"
                value={value("accountId")}
                onChange={(e) => setDraft({ ...draft, accountId: e.target.value })}
              />
            </label>
            <label className="space-y-1">
              <span className="text-gray-400">Provider role ARN</span>
              <input
                className={input}
                placeholder="arn:aws:iam::…:role/…"
                value={value("roleArn")}
                onChange={(e) => setDraft({ ...draft, roleArn: e.target.value })}
              />
            </label>
            <label className="space-y-1">
              <span className="text-gray-400">External ID</span>
              <input
                className={input}
                value={value("externalId")}
                onChange={(e) => setDraft({ ...draft, externalId: e.target.value })}
              />
            </label>
            <label className="space-y-1">
              <span className="text-gray-400">Access key and secret (only outside AWS)</span>
              <div className="flex gap-2">
                <input
                  className={input}
                  placeholder={current.keysStored ? "stored" : "access key"}
                  value={draft.accessKey ?? ""}
                  onChange={(e) => setDraft({ ...draft, accessKey: e.target.value })}
                />
                <input
                  className={input}
                  type="password"
                  placeholder={current.keysStored ? "stored" : "secret"}
                  value={draft.secretKey ?? ""}
                  onChange={(e) => setDraft({ ...draft, secretKey: e.target.value })}
                />
              </div>
            </label>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void save(true)}
              className="rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
            >
              Save and deliver
            </button>
            {current.enabled && (
              <>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void save(false)}
                  className="rounded-lg bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-200 disabled:opacity-50"
                >
                  Turn off
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void runNow()}
                  className="rounded-lg bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-200 disabled:opacity-50"
                >
                  Deliver now
                </button>
              </>
            )}
          </div>
        </>
      )}
      {message && <p className="text-gray-300">{message}</p>}

      {deliveries.error ? (
        <p className="text-red-400">
          Could not load the delivery log ({String(deliveries.error.message)}).
        </p>
      ) : deliveries.data && items.length === 0 ? (
        <p className="text-gray-500">Nothing has been delivered.</p>
      ) : items.length > 0 ? (
        <ul className="divide-y divide-gray-800">
          {items.map((d) => (
            <li key={d.id} className="py-2 flex flex-wrap gap-3">
              <span className={d.status === "delivered" ? "text-emerald-300" : "text-red-400"}>
                {d.status}
              </span>
              {d.eventDay && <span className="text-gray-400">{d.eventDay}</span>}
              {d.status === "delivered" ? (
                <>
                  <span className="text-gray-300">{d.rows} findings</span>
                  <span className="text-gray-500 break-all">{d.objectKey}</span>
                </>
              ) : (
                <span className="text-gray-400 break-all">{d.error}</span>
              )}
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
