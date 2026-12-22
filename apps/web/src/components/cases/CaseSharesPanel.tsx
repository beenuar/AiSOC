"use client";

/**
 * Share this case with someone outside the tenant: an IR firm, a partner's
 * SOC, a regulator. Each grant names the person, what they see, and when it
 * ends. The link is shown once, right after it is made; AiSOC keeps only a
 * hash of it, so a lost link is revoked and reissued, not recovered.
 */

import { useState } from "react";
import useSWR from "swr";
import { apiFetch, apiHeaders } from "@/lib/api";

interface Share {
  id: string;
  recipientEmail: string;
  recipientOrg: string | null;
  scopes: string[];
  expiresAt: string;
  revokedAt: string | null;
  active: boolean;
  lastUsedAt: string | null;
  useCount: number;
}

const SCOPE_LABELS: Record<string, string> = {
  alerts: "Alerts (title, severity, time, hosts, users, IPs)",
  iocs: "Indicators",
  comments: "Comment thread, including internal comments",
  comment: "Let them add comments",
};

const EXPIRY: { label: string; hours: number }[] = [
  { label: "24 hours", hours: 24 },
  { label: "3 days", hours: 72 },
  { label: "7 days", hours: 168 },
  { label: "30 days", hours: 720 },
];

async function getJson<T>(url: string): Promise<T> {
  const res = await apiFetch(url, { baseUrl: "", headers: apiHeaders() });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return (await res.json()) as T;
}

async function errorText(res: Response): Promise<string> {
  try {
    const body = await res.json();
    if (typeof body?.detail === "string") return body.detail;
    if (Array.isArray(body?.detail)) return body.detail.map((d: { msg?: string }) => d.msg ?? "").join("; ");
  } catch {
    // fall through
  }
  return `${res.status} ${res.statusText}`;
}

export function CaseSharesPanel({ caseId }: { caseId: string }) {
  const key = ["case-shares", caseId] as const;
  const url = `/api/v1/cases/${encodeURIComponent(caseId)}/shares`;
  const { data, error, mutate } = useSWR(key, () => getJson<Share[]>(url));
  const shares = Array.isArray(data) ? data : [];
  const [open, setOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [org, setOrg] = useState("");
  const [scopes, setScopes] = useState<string[]>(["alerts", "iocs"]);
  const [hours, setHours] = useState(72);
  const [link, setLink] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function toggle(scope: string) {
    setScopes((s) => (s.includes(scope) ? s.filter((x) => x !== scope) : [...s, scope]));
  }

  async function create() {
    setProblem(null);
    setLink(null);
    setBusy(true);
    try {
      const res = await apiFetch(url, {
        baseUrl: "",
        method: "POST",
        headers: { ...apiHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ recipientEmail: email.trim(), recipientOrg: org.trim() || null, scopes, expiresInHours: hours }),
      });
      if (!res.ok) {
        setProblem(await errorText(res));
        return;
      }
      const created = (await res.json()) as { url: string };
      setLink(created.url);
      setEmail("");
      setOrg("");
      void mutate();
    } finally {
      setBusy(false);
    }
  }

  async function revoke(id: string) {
    const res = await apiFetch(`${url}/${id}`, { baseUrl: "", method: "DELETE", headers: apiHeaders() });
    if (!res.ok) setProblem(await errorText(res));
    void mutate();
  }

  const active = shares.filter((s) => s.active).length;

  return (
    <section aria-labelledby={`case-shares-${caseId}`} className="rounded-lg border border-gray-700 bg-gray-900/60 p-4 text-sm">
      <div className="flex items-center gap-3">
        <h2 id={`case-shares-${caseId}`} className="font-semibold text-gray-100">
          Outside responders
        </h2>
        <span className="text-gray-500">{error ? "could not load shares" : `${active} active link${active === 1 ? "" : "s"}`}</span>
        <button onClick={() => setOpen((o) => !o)} className="ml-auto px-2 py-1 text-xs bg-gray-700 text-gray-200 rounded hover:bg-gray-600">
          {open ? "Close" : "Share this case"}
        </button>
      </div>

      {open && (
        <div className="mt-3 space-y-3">
          <div className="flex flex-wrap gap-3">
            <label className="text-gray-300">
              Recipient email
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="mt-1 block w-72 border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-2 py-1"
              />
            </label>
            <label className="text-gray-300">
              Organisation (optional)
              <input
                value={org}
                onChange={(e) => setOrg(e.target.value)}
                className="mt-1 block w-56 border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-2 py-1"
              />
            </label>
            <label className="text-gray-300">
              Expires after
              <select
                value={hours}
                onChange={(e) => setHours(Number(e.target.value))}
                className="mt-1 block border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-2 py-1"
              >
                {EXPIRY.map((x) => (
                  <option key={x.hours} value={x.hours}>
                    {x.label}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <fieldset className="space-y-1">
            <legend className="text-gray-300">
              They always see the title, severity, status and description. Also share:
            </legend>
            {Object.entries(SCOPE_LABELS).map(([scope, label]) => (
              <label key={scope} className="flex items-center gap-2 text-gray-400">
                <input type="checkbox" checked={scopes.includes(scope)} onChange={() => toggle(scope)} />
                {label}
              </label>
            ))}
          </fieldset>
          <button
            onClick={() => void create()}
            disabled={busy || !email.trim()}
            className="px-3 py-1.5 bg-blue-700 text-white rounded hover:bg-blue-600 disabled:opacity-50"
          >
            Create link
          </button>
          {link && (
            <div className="rounded border border-amber-700 bg-amber-950/40 p-2">
              <p className="text-amber-200">Copy this link now. It will not be shown again.</p>
              <code className="block break-all text-gray-100 mt-1">{link}</code>
              <button
                onClick={() => void navigator.clipboard?.writeText(link)}
                className="mt-1 px-2 py-1 text-xs bg-gray-700 text-gray-200 rounded hover:bg-gray-600"
              >
                Copy
              </button>
            </div>
          )}
          {problem && <p className="text-red-400">{problem}</p>}

          {shares.length > 0 && (
            <ul className="divide-y divide-gray-800">
              {shares.map((s) => (
                <li key={s.id} className="py-2 flex flex-wrap items-center gap-3">
                  <span className="text-gray-100">{s.recipientEmail}</span>
                  {s.recipientOrg && <span className="text-gray-500">{s.recipientOrg}</span>}
                  <span className={s.active ? "text-green-300" : "text-gray-500"}>
                    {s.revokedAt ? "revoked" : s.active ? `until ${new Date(s.expiresAt).toLocaleString()}` : "expired"}
                  </span>
                  <span className="text-gray-500">{s.scopes.length ? s.scopes.join(", ") : "summary only"}</span>
                  <span className="text-gray-500">
                    used {s.useCount} time{s.useCount === 1 ? "" : "s"}
                  </span>
                  {s.active && (
                    <button
                      onClick={() => void revoke(s.id)}
                      className="ml-auto px-2 py-1 text-xs bg-red-800 text-white rounded hover:bg-red-700"
                    >
                      Revoke
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
