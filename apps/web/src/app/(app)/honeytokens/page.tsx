"use client";

import { useState } from "react";
import useSWR, { mutate } from "swr";
import { useTenantId } from "@/components/layout/TenantProvider";
import { apiFetch, apiHeaders } from '@/lib/api';
import { AgentDecoys } from '@/components/honeytokens/AgentDecoys';

// Same-origin by default — Next.js rewrites proxy `/api/v1/honeytokens/*`
// to the honeytokens service. Override with `NEXT_PUBLIC_HONEYTOKENS_URL`
// to debug against a different origin.
const API = ''  // Same origin, through the rewrite in next.config.js. This read a
        // NEXT_PUBLIC_* base, which Next inlines at build time, so a
        // published image could not be pointed anywhere by configuration;

// The tenant used to come from `NEXT_PUBLIC_TENANT_ID`, defaulting to the
// literal `00000000-0000-0000-0000-000000000001`. A `NEXT_PUBLIC_*` value is
// inlined at build time, so on a multi-tenant deployment it is one constant
// for every operator of every tenant: the list showed another tenant's
// honeytokens, and "Create Honeytoken" planted the decoy in that tenant. The
// active tenant now comes from `TenantProvider`, the same source the rest of
// the console's `X-Tenant-Id` header uses.

const fetcher = (url: string) =>
  apiFetch(url, { baseUrl: '', headers: apiHeaders() }).then((r) => {
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.json();
  });

type TokenStatus = "active" | "triggered" | "expired" | "revoked";

interface HoneytokenRecord {
  id: string;
  name: string;
  description: string | null;
  token_type: string;
  token_value: string;
  metadata: Record<string, unknown>;
  status: TokenStatus;
  expires_at: string | null;
  created_at: string;
  created_by: string | null;
}

interface Trigger {
  id: string;
  source_ip: string | null;
  user_agent: string | null;
  threat_score: number | null;
  alert_sent: boolean;
  triggered_at: string;
}

const TOKEN_TYPES = [
  "aws_key",
  "url",
  "file",
  "db_credential",
  "email",
  "dns",
  "api_key",
  "custom",
];

const STATUS_COLORS: Record<TokenStatus, string> = {
  active: "bg-green-900/40 text-green-300",
  triggered: "bg-red-900/40 text-red-300",
  expired: "bg-gray-800 text-gray-400",
  revoked: "bg-yellow-900/40 text-yellow-300",
};

function TokenRow({
  token,
  onRevoke,
  onDelete,
  onSelect,
}: {
  token: HoneytokenRecord;
  onRevoke: (id: string) => void;
  onDelete: (id: string) => void;
  onSelect: (id: string) => void;
}) {
  return (
    <tr className="hover:bg-gray-800/50 cursor-pointer" onClick={() => onSelect(token.id)}>
      <td className="px-4 py-3 text-sm font-medium text-gray-100 max-w-xs truncate">
        {token.name}
      </td>
      <td className="px-4 py-3 text-sm text-gray-400">{token.token_type}</td>
      <td className="px-4 py-3">
        <span
          className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium ${STATUS_COLORS[token.status]}`}
        >
          {token.status}
        </span>
      </td>
      <td className="px-4 py-3 text-sm text-gray-500" suppressHydrationWarning>
        {token.expires_at ? new Date(token.expires_at).toLocaleDateString() : "—"}
      </td>
      <td className="px-4 py-3 text-sm text-gray-500" suppressHydrationWarning>
        {new Date(token.created_at).toLocaleDateString()}
      </td>
      <td className="px-4 py-3 text-sm" onClick={(e) => e.stopPropagation()}>
        <div className="flex gap-2">
          {token.status === "active" && (
            <button
              onClick={() => onRevoke(token.id)}
              className="text-yellow-400 hover:text-yellow-300 text-xs"
            >
              Revoke
            </button>
          )}
          <button
            onClick={() => onDelete(token.id)}
            className="text-red-400 hover:text-red-300 text-xs"
          >
            Delete
          </button>
        </div>
      </td>
    </tr>
  );
}

function CreateTokenModal({
  tenantId,
  onClose,
  onCreate,
}: {
  tenantId: string;
  onClose: () => void;
  onCreate: () => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [tokenType, setTokenType] = useState("aws_key");
  const [ttlDays, setTtlDays] = useState(365);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch(`${API}/api/v1/honeytokens`, {
        baseUrl: '',
        method: "POST",
        headers: apiHeaders(),
        body: JSON.stringify({
          tenant_id: tenantId,
          name,
          description: description || null,
          token_type: tokenType,
          ttl_days: ttlDays,
        }),
      });
      if (!res.ok) throw new Error(await res.text());
      onCreate();
      onClose();
    } catch (e: unknown) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
      <div className="bg-gray-900 rounded-lg shadow-xl border border-gray-700 w-full max-w-md p-6">
        <h2 className="text-lg font-semibold text-gray-100 mb-4">Create Honeytoken</h2>
        <div className="space-y-4">
          <div>
            <label className="block text-sm font-medium text-gray-400 mb-1">Name *</label>
            <input
              className="w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-2 text-sm focus:ring-2 focus:ring-blue-500 outline-none"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. AWS Prod Key – Finance"
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-400 mb-1">Description</label>
            <textarea
              className="w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-2 text-sm focus:ring-2 focus:ring-blue-500 outline-none"
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-400 mb-1">Token Type *</label>
            <select
              className="w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-2 text-sm focus:ring-2 focus:ring-blue-500 outline-none"
              value={tokenType}
              onChange={(e) => setTokenType(e.target.value)}
            >
              {TOKEN_TYPES.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-400 mb-1">
              TTL (days)
            </label>
            <input
              type="number"
              className="w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-2 text-sm focus:ring-2 focus:ring-blue-500 outline-none"
              value={ttlDays}
              onChange={(e) => setTtlDays(Number(e.target.value))}
              min={1}
            />
          </div>
          {error && <p className="text-sm text-red-400">{error}</p>}
        </div>
        <div className="flex justify-end gap-3 mt-6">
          <button onClick={onClose} className="px-4 py-2 text-sm text-gray-400 hover:text-gray-200">
            Cancel
          </button>
          <button
            onClick={submit}
            disabled={loading || !name}
            className="px-4 py-2 text-sm bg-blue-600 text-white rounded-md hover:bg-blue-700 disabled:opacity-50"
          >
            {loading ? "Creating…" : "Create"}
          </button>
        </div>
      </div>
    </div>
  );
}

function TriggersPanel({ tokenId, onClose }: { tokenId: string; onClose: () => void }) {
  const { data: triggers, error, isLoading } = useSWR<Trigger[]>(
    `${API}/api/v1/honeytokens/${tokenId}/triggers`,
    fetcher,
    { refreshInterval: 10_000 }
  );

  return (
    <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
      <div className="bg-gray-900 rounded-lg shadow-xl border border-gray-700 w-full max-w-2xl p-6 max-h-[80vh] flex flex-col">
        <div className="flex justify-between items-center mb-4">
          <h2 className="text-lg font-semibold text-gray-100">Trigger History</h2>
          <button onClick={onClose} className="text-gray-500 hover:text-gray-300 text-lg">
            ✕
          </button>
        </div>
        {isLoading ? (
          <p className="text-sm text-gray-500">Loading…</p>
        ) : error ? (
          // "token has not been accessed" is a claim about attacker
          // behaviour. A failed request is not evidence for it, and on a
          // deception surface the wrong direction to guess in.
          <p className="text-sm text-red-400">Could not load trigger history. Whether this token was accessed is unknown.</p>
        ) : !triggers?.length ? (
          <p className="text-sm text-gray-500">No triggers yet — token has not been accessed.</p>
        ) : (
          <div className="overflow-y-auto flex-1">
            <table className="w-full text-sm">
              <thead className="bg-gray-800 sticky top-0">
                <tr>
                  <th className="px-3 py-2 text-left font-medium text-gray-400">Triggered</th>
                  <th className="px-3 py-2 text-left font-medium text-gray-400">Source IP</th>
                  <th className="px-3 py-2 text-left font-medium text-gray-400">Threat Score</th>
                  <th className="px-3 py-2 text-left font-medium text-gray-400">Alert Sent</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800">
                {triggers.map((t) => (
                  <tr key={t.id} className="hover:bg-gray-800/50">
                    <td className="px-3 py-2 text-gray-300" suppressHydrationWarning>
                      {new Date(t.triggered_at).toLocaleString()}
                    </td>
                    <td className="px-3 py-2 text-gray-400">{t.source_ip ?? "—"}</td>
                    <td className="px-3 py-2">
                      {t.threat_score != null ? (
                        <span
                          className={`font-medium ${t.threat_score > 70 ? "text-red-400" : "text-yellow-400"}`}
                        >
                          {t.threat_score.toFixed(0)}
                        </span>
                      ) : (
                        <span className="text-gray-500">—</span>
                      )}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium ${t.alert_sent ? "bg-green-900/40 text-green-300" : "bg-gray-800 text-gray-400"}`}
                      >
                        {t.alert_sent ? "Yes" : "No"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default function HoneytokensPage() {
  const tenantId = useTenantId();
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [typeFilter, setTypeFilter] = useState<string>("");
  const [showCreate, setShowCreate] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  // `null` until the tenant resolves, which suspends the fetch rather than
  // issuing it against a placeholder UUID.
  const listKey = tenantId
    ? `${API}/api/v1/honeytokens?tenant_id=${tenantId}${statusFilter ? `&status=${statusFilter}` : ""}${typeFilter ? `&token_type=${typeFilter}` : ""}`
    : null;

  const { data: rawTokens, error: listError, isLoading } = useSWR<HoneytokenRecord[]>(listKey, fetcher, {
    refreshInterval: 15_000,
  });
  const tokens = Array.isArray(rawTokens) ? rawTokens : undefined;
  // The stat cards sit outside the loading guard that wraps the table, so
  // `?? 0` rendered a confident "Triggered 0" beside a table still saying
  // "Loading tokens…", and kept it there when the read failed.
  const countsUnknown = tokens === undefined;

  const refresh = () => {
    if (listKey) void mutate(listKey);
  };

  const revoke = async (id: string) => {
    await apiFetch(`${API}/api/v1/honeytokens/${id}/revoke`, { baseUrl: "", method: "PATCH", headers: apiHeaders() });
    refresh();
  };

  const remove = async (id: string) => {
    if (!confirm("Delete this honeytoken?")) return;
    await apiFetch(`${API}/api/v1/honeytokens/${id}`, { baseUrl: "", method: "DELETE", headers: apiHeaders() });
    refresh();
  };

  const counts: Record<string, number | null> = countsUnknown
    ? { total: null, active: null, triggered: null, revoked: null }
    : {
        total: tokens.length,
        active: tokens.filter((t) => t.status === "active").length,
        triggered: tokens.filter((t) => t.status === "triggered").length,
        revoked: tokens.filter((t) => t.status === "revoked").length,
      };

  return (
    <div className="p-6 max-w-6xl mx-auto">
      {/* Header */}
      <div className="flex items-center justify-between mb-6">
        <div>
          <h1 className="text-2xl font-bold text-gray-100">Honeytokens</h1>
          <p className="text-sm text-gray-500 mt-1">
            Deploy deception tokens and get alerted on first access.
          </p>
        </div>
        <button
          onClick={() => setShowCreate(true)}
          disabled={!tenantId}
          title={tenantId ? undefined : 'Waiting for the active tenant to resolve'}
          className="px-4 py-2 bg-blue-600 text-white text-sm font-medium rounded-lg hover:bg-blue-700 disabled:opacity-50"
        >
          + New Token
        </button>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-4 gap-4 mb-6">
        {[
          { label: "Total", value: counts.total, color: "text-gray-100" },
          { label: "Active", value: counts.active, color: "text-green-400" },
          { label: "Triggered", value: counts.triggered, color: "text-red-400" },
          { label: "Revoked", value: counts.revoked, color: "text-yellow-400" },
        ].map((s) => (
          <div key={s.label} className="bg-gray-900/60 border border-gray-700 rounded-lg p-4">
            <p className="text-xs text-gray-500 uppercase tracking-wide">{s.label}</p>
            <p className={`text-2xl font-bold mt-1 ${s.value === null ? 'text-gray-600' : s.color}`}>
              {s.value === null ? '—' : s.value}
            </p>
            {s.value === null && <p className="text-[11px] text-gray-500 mt-0.5">not measured</p>}
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="flex gap-3 mb-4">
        <select
          className="border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-1.5 text-sm focus:ring-2 focus:ring-blue-500 outline-none"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="">All statuses</option>
          <option value="active">Active</option>
          <option value="triggered">Triggered</option>
          <option value="expired">Expired</option>
          <option value="revoked">Revoked</option>
        </select>
        <select
          className="border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-1.5 text-sm focus:ring-2 focus:ring-blue-500 outline-none"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
        >
          <option value="">All types</option>
          {TOKEN_TYPES.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
      </div>

      {/* Table */}
      <div className="bg-gray-900/60 border border-gray-700 rounded-lg overflow-hidden">
        {!tenantId ? (
          <div className="p-8 text-center text-sm text-gray-500">Resolving the active tenant…</div>
        ) : isLoading ? (
          <div className="p-8 text-center text-sm text-gray-500">Loading tokens…</div>
        ) : listError ? (
          <div className="p-8 text-center text-sm text-red-400">
            Could not load honeytokens. This is not a report that none exist.
          </div>
        ) : !tokens?.length ? (
          <div className="p-8 text-center text-sm text-gray-500">
            No honeytokens found. Create your first one.
          </div>
        ) : (
          <table className="w-full text-sm">
            <thead className="bg-gray-800 border-b border-gray-700">
              <tr>
                <th className="px-4 py-3 text-left font-medium text-gray-400">Name</th>
                <th className="px-4 py-3 text-left font-medium text-gray-400">Type</th>
                <th className="px-4 py-3 text-left font-medium text-gray-400">Status</th>
                <th className="px-4 py-3 text-left font-medium text-gray-400">Expires</th>
                <th className="px-4 py-3 text-left font-medium text-gray-400">Created</th>
                <th className="px-4 py-3 text-left font-medium text-gray-400">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800">
              {tokens.map((token) => (
                <TokenRow
                  key={token.id}
                  token={token}
                  onRevoke={revoke}
                  onDelete={remove}
                  onSelect={(id) => setSelectedId(id)}
                />
              ))}
            </tbody>
          </table>
        )}
      </div>

      {tenantId ? <AgentDecoys tenantId={tenantId} onShowTouches={(id) => setSelectedId(id)} /> : null}

      {/* Modals */}
      {showCreate && tenantId && (
        <CreateTokenModal
          tenantId={tenantId}
          onClose={() => setShowCreate(false)}
          onCreate={refresh}
        />
      )}
      {selectedId && (
        <TriggersPanel tokenId={selectedId} onClose={() => setSelectedId(null)} />
      )}
    </div>
  );
}
