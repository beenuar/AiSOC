"use client";

/**
 * The MCP gateway's per-agent tool allow-lists.
 *
 * `aisoc-mcp-gateway` (in the AI SDK) runs between an agent and one MCP
 * server. It reads the agent's policy from here, hides and refuses tools the
 * policy does not allow, blocks instruction-shaped text when told to, and
 * reports every call. An agent with no policy gets no tools, which this panel
 * says rather than showing an empty list as permissive.
 *
 * Allowed tools are edited as one line per server: `server: tool, tool` or
 * `server: *`. Every save and delete is a real API call, audited server-side.
 */

import { useState } from "react";
import useSWR, { mutate } from "swr";
import { apiFetch, apiHeaders } from "@/lib/api";

export const GATEWAY_POLICIES_URL = "/api/v1/ai-security/mcp-gateway/policies";

export interface GatewayPolicy {
  agentId: string;
  mode: "enforce" | "monitor";
  allowedTools: Record<string, string[]>;
  blockInjection: boolean;
  updatedAt: string;
}

async function getJson<T>(url: string): Promise<T> {
  const res = await apiFetch(url, { baseUrl: "", headers: apiHeaders() });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return (await res.json()) as T;
}

export function toLines(tools: Record<string, string[]>): string {
  return Object.entries(tools)
    .map(([server, names]) => `${server}: ${names.join(", ")}`)
    .join("\n");
}

export function fromLines(text: string): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    const at = line.indexOf(":");
    if (at <= 0) throw new Error(`"${line}" needs the form server: tool, tool`);
    const server = line.slice(0, at).trim();
    out[server] = line
      .slice(at + 1)
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
  }
  return out;
}

async function errorText(res: Response): Promise<string> {
  try {
    const body = await res.json();
    const detail = body?.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) return detail.map((d: { msg?: string }) => d.msg ?? String(d)).join("; ");
  } catch {
    // fall through to the status line
  }
  return `${res.status} ${res.statusText}`;
}

export function McpGatewayPoliciesPanel() {
  const { data, error, isLoading } = useSWR<{ items: GatewayPolicy[] }>(GATEWAY_POLICIES_URL, getJson);
  const [agentId, setAgentId] = useState("");
  const [mode, setMode] = useState<"enforce" | "monitor">("enforce");
  const [lines, setLines] = useState("");
  const [blockInjection, setBlockInjection] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  function edit(p: GatewayPolicy) {
    setAgentId(p.agentId);
    setMode(p.mode);
    setLines(toLines(p.allowedTools));
    setBlockInjection(p.blockInjection);
    setSaveError(null);
  }

  async function save() {
    setSaveError(null);
    let allowedTools: Record<string, string[]>;
    try {
      allowedTools = fromLines(lines);
    } catch (e) {
      setSaveError((e as Error).message);
      return;
    }
    setSaving(true);
    try {
      const res = await apiFetch(`${GATEWAY_POLICIES_URL}/${encodeURIComponent(agentId.trim())}`, {
        baseUrl: "",
        method: "PUT",
        headers: { ...apiHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ mode, allowedTools, blockInjection }),
      });
      if (!res.ok) {
        setSaveError(await errorText(res));
        return;
      }
      void mutate(GATEWAY_POLICIES_URL);
    } finally {
      setSaving(false);
    }
  }

  async function remove(id: string) {
    const res = await apiFetch(`${GATEWAY_POLICIES_URL}/${encodeURIComponent(id)}`, {
      baseUrl: "",
      method: "DELETE",
      headers: apiHeaders(),
    });
    if (!res.ok) setSaveError(await errorText(res));
    void mutate(GATEWAY_POLICIES_URL);
  }

  return (
    <section className="p-6 max-w-7xl mx-auto" aria-labelledby="mcp-gateway-heading">
      <h2 id="mcp-gateway-heading" className="text-lg font-semibold text-gray-100">
        MCP gateway allow-lists
      </h2>
      <p className="text-sm text-gray-500 mt-1 mb-4">
        Run <code className="text-gray-300">aisoc-mcp-gateway</code> in place of an agent&apos;s MCP server command and it
        allows only the tools listed here, blocks instruction-shaped text when told to, and reports every call. An agent
        with no policy gets no tools.
      </p>

      {isLoading ? (
        <p className="text-sm text-gray-500">Loading…</p>
      ) : error ? (
        <p className="text-sm text-red-400">Could not load the gateway policies ({String(error.message ?? error)}).</p>
      ) : !data || data.items.length === 0 ? (
        <p className="text-sm text-gray-400">No agent has a policy, so the gateway allows no agent any tool.</p>
      ) : (
        <ul className="space-y-2 mb-4">
          {data.items.map((p) => (
            <li key={p.agentId} className="border border-gray-700 rounded-lg p-3 bg-gray-900/60 text-sm">
              <div className="flex items-center gap-3">
                <span className="text-gray-100 font-medium">{p.agentId}</span>
                <span className={p.mode === "enforce" ? "text-green-300" : "text-amber-300"}>{p.mode}</span>
                <span className="text-gray-500">{p.blockInjection ? "blocks injection" : "reports injection only"}</span>
                <span className="ml-auto flex gap-2">
                  <button onClick={() => edit(p)} className="px-2 py-1 text-xs bg-gray-700 text-gray-200 rounded hover:bg-gray-600">
                    Edit
                  </button>
                  <button
                    onClick={() => void remove(p.agentId)}
                    className="px-2 py-1 text-xs bg-red-800 text-white rounded hover:bg-red-700"
                  >
                    Remove
                  </button>
                </span>
              </div>
              <ul className="mt-2 text-gray-400">
                {Object.entries(p.allowedTools).map(([server, tools]) => (
                  <li key={server}>
                    <span className="text-gray-300">{server}</span>: {tools.includes("*") ? "every tool" : tools.join(", ")}
                  </li>
                ))}
                {Object.keys(p.allowedTools).length === 0 && <li>No server: this agent may call nothing.</li>}
              </ul>
            </li>
          ))}
        </ul>
      )}

      <div className="border border-gray-700 rounded-lg p-4 bg-gray-900/60 space-y-3">
        <label className="block text-sm text-gray-300">
          Agent ID
          <input
            value={agentId}
            onChange={(e) => setAgentId(e.target.value)}
            placeholder="support-bot"
            className="mt-1 w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-1.5 text-sm"
          />
        </label>
        <label className="block text-sm text-gray-300">
          Allowed tools, one server per line
          <textarea
            value={lines}
            onChange={(e) => setLines(e.target.value)}
            rows={4}
            placeholder={"github: search_issues, get_issue\nfilesystem: *"}
            className="mt-1 w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-1.5 text-sm font-mono"
          />
        </label>
        <div className="flex flex-wrap gap-4 items-center text-sm text-gray-300">
          <label className="flex items-center gap-2">
            Mode
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as "enforce" | "monitor")}
              className="border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-2 py-1"
            >
              <option value="enforce">enforce</option>
              <option value="monitor">monitor (forward and report)</option>
            </select>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={blockInjection} onChange={(e) => setBlockInjection(e.target.checked)} />
            Block instruction-shaped text in arguments and results
          </label>
          <button
            onClick={() => void save()}
            disabled={saving || !agentId.trim()}
            className="ml-auto px-3 py-1.5 text-sm bg-blue-700 text-white rounded hover:bg-blue-600 disabled:opacity-50"
          >
            {saving ? "Saving…" : "Save policy"}
          </button>
        </div>
        {saveError && <p className="text-sm text-red-400">{saveError}</p>}
      </div>
    </section>
  );
}
