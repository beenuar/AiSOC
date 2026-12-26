"use client";

/**
 * Agent-to-Agent, both ways.
 *
 * Inbound: where other agents find AiSOC (its Agent Card) and what they can
 * ask it for. Outbound: the outside agents this tenant has registered, the
 * form to register one from its card URL, and the work handed to them with
 * its state, which an analyst can refresh.
 *
 * A failed read says it failed; an empty registry says nothing is registered.
 * The token field is write-only: the API reports `hasToken`, never the value.
 */

import { useState, useSyncExternalStore } from "react";
import useSWR, { mutate } from "swr";
import { apiFetch, apiHeaders } from "@/lib/api";

export const REMOTE_AGENTS_URL = "/api/v1/a2a/remote-agents";
export const DELEGATIONS_URL = "/api/v1/a2a/delegations";

interface RemoteAgent {
  id: string;
  name: string;
  cardUrl: string;
  endpointUrl: string;
  protocolVersion: string;
  hasToken: boolean;
  skills: { id: string; name: string; description: string }[];
  createdAt: string;
}

interface Delegation {
  id: string;
  remoteAgentId: string;
  caseId: string | null;
  requestText: string;
  remoteTaskId: string | null;
  contextId: string | null;
  state: string;
  responseText: string;
  error: string | null;
  createdAt: string;
  updatedAt: string;
}

async function getJson<T>(url: string): Promise<T> {
  const res = await apiFetch(url, { baseUrl: "", headers: apiHeaders() });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return (await res.json()) as T;
}

async function errorText(res: Response): Promise<string> {
  try {
    const body = await res.json();
    if (typeof body?.detail === "string") return body.detail;
  } catch {
    // fall through
  }
  return `${res.status} ${res.statusText}`;
}

const STATE_LABEL: Record<string, string> = {
  TASK_STATE_SUBMITTED: "submitted",
  TASK_STATE_WORKING: "working",
  TASK_STATE_COMPLETED: "completed",
  TASK_STATE_FAILED: "failed",
  TASK_STATE_CANCELED: "canceled",
  TASK_STATE_REJECTED: "rejected",
  TASK_STATE_INPUT_REQUIRED: "needs input",
  TASK_STATE_AUTH_REQUIRED: "needs authentication",
};

export default function A2aView() {
  const agents = useSWR<RemoteAgent[]>(REMOTE_AGENTS_URL, getJson);
  const delegations = useSWR<Delegation[]>(DELEGATIONS_URL, getJson);
  const [cardUrl, setCardUrl] = useState("");
  const [token, setToken] = useState("");
  const [registerError, setRegisterError] = useState<string | null>(null);
  const [target, setTarget] = useState("");
  const [message, setMessage] = useState("");
  const [caseId, setCaseId] = useState("");
  const [sendError, setSendError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // The server has no window; an empty server snapshot keeps hydration
  // consistent and the client fills the origin in.
  const origin = useSyncExternalStore(
    () => () => {},
    () => window.location.origin,
    () => "",
  );
  const names = new Map((agents.data ?? []).map((a) => [a.id, a.name]));

  async function register() {
    setRegisterError(null);
    setBusy(true);
    try {
      const res = await apiFetch(REMOTE_AGENTS_URL, {
        baseUrl: "",
        method: "POST",
        headers: { ...apiHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ cardUrl: cardUrl.trim(), token: token || null }),
      });
      if (!res.ok) {
        setRegisterError(await errorText(res));
        return;
      }
      setCardUrl("");
      setToken("");
      void mutate(REMOTE_AGENTS_URL);
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string) {
    const res = await apiFetch(`${REMOTE_AGENTS_URL}/${id}`, { baseUrl: "", method: "DELETE", headers: apiHeaders() });
    if (!res.ok) setRegisterError(await errorText(res));
    void mutate(REMOTE_AGENTS_URL);
    void mutate(DELEGATIONS_URL);
  }

  async function send() {
    setSendError(null);
    setBusy(true);
    try {
      const res = await apiFetch(`${REMOTE_AGENTS_URL}/${target}/delegations`, {
        baseUrl: "",
        method: "POST",
        headers: { ...apiHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ text: message, caseId: caseId.trim() || null }),
      });
      if (!res.ok) {
        setSendError(await errorText(res));
        return;
      }
      setMessage("");
      void mutate(DELEGATIONS_URL);
    } finally {
      setBusy(false);
    }
  }

  async function refresh(id: string) {
    const res = await apiFetch(`${DELEGATIONS_URL}/${id}/refresh`, { baseUrl: "", method: "POST", headers: apiHeaders() });
    if (!res.ok) setSendError(await errorText(res));
    void mutate(DELEGATIONS_URL);
  }

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-8">
      <div>
        <h1 className="text-2xl font-bold text-gray-100">Agent-to-Agent</h1>
        <p className="text-sm text-gray-500 mt-1">
          Other agents can ask AiSOC to investigate a case or report a triage verdict over A2A, and AiSOC can hand work
          to outside agents on behalf of a case.
        </p>
      </div>

      <section aria-labelledby="a2a-inbound" className="border border-gray-700 rounded-lg p-4 bg-gray-900/60 text-sm">
        <h2 id="a2a-inbound" className="text-lg font-semibold text-gray-100 mb-2">
          AiSOC as an agent
        </h2>
        <p className="text-gray-400">
          Agent Card: <code className="text-gray-200">{origin}/.well-known/agent-card.json</code>
        </p>
        <p className="text-gray-400 mt-1">
          Skills: <span className="text-gray-200">investigate-case</span> (needs cases:write) and{" "}
          <span className="text-gray-200">alert-verdict</span> (needs alerts:read). Callers authenticate with an AiSOC API
          key; scope the key to what the calling agent should be able to do.
        </p>
      </section>

      <section aria-labelledby="a2a-remote">
        <h2 id="a2a-remote" className="text-lg font-semibold text-gray-100 mb-2">
          Outside agents
        </h2>
        {agents.isLoading ? (
          <p className="text-sm text-gray-500">Loading…</p>
        ) : agents.error ? (
          <p className="text-sm text-red-400">Could not load the registered agents ({String(agents.error.message)}).</p>
        ) : !agents.data || agents.data.length === 0 ? (
          <p className="text-sm text-gray-400">No outside agent is registered.</p>
        ) : (
          <ul className="space-y-2">
            {agents.data.map((a) => (
              <li key={a.id} className="border border-gray-700 rounded-lg p-3 bg-gray-900/60 text-sm">
                <div className="flex items-center gap-3">
                  <span className="text-gray-100 font-medium">{a.name}</span>
                  <span className="text-gray-500">A2A {a.protocolVersion}</span>
                  <span className="text-gray-500">{a.hasToken ? "token stored" : "no token"}</span>
                  <button
                    onClick={() => void remove(a.id)}
                    className="ml-auto px-2 py-1 text-xs bg-red-800 text-white rounded hover:bg-red-700"
                  >
                    Remove
                  </button>
                </div>
                <p className="text-gray-500 mt-1 break-all">{a.cardUrl}</p>
                {a.skills.length > 0 && (
                  <p className="text-gray-400 mt-1">Skills: {a.skills.map((s) => s.name || s.id).join(", ")}</p>
                )}
              </li>
            ))}
          </ul>
        )}
        <div className="mt-3 flex flex-wrap gap-2 items-end text-sm">
          <label className="flex-1 min-w-[16rem] text-gray-300">
            Agent Card URL
            <input
              value={cardUrl}
              onChange={(e) => setCardUrl(e.target.value)}
              placeholder="https://agent.example.com/.well-known/agent-card.json"
              className="mt-1 w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-1.5"
            />
          </label>
          <label className="min-w-[12rem] text-gray-300">
            Bearer token (optional)
            <input
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              className="mt-1 w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-1.5"
            />
          </label>
          <button
            onClick={() => void register()}
            disabled={busy || !cardUrl.trim()}
            className="px-3 py-1.5 bg-blue-700 text-white rounded hover:bg-blue-600 disabled:opacity-50"
          >
            Register
          </button>
        </div>
        {registerError && <p className="text-sm text-red-400 mt-2">{registerError}</p>}
      </section>

      <section aria-labelledby="a2a-delegations">
        <h2 id="a2a-delegations" className="text-lg font-semibold text-gray-100 mb-2">
          Delegated work
        </h2>
        {(agents.data ?? []).length > 0 && (
          <div className="border border-gray-700 rounded-lg p-3 bg-gray-900/60 space-y-2 text-sm mb-3">
            <div className="flex flex-wrap gap-2">
              <label className="text-gray-300">
                Agent
                <select
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  className="ml-2 border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-2 py-1"
                >
                  <option value="">Choose…</option>
                  {(agents.data ?? []).map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-gray-300">
                Case ID (optional)
                <input
                  value={caseId}
                  onChange={(e) => setCaseId(e.target.value)}
                  className="ml-2 border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-2 py-1 w-80"
                />
              </label>
            </div>
            <label className="block text-gray-300">
              Message
              <textarea
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                rows={3}
                className="mt-1 w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-1.5"
              />
            </label>
            <button
              onClick={() => void send()}
              disabled={busy || !target || !message.trim()}
              className="px-3 py-1.5 bg-blue-700 text-white rounded hover:bg-blue-600 disabled:opacity-50"
            >
              Send
            </button>
            {sendError && <p className="text-red-400">{sendError}</p>}
          </div>
        )}
        {delegations.error ? (
          <p className="text-sm text-red-400">Could not load delegated work ({String(delegations.error.message)}).</p>
        ) : !delegations.data || delegations.data.length === 0 ? (
          <p className="text-sm text-gray-400">Nothing has been delegated.</p>
        ) : (
          <ul className="space-y-2">
            {delegations.data.map((d) => (
              <li key={d.id} className="border border-gray-700 rounded-lg p-3 bg-gray-900/60 text-sm">
                <div className="flex items-center gap-3">
                  <span className="text-gray-100">{names.get(d.remoteAgentId) ?? "Removed agent"}</span>
                  <span className={d.state === "TASK_STATE_FAILED" ? "text-red-300" : "text-gray-400"}>
                    {STATE_LABEL[d.state] ?? d.state}
                  </span>
                  {d.caseId && <span className="text-gray-500">case {d.caseId}</span>}
                  {d.remoteTaskId && (
                    <button
                      onClick={() => void refresh(d.id)}
                      className="ml-auto px-2 py-1 text-xs bg-gray-700 text-gray-200 rounded hover:bg-gray-600"
                    >
                      Refresh
                    </button>
                  )}
                </div>
                <p className="text-gray-400 mt-1">Asked: {d.requestText}</p>
                {d.responseText && <p className="text-gray-200 mt-1 whitespace-pre-wrap">{d.responseText}</p>}
                {d.error && <p className="text-red-400 mt-1">{d.error}</p>}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
