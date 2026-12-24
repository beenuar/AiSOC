"use client";

/**
 * Training mode. Pick a closed incident, work it blind from the alerts the
 * first responder saw, answer four questions, and see your score against what
 * the case recorded, part by part. Parts the case never recorded are shown as
 * not scored rather than counted against you.
 */

import { useState } from "react";
import useSWR, { mutate } from "swr";
import { apiFetch, apiHeaders } from "@/lib/api";

export const SCENARIOS_URL = "/api/v1/training/scenarios";
export const ATTEMPTS_URL = "/api/v1/training/attempts";

interface ScenarioItem {
  caseId: string;
  caseNumber: string | null;
  title: string;
  alertCount: number;
  closedAt: string | null;
  myBestScore: number | null;
}

interface ScenarioAlert {
  title: string;
  description: string;
  severity: string;
  source: string | null;
  eventTime: string | null;
  hosts: string[];
  users: string[];
  ips: string[];
  evidence: string;
}

interface Attempt {
  id: string;
  caseId: string;
  score: number | null;
  submittedAt: string | null;
  scenario?: { caseNumber: string | null; title: string; alerts: ScenarioAlert[] };
  breakdown?: { parts: Record<string, { scored: boolean; earned?: number; weight?: number; reason?: string }>; outOf: number } | null;
  answerKey?: { verdict: string; severity: string | null; techniques: string[]; actions: string[] };
}

const SEVERITIES = ["info", "low", "medium", "high", "critical"];
const PART_LABEL: Record<string, string> = { verdict: "Verdict", severity: "Severity", techniques: "ATT&CK techniques", actions: "Response actions" };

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

function list(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
}

export default function TrainingView() {
  const scenarios = useSWR<{ items: ScenarioItem[] }>(SCENARIOS_URL, getJson);
  const [attempt, setAttempt] = useState<Attempt | null>(null);
  const [verdict, setVerdict] = useState("");
  const [severity, setSeverity] = useState("");
  const [techniques, setTechniques] = useState("");
  const [actions, setActions] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function start(caseId: string) {
    setProblem(null);
    setBusy(true);
    try {
      const res = await apiFetch(ATTEMPTS_URL, {
        baseUrl: "",
        method: "POST",
        headers: { ...apiHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ caseId }),
      });
      if (!res.ok) {
        setProblem(await errorText(res));
        return;
      }
      setAttempt((await res.json()) as Attempt);
      setVerdict("");
      setSeverity("");
      setTechniques("");
      setActions("");
    } finally {
      setBusy(false);
    }
  }

  async function submit() {
    if (!attempt) return;
    setProblem(null);
    setBusy(true);
    try {
      const res = await apiFetch(`${ATTEMPTS_URL}/${attempt.id}/submit`, {
        baseUrl: "",
        method: "POST",
        headers: { ...apiHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ verdict, severity, techniques: list(techniques), actions: list(actions) }),
      });
      if (!res.ok) {
        setProblem(await errorText(res));
        return;
      }
      const scored = (await res.json()) as Attempt;
      setAttempt({ ...attempt, ...scored });
      void mutate(SCENARIOS_URL);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-100">Training</h1>
        <p className="text-sm text-gray-500 mt-1">
          Work one of your own closed incidents again from the alerts alone, then compare your call with what the case
          recorded. Nothing you do here changes the case.
        </p>
      </div>
      {problem && <p className="text-sm text-red-400">{problem}</p>}

      {!attempt && (
        <section aria-labelledby="training-scenarios">
          <h2 id="training-scenarios" className="text-lg font-semibold text-gray-100 mb-2">
            Incidents to train on
          </h2>
          {scenarios.error ? (
            <p className="text-sm text-red-400">Could not load the scenarios ({String(scenarios.error.message)}).</p>
          ) : !scenarios.data ? (
            <p className="text-sm text-gray-500">Loading…</p>
          ) : scenarios.data.items.length === 0 ? (
            <p className="text-sm text-gray-400">
              No incident can be replayed yet. A case qualifies once it is resolved or closed with a decided disposition
              on one of its alerts.
            </p>
          ) : (
            <ul className="space-y-2">
              {scenarios.data.items.map((s) => (
                <li key={s.caseId} className="flex items-center gap-3 border border-gray-700 rounded-lg p-3 bg-gray-900/60 text-sm">
                  <span className="text-gray-100">{s.caseNumber ? `${s.caseNumber}: ${s.title}` : s.title}</span>
                  <span className="text-gray-500">{s.alertCount} alerts</span>
                  <span className="text-gray-500">{s.myBestScore === null ? "not attempted" : `your best: ${s.myBestScore}`}</span>
                  <button
                    onClick={() => void start(s.caseId)}
                    disabled={busy}
                    className="ml-auto px-3 py-1 bg-blue-700 text-white rounded hover:bg-blue-600 disabled:opacity-50"
                  >
                    Start
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {attempt?.scenario && (
        <section aria-labelledby="training-scenario" className="space-y-4">
          <div className="flex items-center gap-3">
            <h2 id="training-scenario" className="text-lg font-semibold text-gray-100">
              {attempt.scenario.caseNumber ? `${attempt.scenario.caseNumber}: ` : ""}
              {attempt.scenario.title}
            </h2>
            <button onClick={() => setAttempt(null)} className="ml-auto px-2 py-1 text-xs bg-gray-700 text-gray-200 rounded hover:bg-gray-600">
              Back to the list
            </button>
          </div>
          <ul className="space-y-2">
            {attempt.scenario.alerts.map((a, i) => (
              <li key={i} className="border border-gray-700 rounded-lg p-3 bg-gray-900/60 text-sm">
                <p className="text-gray-100">
                  {a.title} <span className="text-gray-500">({a.severity}{a.source ? `, ${a.source}` : ""})</span>
                </p>
                {a.description && <p className="text-gray-400 mt-1">{a.description}</p>}
                <p className="text-xs text-gray-500 mt-1">
                  {a.eventTime ? new Date(a.eventTime).toLocaleString() : "time not recorded"}
                  {a.hosts.length ? ` · hosts: ${a.hosts.join(", ")}` : ""}
                  {a.users.length ? ` · users: ${a.users.join(", ")}` : ""}
                  {a.ips.length ? ` · IPs: ${a.ips.join(", ")}` : ""}
                </p>
                {a.evidence && <pre className="mt-2 whitespace-pre-wrap text-xs text-gray-300 bg-gray-950 p-2 rounded">{a.evidence}</pre>}
              </li>
            ))}
          </ul>

          {!attempt.submittedAt ? (
            <div className="border border-gray-700 rounded-lg p-4 bg-gray-900/60 space-y-3 text-sm">
              <fieldset className="flex gap-4 text-gray-300">
                <legend className="mb-1">Verdict</legend>
                {[
                  ["true_positive", "True positive"],
                  ["false_positive", "False positive"],
                ].map(([value, label]) => (
                  <label key={value} className="flex items-center gap-2">
                    <input type="radio" name="verdict" value={value} checked={verdict === value} onChange={() => setVerdict(value)} />
                    {label}
                  </label>
                ))}
              </fieldset>
              <label className="block text-gray-300">
                Severity
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value)}
                  className="ml-2 border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-2 py-1"
                >
                  <option value="">Choose…</option>
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block text-gray-300">
                ATT&amp;CK techniques
                <input
                  value={techniques}
                  onChange={(e) => setTechniques(e.target.value)}
                  placeholder="T1071.001, T1059"
                  className="mt-1 w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-2 py-1"
                />
              </label>
              <label className="block text-gray-300">
                Response actions you would run
                <input
                  value={actions}
                  onChange={(e) => setActions(e.target.value)}
                  placeholder="isolate_host, disable_user"
                  className="mt-1 w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-2 py-1"
                />
              </label>
              <button
                onClick={() => void submit()}
                disabled={busy || !verdict || !severity}
                className="px-3 py-1.5 bg-blue-700 text-white rounded hover:bg-blue-600 disabled:opacity-50"
              >
                Submit
              </button>
            </div>
          ) : (
            <div className="border border-gray-700 rounded-lg p-4 bg-gray-900/60 text-sm space-y-2">
              <p className="text-2xl font-bold text-gray-100">Score: {attempt.score}</p>
              <ul className="space-y-1">
                {Object.entries(attempt.breakdown?.parts ?? {}).map(([part, v]) => (
                  <li key={part} className="text-gray-300">
                    {PART_LABEL[part] ?? part}:{" "}
                    {v.scored ? (
                      <span>
                        {Math.round((v.earned ?? 0) * (v.weight ?? 0))} of {v.weight}
                      </span>
                    ) : (
                      <span className="text-gray-500">not scored, {v.reason}</span>
                    )}
                  </li>
                ))}
              </ul>
              {attempt.answerKey && (
                <div className="text-gray-400">
                  <p>
                    What the case recorded: {attempt.answerKey.verdict.replace("_", " ")}, severity{" "}
                    {attempt.answerKey.severity ?? "not recorded"}
                  </p>
                  <p>Techniques: {attempt.answerKey.techniques.join(", ") || "none recorded"}</p>
                  <p>Approved actions: {attempt.answerKey.actions.join(", ") || "none"}</p>
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
