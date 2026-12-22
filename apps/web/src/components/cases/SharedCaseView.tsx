"use client";

/**
 * What an outside responder sees when a team shares a case with them.
 *
 * The link's token sits in the URL fragment, which the browser never sends
 * to a server; this page reads it and sends it in a header. There is no
 * session and no sign-in: the token is the credential, and the API decides
 * what it shows. Every view and comment is recorded by the sharing team.
 */

import { useCallback, useEffect, useState, useSyncExternalStore } from "react";

interface SharedCase {
  case: { caseNumber: string | null; title: string; description: string | null; severity: string | null; status: string | null; updatedAt: string | null };
  grant: { recipient: string; organisation: string | null; scopes: string[]; expiresAt: string; canComment: boolean };
  alerts?: { title: string; severity: string; eventTime: string | null; hosts: string[]; users: string[]; ips: string[] }[];
  iocs?: { type: string | null; value: string }[];
  comments?: { author: string | null; body: string; system: boolean; createdAt: string }[];
}

const noop = () => () => {};

export default function SharedCaseView() {
  const token = useSyncExternalStore(
    noop,
    () => window.location.hash.replace(/^#/, ""),
    () => "",
  );
  const [view, setView] = useState<SharedCase | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [comment, setComment] = useState("");
  const [sending, setSending] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch("/api/v1/shared/case", { headers: { "X-AiSOC-Share-Token": token }, cache: "no-store" });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      setView(null);
      setProblem(typeof body?.detail === "string" ? body.detail : `The case could not be loaded (${res.status}).`);
      return;
    }
    setProblem(null);
    setView((await res.json()) as SharedCase);
  }, [token]);

  useEffect(() => {
    if (!token) return;
    // Loading is driven by the token in the URL, which is an external source.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [token, load]);

  async function send() {
    setSending(true);
    try {
      const res = await fetch("/api/v1/shared/case/comments", {
        method: "POST",
        headers: { "X-AiSOC-Share-Token": token, "Content-Type": "application/json" },
        body: JSON.stringify({ body: comment }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        setProblem(typeof body?.detail === "string" ? body.detail : `The comment was not saved (${res.status}).`);
        return;
      }
      setComment("");
      await load();
    } finally {
      setSending(false);
    }
  }

  return (
    <main className="min-h-screen bg-gray-950 text-gray-200 p-6">
      <div className="max-w-4xl mx-auto space-y-6">
        <header>
          <p className="text-xs uppercase tracking-wide text-gray-500">Shared from AiSOC</p>
          {view ? (
            <h1 className="text-2xl font-bold text-gray-100">
              {view.case.caseNumber ? `${view.case.caseNumber}: ` : ""}
              {view.case.title}
            </h1>
          ) : (
            <h1 className="text-2xl font-bold text-gray-100">Shared case</h1>
          )}
        </header>

        {!token && <p className="text-gray-400">This page needs the full link you were sent, including the part after the #.</p>}
        {problem && <p role="alert" className="text-red-400">{problem}</p>}

        {view && (
          <>
            <section className="rounded-lg border border-gray-700 p-4 space-y-1">
              <p>
                <span className="text-gray-500">Severity</span> {view.case.severity ?? "not set"} ·{" "}
                <span className="text-gray-500">Status</span> {view.case.status ?? "not set"}
              </p>
              {view.case.description && <p className="whitespace-pre-wrap">{view.case.description}</p>}
              <p className="text-xs text-gray-500">
                Shared with {view.grant.recipient}
                {view.grant.organisation ? ` (${view.grant.organisation})` : ""} until{" "}
                {new Date(view.grant.expiresAt).toLocaleString()}. The sharing team can see each time this page is opened.
              </p>
            </section>

            {view.alerts && (
              <section>
                <h2 className="text-lg font-semibold text-gray-100 mb-2">Alerts</h2>
                {view.alerts.length === 0 ? (
                  <p className="text-gray-400">No alerts are linked to this case.</p>
                ) : (
                  <ul className="space-y-2">
                    {view.alerts.map((a, i) => (
                      <li key={i} className="rounded border border-gray-800 p-2">
                        <p className="text-gray-100">
                          {a.title} <span className="text-gray-500">({a.severity})</span>
                        </p>
                        <p className="text-xs text-gray-500">
                          {a.eventTime ? new Date(a.eventTime).toLocaleString() : "time not recorded"}
                          {a.hosts.length ? ` · hosts: ${a.hosts.join(", ")}` : ""}
                          {a.users.length ? ` · users: ${a.users.join(", ")}` : ""}
                          {a.ips.length ? ` · IPs: ${a.ips.join(", ")}` : ""}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            )}

            {view.iocs && (
              <section>
                <h2 className="text-lg font-semibold text-gray-100 mb-2">Indicators</h2>
                {view.iocs.length === 0 ? (
                  <p className="text-gray-400">No indicators are recorded on this case&apos;s alerts.</p>
                ) : (
                  <ul className="font-mono text-sm">
                    {view.iocs.map((i) => (
                      <li key={`${i.type}:${i.value}`}>
                        {i.type ? <span className="text-gray-500">{i.type} </span> : null}
                        {i.value}
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            )}

            {view.comments && (
              <section>
                <h2 className="text-lg font-semibold text-gray-100 mb-2">Comments</h2>
                {view.comments.length === 0 ? (
                  <p className="text-gray-400">No comments yet.</p>
                ) : (
                  <ul className="space-y-2">
                    {view.comments.map((c, i) => (
                      <li key={i} className="rounded border border-gray-800 p-2">
                        <p className="text-xs text-gray-500">
                          {c.author ?? "system"} · {new Date(c.createdAt).toLocaleString()}
                        </p>
                        <p className="whitespace-pre-wrap">{c.body}</p>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            )}

            {view.grant.canComment && (
              <section className="space-y-2">
                <label className="block text-gray-300">
                  Add a comment for the team
                  <textarea
                    value={comment}
                    onChange={(e) => setComment(e.target.value)}
                    rows={3}
                    className="mt-1 w-full border border-gray-600 bg-gray-800 text-gray-200 rounded-md px-3 py-1.5"
                  />
                </label>
                <button
                  onClick={() => void send()}
                  disabled={sending || !comment.trim()}
                  className="px-3 py-1.5 bg-blue-700 text-white rounded hover:bg-blue-600 disabled:opacity-50"
                >
                  Send comment
                </button>
              </section>
            )}
          </>
        )}
      </div>
    </main>
  );
}
