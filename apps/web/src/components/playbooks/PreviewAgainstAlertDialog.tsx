'use client';

/**
 * PreviewAgainstAlertDialog — depth 5.6, the middle of the drafter's sentence.
 * ===========================================================================
 *
 * "The natural-language playbook drafter produces a schema-valid playbook,
 * **previews it against a chosen past alert**, and lands it as a draft that
 * needs approval."
 *
 * The editor's existing "Dry run" needs a *saved* playbook and runs it on an
 * empty context — useful, but it is not a rehearsal. This dialog takes the
 * playbook **as it currently stands in the editor** (saved or not), lets the
 * analyst pick one of their recent alerts, and POSTs both to
 * ``/api/v1/playbooks/preview``. The backend fetches the alert under the
 * caller's tenant, builds the same trigger context the live alert path
 * builds (pinned by test), and dry-runs every step — nothing dispatches,
 * nothing is stored.
 *
 * Honesty rules carried from the rest of the product:
 *   • A lookup failure renders as a failure, never as an empty preview.
 *   • Step results show the engine's own dry-run markers; a step that
 *     would have been skipped or refused shows exactly that.
 *   • No alerts is an empty state with words, not a spinner forever.
 */

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch, alertsApi } from '@/lib/api';
import type { Playbook } from './types';

interface PreviewStepResult {
  step_id?: string;
  name?: string;
  type?: string;
  status?: string;
  result?: Record<string, unknown> | null;
}

interface PreviewResponse {
  run: {
    status: string;
    dry_run?: boolean;
    step_results?: PreviewStepResult[];
    error?: string | null;
  };
  context: Record<string, unknown>;
  alert: { id: string; title: string; severity?: string | null };
}

interface PickerAlert {
  id: string;
  title: string;
  severity: string;
}

const STATUS_STYLES: Record<string, string> = {
  success: 'text-green-400 border-green-800 bg-green-950/40',
  failed: 'text-red-400 border-red-800 bg-red-950/40',
  skipped: 'text-gray-400 border-gray-700 bg-gray-900/40',
};

function stepBadgeClass(status: string | undefined): string {
  return STATUS_STYLES[status ?? ''] ?? 'text-amber-300 border-amber-800 bg-amber-950/30';
}

export default function PreviewAgainstAlertDialog({
  open,
  onClose,
  playbook,
}: {
  open: boolean;
  onClose: () => void;
  playbook: Playbook;
}) {
  const [alerts, setAlerts] = useState<PickerAlert[] | null>(null);
  const [alertsError, setAlertsError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string>('');
  const [filter, setFilter] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<PreviewResponse | null>(null);

  // The parent mounts this dialog fresh on every open (`{show && <Dialog/>}`),
  // so initial state is the reset and this effect only fetches.
  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    (async () => {
      try {
        const res = await alertsApi.list({ pageSize: 25 });
        if (cancelled) return;
        setAlerts(
          res.alerts.map((a: { id: string; title: string; severity: string }) => ({
            id: a.id,
            title: a.title,
            severity: a.severity,
          })),
        );
      } catch (err) {
        if (cancelled) return;
        setAlerts([]);
        setAlertsError(
          `Could not load recent alerts (${err instanceof Error ? err.message : String(err)}).`,
        );
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [open]);

  const visible = useMemo(() => {
    if (!alerts) return [];
    const needle = filter.trim().toLowerCase();
    if (!needle) return alerts;
    return alerts.filter((a) => a.title.toLowerCase().includes(needle));
  }, [alerts, filter]);

  const handlePreview = useCallback(async () => {
    if (!selected) return;
    setRunning(true);
    setError(null);
    setResult(null);
    try {
      const res = await apiFetch('/api/v1/playbooks/preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ playbook, alert_id: selected }),
      });
      if (!res.ok) {
        const text = await res.text();
        let detail = text;
        try {
          detail = (JSON.parse(text) as { detail?: string }).detail ?? text;
        } catch {
          /* non-JSON error body: show it verbatim */
        }
        throw new Error(detail);
      }
      setResult((await res.json()) as PreviewResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  }, [playbook, selected]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60"
      role="dialog"
      aria-modal="true"
      aria-label="Preview playbook against a past alert"
    >
      <div className="w-[640px] max-w-[92vw] max-h-[84vh] overflow-y-auto rounded-xl border border-gray-800 bg-gray-950 p-5 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="text-white text-base font-semibold">
              Preview against a past alert
            </h2>
            <p className="text-xs text-gray-500 mt-1">
              Dry-runs the playbook as it stands here — unsaved edits included —
              on the context a real alert would supply. No step dispatches,
              nothing is stored.
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close preview dialog"
            className="text-gray-600 hover:text-gray-300 text-sm"
          >
            ✕
          </button>
        </div>

        {/* Alert picker */}
        <div className="mt-4">
          <label htmlFor="preview-alert-filter" className="text-xs text-gray-400">
            Choose the alert to rehearse on
          </label>
          <input
            id="preview-alert-filter"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter by title…"
            className="mt-1 w-full rounded border border-gray-800 bg-gray-900 px-3 py-1.5 text-sm text-gray-200 placeholder-gray-600 focus:outline-none focus:border-blue-700"
          />
          <div className="mt-2 max-h-44 overflow-y-auto rounded border border-gray-800 divide-y divide-gray-800/60">
            {alerts === null && (
              <div className="px-3 py-3 text-xs text-gray-500">Loading recent alerts…</div>
            )}
            {alerts !== null && alertsError && (
              <div className="px-3 py-3 text-xs text-red-400">{alertsError}</div>
            )}
            {alerts !== null && !alertsError && visible.length === 0 && (
              <div className="px-3 py-3 text-xs text-gray-500">
                No alerts to pick from — connect a data source or adjust the filter.
              </div>
            )}
            {visible.map((a) => (
              <label
                key={a.id}
                className={`flex items-center gap-2 px-3 py-2 text-sm cursor-pointer hover:bg-gray-900/70 ${selected === a.id ? 'bg-blue-950/40' : ''}`}
              >
                <input
                  type="radio"
                  name="preview-alert"
                  checked={selected === a.id}
                  onChange={() => setSelected(a.id)}
                />
                <span className="text-gray-200 truncate flex-1">{a.title}</span>
                <span className="text-[10px] uppercase tracking-wide text-gray-500">
                  {a.severity}
                </span>
              </label>
            ))}
          </div>
        </div>

        {/* Actions */}
        <div className="mt-4 flex items-center justify-end gap-2">
          <button
            onClick={onClose}
            className="text-xs px-3 py-1.5 rounded border border-gray-700 text-gray-400 hover:bg-gray-800"
          >
            Close
          </button>
          <button
            onClick={handlePreview}
            disabled={!selected || running}
            className="text-xs px-4 py-1.5 rounded bg-blue-600 hover:bg-blue-500 text-white font-medium disabled:opacity-40"
          >
            {running ? 'Previewing…' : 'Run preview'}
          </button>
        </div>

        {error && (
          <div className="mt-3 rounded border border-red-900 bg-red-950/40 px-3 py-2 text-xs text-red-300">
            {error}
          </div>
        )}

        {result && (
          <div className="mt-4">
            <div className="text-xs text-gray-400">
              Previewed on{' '}
              <span className="text-gray-200">{result.alert.title}</span>{' '}
              — run status{' '}
              <span
                className={
                  result.run.status === 'completed' ? 'text-green-400' : 'text-amber-300'
                }
              >
                {result.run.status}
              </span>
              {result.run.error ? (
                <span className="text-red-400"> · {result.run.error}</span>
              ) : null}
            </div>

            <ul className="mt-2 space-y-1.5">
              {(result.run.step_results ?? []).map((s, i) => (
                <li
                  key={`${s.step_id ?? i}`}
                  className="flex items-start gap-2 rounded border border-gray-800 bg-gray-900/50 px-3 py-2"
                >
                  <span
                    className={`text-[10px] px-1.5 py-0.5 rounded border ${stepBadgeClass(s.status)}`}
                  >
                    {s.status ?? 'unknown'}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="text-sm text-gray-200 truncate">
                      {s.name || s.step_id || `step ${i + 1}`}
                      {s.type ? (
                        <span className="text-gray-500 text-xs"> · {s.type}</span>
                      ) : null}
                    </div>
                    {s.result && Object.keys(s.result).length > 0 && (
                      <pre className="mt-1 text-[11px] text-gray-400 whitespace-pre-wrap break-all">
                        {JSON.stringify(s.result, null, 1)}
                      </pre>
                    )}
                  </div>
                </li>
              ))}
            </ul>

            <details className="mt-3">
              <summary className="text-xs text-gray-500 cursor-pointer hover:text-gray-300">
                Context the playbook read
              </summary>
              <pre className="mt-1 rounded border border-gray-800 bg-gray-900/50 px-3 py-2 text-[11px] text-gray-400 whitespace-pre-wrap break-all">
                {JSON.stringify(result.context, null, 1)}
              </pre>
            </details>
          </div>
        )}
      </div>
    </div>
  );
}
