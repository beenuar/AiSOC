'use client';

import { useState } from 'react';
import useSWR from 'swr';
import { clsx } from 'clsx';
import { formatDistanceStrict } from 'date-fns';

import {
  apiErrorDetail,
  getActiveTenantId,
  regulatoryClocksApi,
  type RegulatoryClock,
  type RegulatoryClockState,
} from '@/lib/api';

const STATE_STYLE: Record<RegulatoryClockState, string> = {
  open: 'bg-amber-500/15 text-amber-200',
  overdue: 'bg-red-500/20 text-red-200',
  filed_on_time: 'bg-emerald-500/15 text-emerald-200',
  filed_late: 'bg-orange-500/15 text-orange-200',
  not_required: 'bg-slate-500/15 text-slate-300',
};

const STATE_LABEL: Record<RegulatoryClockState, string> = {
  open: 'Open',
  overdue: 'Overdue',
  filed_on_time: 'Filed on time',
  filed_late: 'Filed late',
  not_required: 'Not required',
};

function errorText(err: unknown): string {
  const body = (err as { body?: string })?.body;
  return (body && apiErrorDetail(body)) || (err instanceof Error ? err.message : 'request failed');
}

function ClockRow({ caseId, clock, onChanged }: { caseId: string; clock: RegulatoryClock; onChanged: () => void }) {
  const [draft, setDraft] = useState<string | null>(null);
  const [reference, setReference] = useState('');
  const [reason, setReason] = useState('');
  const [error, setError] = useState<string | null>(null);
  const due = new Date(clock.due_at);

  const close = async (status: 'filed' | 'not_required') => {
    setError(null);
    try {
      await regulatoryClocksApi.close(caseId, clock.id, status, reference || null, reason || null);
      onChanged();
    } catch (err) {
      setError(errorText(err));
    }
  };

  return (
    <li className="rounded-lg border border-slate-800 bg-slate-900/40 p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium text-slate-100">{clock.label}</span>
        <span className={clsx('rounded px-2 py-0.5 text-xs', STATE_STYLE[clock.state])}>{STATE_LABEL[clock.state]}</span>
      </div>
      <p className="mt-1 text-xs text-slate-400">
        Due {due.toISOString().slice(0, 16).replace('T', ' ')} UTC to {clock.authority ?? 'the authority'}
        {clock.state === 'open' && ` (${formatDistanceStrict(due, new Date())} left)`}
        {clock.state === 'overdue' && ` (${formatDistanceStrict(new Date(), due)} past due)`}
      </p>
      {clock.rule_note && <p className="mt-1 text-xs text-slate-500">{clock.rule_note}</p>}
      {clock.reference && <p className="mt-1 text-xs text-slate-300">Reference: {clock.reference}</p>}
      {clock.note && <p className="mt-1 text-xs text-slate-300">Note: {clock.note}</p>}

      <div className="mt-2 flex flex-wrap gap-2">
        <button
          type="button"
          className="rounded bg-slate-800 px-2 py-1 text-xs text-slate-200 hover:bg-slate-700"
          onClick={async () => {
            setError(null);
            try {
              setDraft((await regulatoryClocksApi.draft(caseId, clock.regime)).text);
            } catch (err) {
              setError(errorText(err));
            }
          }}
        >
          Draft report
        </button>
        {(clock.state === 'open' || clock.state === 'overdue') && (
          <>
            <input
              aria-label={`${clock.label} reference`}
              className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"
              placeholder="Authority reference"
              value={reference}
              onChange={(e) => setReference(e.target.value)}
            />
            <button
              type="button"
              className="rounded bg-emerald-600/80 px-2 py-1 text-xs text-white hover:bg-emerald-500"
              onClick={() => close('filed')}
            >
              Mark filed
            </button>
            <input
              aria-label={`${clock.label} reason not required`}
              className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"
              placeholder="Why not required"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
            <button
              type="button"
              className="rounded bg-slate-700 px-2 py-1 text-xs text-slate-200 hover:bg-slate-600"
              onClick={() => close('not_required')}
            >
              Not required
            </button>
          </>
        )}
      </div>
      {error && <p className="mt-2 text-xs text-red-300">{error}</p>}
      {draft && (
        <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap rounded bg-slate-950 p-2 text-xs text-slate-300">{draft}</pre>
      )}
    </li>
  );
}

/**
 * Reporting deadlines on a case. Whether a duty applies is the reporting
 * officer's call; this panel starts the clocks they choose, keeps each
 * deadline visible, records the filing and drafts a report from what the
 * case holds, with every unknown left as a marked blank.
 */
export function RegulatoryClocksPanel({ caseId }: { caseId: string }) {
  const clocks = useSWR(['case:regulatory-clocks', getActiveTenantId(), caseId], () => regulatoryClocksApi.forCase(caseId), {
    revalidateOnFocus: false,
    shouldRetryOnError: false,
    refreshInterval: 60_000,
  });
  const regimes = useSWR(['regulatory-regimes', getActiveTenantId()], () => regulatoryClocksApi.regimes(), {
    revalidateOnFocus: false,
    shouldRetryOnError: false,
  });
  const [chosen, setChosen] = useState<string[]>([]);
  const [startedAt, setStartedAt] = useState('');
  const [error, setError] = useState<string | null>(null);

  const started = new Set((clocks.data ?? []).map((c) => c.regime));
  const available = (regimes.data ?? []).filter((r) => !started.has(r.key));

  const start = async () => {
    setError(null);
    if (!chosen.length || !startedAt) {
      setError('Choose at least one regime and when the clock starts.');
      return;
    }
    try {
      await regulatoryClocksApi.start(caseId, chosen, new Date(startedAt).toISOString());
      setChosen([]);
      await clocks.mutate();
    } catch (err) {
      setError(errorText(err));
    }
  };

  return (
    <section aria-labelledby="regulatory-clocks-heading" className="rounded-xl border border-slate-800 bg-slate-950/40 p-4">
      <h2 id="regulatory-clocks-heading" className="text-sm font-semibold text-slate-100">
        Regulatory reporting
      </h2>
      <p className="mt-1 text-xs text-slate-400">
        Start the clocks that apply to this incident. Deadlines are computed in UTC from the time you give.
      </p>

      {clocks.error && <p className="mt-2 text-xs text-red-300">Could not load clocks: {errorText(clocks.error)}</p>}
      {clocks.data && clocks.data.length === 0 && <p className="mt-2 text-xs text-slate-500">No reporting clocks started.</p>}
      {clocks.data && clocks.data.length > 0 && (
        <ul className="mt-3 space-y-2">
          {clocks.data.map((clock) => (
            <ClockRow key={clock.id} caseId={caseId} clock={clock} onChanged={() => clocks.mutate()} />
          ))}
        </ul>
      )}

      {available.length > 0 && (
        <fieldset className="mt-4 space-y-2 text-xs text-slate-300">
          <legend className="text-xs font-medium text-slate-200">Start a clock</legend>
          <div className="flex flex-wrap gap-3">
            {available.map((r) => (
              <label key={r.key} className="flex items-center gap-1" title={`Starts ${r.starts_from}`}>
                <input
                  type="checkbox"
                  checked={chosen.includes(r.key)}
                  onChange={(e) =>
                    setChosen((prev) => (e.target.checked ? [...prev, r.key] : prev.filter((k) => k !== r.key)))
                  }
                />
                {r.label}
              </label>
            ))}
          </div>
          <label className="flex items-center gap-2">
            Clock starts at
            <input
              type="datetime-local"
              className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-200"
              value={startedAt}
              onChange={(e) => setStartedAt(e.target.value)}
            />
          </label>
          <button type="button" className="rounded bg-amber-600/80 px-3 py-1 text-white hover:bg-amber-500" onClick={start}>
            Start
          </button>
          {error && <p className="text-red-300">{error}</p>}
        </fieldset>
      )}
    </section>
  );
}
