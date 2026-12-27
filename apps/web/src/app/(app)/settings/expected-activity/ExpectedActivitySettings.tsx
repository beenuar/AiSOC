'use client';

/**
 * Expected activity settings (#2558): record duties, edit them, and preview
 * what triage would conclude about a real alert before relying on one.
 *
 * The API is the authority on what a duty may say; this form only gathers
 * the fields and shows the API's validation messages next to the field they
 * are about.
 */
import { useCallback, useEffect, useState } from 'react';

import {
  ApiError,
  type Duty,
  type DutyInput,
  type PreviewResult,
  createDuty,
  deleteDuty,
  listDuties,
  previewAlert,
  splitList,
  updateDuty,
} from './client';

interface FormState {
  actor: string;
  actions: string;
  target_patterns: string;
  target_exclude: string;
  source_networks: string;
  reason: string;
  expires_at: string;
  enabled: boolean;
}

const EMPTY_FORM: FormState = {
  actor: '',
  actions: '',
  target_patterns: '',
  target_exclude: '',
  source_networks: '',
  reason: '',
  expires_at: '',
  enabled: true,
};

export const STATUS_TEXT: Record<string, string> = {
  match: 'Matches a recorded duty',
  target_out_of_scope: 'The actor has a duty, but not for this target',
  action_out_of_scope: 'The actor has a duty, but not for this action',
  expired: 'The only matching duty has expired',
  actor_is_target: 'Someone else changed the identity a duty belongs to',
  no_duty: 'No recorded duty for this actor',
  not_configured: 'No expected activity is recorded yet',
  missing_fields: 'The event does not carry what is needed to check',
  lookup_failed: 'The recorded duties could not be read',
};

function toForm(d: Duty): FormState {
  return {
    actor: d.actor,
    actions: d.actions.join('\n'),
    target_patterns: d.target_patterns.join('\n'),
    target_exclude: d.target_exclude.join('\n'),
    source_networks: d.source_networks.join('\n'),
    reason: d.reason,
    expires_at: d.expires_at ? d.expires_at.slice(0, 10) : '',
    enabled: d.enabled,
  };
}

export function toInput(f: FormState): DutyInput {
  return {
    actor: f.actor.trim(),
    actions: splitList(f.actions),
    target_patterns: splitList(f.target_patterns),
    target_exclude: splitList(f.target_exclude),
    source_networks: splitList(f.source_networks),
    reason: f.reason.trim(),
    // A date picks the end of that day in UTC, so "expires 30 June" covers 30 June.
    expires_at: f.expires_at ? `${f.expires_at}T23:59:59Z` : null,
    enabled: f.enabled,
  };
}

const INPUT =
  'w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100 placeholder:text-slate-600 focus:border-indigo-500 focus:outline-none';

export function ExpectedActivitySettings() {
  const [duties, setDuties] = useState<Duty[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [form, setForm] = useState<FormState | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [formError, setFormError] = useState<ApiError | null>(null);
  const [saving, setSaving] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);

  const reload = useCallback(async () => {
    try {
      setDuties(await listDuties());
      setLoadError(null);
    } catch (err) {
      setLoadError((err as Error).message);
    }
  }, []);

  // Initial load, cancelled if the page unmounts first.
  useEffect(() => {
    let cancelled = false;
    listDuties()
      .then((loaded) => {
        if (!cancelled) setDuties(loaded);
      })
      .catch((err: Error) => {
        if (!cancelled) setLoadError(err.message);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const openForm = (initial: FormState, id: string | null) => {
    setForm(initial);
    setEditingId(id);
    setFormError(null);
  };

  const save = async () => {
    if (!form) return;
    setSaving(true);
    setFormError(null);
    try {
      if (editingId) await updateDuty(editingId, toInput(form));
      else await createDuty(toInput(form));
      setForm(null);
      setEditingId(null);
      await reload();
    } catch (err) {
      setFormError(err instanceof ApiError ? err : new ApiError((err as Error).message, 0));
    } finally {
      setSaving(false);
    }
  };

  const remove = async (id: string) => {
    try {
      await deleteDuty(id);
      setConfirmDelete(null);
      await reload();
    } catch (err) {
      setLoadError((err as Error).message);
    }
  };

  return (
    <div className="flex flex-col gap-6 p-6">
      <header className="flex items-start justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-slate-100">Expected activity</h1>
          <p className="max-w-3xl text-sm text-slate-400">
            Record who is expected to do what, to which targets, from where. Triage checks each finding against these
            duties before the model runs. A match that is corroborated and not contradicted ranks the alert lower in the
            review queue. It never closes an alert and never changes its severity.
          </p>
        </div>
        {!form && (
          <button
            type="button"
            onClick={() => openForm(EMPTY_FORM, null)}
            className="shrink-0 rounded-md bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500"
          >
            Add a duty
          </button>
        )}
      </header>

      {loadError && (
        <div role="alert" className="rounded-md border border-rose-500/40 bg-rose-950/40 p-3 text-sm text-rose-200">
          {loadError}
        </div>
      )}

      {form && (
        <DutyForm
          form={form}
          onChange={setForm}
          error={formError}
          saving={saving}
          editing={editingId !== null}
          onSave={() => void save()}
          onCancel={() => {
            setForm(null);
            setEditingId(null);
          }}
        />
      )}

      {duties === null && !loadError && <p className="text-sm text-slate-500">Loading duties...</p>}

      {duties !== null && duties.length === 0 && !form && (
        <EmptyState onStart={() => openForm(EMPTY_FORM, null)} />
      )}

      {duties !== null && duties.length > 0 && (
        <ul className="space-y-2" aria-label="Recorded duties">
          {duties.map((d) => (
            <li key={d.id} className="rounded-md border border-slate-800 bg-slate-950 p-3">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0 space-y-1">
                  <p className="text-sm text-slate-100">
                    <span className="font-mono">{d.actor}</span>
                    <span className="ml-2 text-xs text-slate-500">version {d.version}</span>
                    {!d.enabled && <span className="ml-2 rounded bg-slate-800 px-1.5 text-xs text-slate-400">disabled</span>}
                    {d.expired && <span className="ml-2 rounded bg-amber-950 px-1.5 text-xs text-amber-300">expired</span>}
                  </p>
                  <p className="text-xs text-slate-400">
                    <span className="font-mono">{d.actions.join(', ')}</span> on{' '}
                    <span className="font-mono">{d.target_patterns.join(', ')}</span>
                    {d.target_exclude.length > 0 && (
                      <>
                        {' '}
                        except <span className="font-mono">{d.target_exclude.join(', ')}</span>
                      </>
                    )}
                    {d.source_networks.length > 0 && (
                      <>
                        {' '}
                        from <span className="font-mono">{d.source_networks.join(', ')}</span>
                      </>
                    )}
                  </p>
                  <p className="text-xs text-slate-500">{d.reason}</p>
                </div>
                <div className="flex shrink-0 gap-2">
                  <button
                    type="button"
                    onClick={() => openForm(toForm(d), d.id)}
                    className="rounded-md border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
                  >
                    Edit
                  </button>
                  {confirmDelete === d.id ? (
                    <button
                      type="button"
                      onClick={() => void remove(d.id)}
                      className="rounded-md border border-rose-600 px-2.5 py-1 text-xs text-rose-200 hover:bg-rose-950"
                    >
                      Confirm delete
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmDelete(d.id)}
                      className="rounded-md border border-slate-700 px-2.5 py-1 text-xs text-slate-400 hover:bg-slate-800"
                    >
                      Delete
                    </button>
                  )}
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}

      <PreviewPanel />
    </div>
  );
}

function EmptyState({ onStart }: { onStart: () => void }) {
  return (
    <section className="rounded-md border border-dashed border-slate-700 p-5 text-sm text-slate-300">
      <h2 className="mb-2 text-base font-medium text-slate-100">No expected activity recorded yet</h2>
      <p className="mb-3 max-w-3xl text-slate-400">
        Start with the routine privileged work your analysts keep re-checking: an administrator who maintains access
        groups, a service account that runs a nightly job. One duty names one identity, the exact actions it performs,
        the targets it performs them on, and ideally the networks it works from, which is what lets a match be
        corroborated. The form shows an example in each field.
      </p>
      <ol className="mb-4 list-decimal space-y-1 pl-5 text-slate-400">
        <li>Record a duty for one identity.</li>
        <li>Paste the id of a real alert for that activity into the preview below, to see what triage would conclude.</li>
        <li>Watch the alert&apos;s rail: matched findings say which duty and version they matched.</li>
      </ol>
      <button
        type="button"
        onClick={onStart}
        className="rounded-md bg-indigo-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-indigo-500"
      >
        Record your first duty
      </button>
    </section>
  );
}

function Field({ label, hint, error, children }: { label: string; hint?: string; error?: string; children: React.ReactNode }) {
  return (
    <label className="block space-y-1">
      <span className="text-xs font-medium text-slate-300">{label}</span>
      {children}
      {error ? (
        <span role="alert" className="block text-xs text-rose-300">
          {error}
        </span>
      ) : (
        hint && <span className="block text-xs text-slate-500">{hint}</span>
      )}
    </label>
  );
}

function DutyForm({
  form,
  onChange,
  error,
  saving,
  editing,
  onSave,
  onCancel,
}: {
  form: FormState;
  onChange: (f: FormState) => void;
  error: ApiError | null;
  saving: boolean;
  editing: boolean;
  onSave: () => void;
  onCancel: () => void;
}) {
  const set = (key: keyof FormState) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
    onChange({ ...form, [key]: key === 'enabled' ? (e.target as HTMLInputElement).checked : e.target.value });
  const fieldError = (name: string) => error?.fieldErrors[name];
  const unplaced = error && Object.keys(error.fieldErrors).length === 0 ? error.message : null;
  return (
    <section aria-label={editing ? 'Edit duty' : 'New duty'} className="space-y-3 rounded-md border border-slate-700 bg-slate-900/60 p-4">
      <h2 className="text-sm font-medium text-slate-100">{editing ? 'Edit duty' : 'New duty'}</h2>
      {unplaced && (
        <p role="alert" className="text-sm text-rose-300">
          {unplaced}
        </p>
      )}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <Field label="Actor" hint="One exact identity, as your connectors report it (for example an email)." error={fieldError('actor')}>
          <input className={INPUT} value={form.actor} onChange={set('actor')} placeholder="jordan.lee@example.com" />
        </Field>
        <Field label="Reason" hint="For the analyst. It informs the model as quoted data and decides nothing." error={fieldError('reason')}>
          <input className={INPUT} value={form.reason} onChange={set('reason')} placeholder="Finance IT administrator; maintains the finance access groups" />
        </Field>
        <Field label="Actions" hint="One per line: exact action names, e.g. group.member.add." error={fieldError('actions')}>
          <textarea className={INPUT} rows={3} value={form.actions} onChange={set('actions')} placeholder={'group.member.add\ngroup.member.remove'} />
        </Field>
        <Field label="Targets" hint="One glob per line over the target's name or id, e.g. finance-*." error={fieldError('target_patterns')}>
          <textarea className={INPUT} rows={3} value={form.target_patterns} onChange={set('target_patterns')} placeholder="finance-*" />
        </Field>
        <Field label="Except targets" hint="Optional globs that take a target back out of scope." error={fieldError('target_exclude')}>
          <textarea className={INPUT} rows={2} value={form.target_exclude} onChange={set('target_exclude')} placeholder="finance-admins" />
        </Field>
        <Field
          label="Source networks"
          hint="Optional CIDRs this work is done from. They are what can corroborate a match."
          error={fieldError('source_networks')}
        >
          <textarea className={INPUT} rows={2} value={form.source_networks} onChange={set('source_networks')} placeholder="203.0.113.0/24" />
        </Field>
        <Field label="Expires" hint="Optional. After this date the duty matches nothing." error={fieldError('expires_at')}>
          <input type="date" className={INPUT} value={form.expires_at} onChange={set('expires_at')} />
        </Field>
        <label className="flex items-center gap-2 self-end pb-2 text-sm text-slate-300">
          <input type="checkbox" checked={form.enabled} onChange={set('enabled')} />
          Enabled
        </label>
      </div>
      <div className="flex gap-2">
        <button
          type="button"
          onClick={onSave}
          disabled={saving}
          className="rounded-md bg-indigo-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
        >
          {saving ? 'Saving...' : editing ? 'Save changes' : 'Save duty'}
        </button>
        <button type="button" onClick={onCancel} className="rounded-md border border-slate-700 px-4 py-1.5 text-sm text-slate-200 hover:bg-slate-800">
          Cancel
        </button>
      </div>
    </section>
  );
}

function PreviewPanel() {
  const [alertId, setAlertId] = useState('');
  const [result, setResult] = useState<PreviewResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const run = async () => {
    setRunning(true);
    setError(null);
    setResult(null);
    try {
      setResult(await previewAlert(alertId.trim()));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setRunning(false);
    }
  };

  return (
    <section aria-label="Preview" className="space-y-3 rounded-md border border-slate-800 bg-slate-950 p-4">
      <div>
        <h2 className="text-sm font-medium text-slate-100">Preview against a real alert</h2>
        <p className="text-xs text-slate-500">
          Runs the same check triage runs, with the duties as they are now, over one of your stored alerts.
        </p>
      </div>
      <div className="flex gap-2">
        <input
          aria-label="Alert id"
          className={INPUT}
          value={alertId}
          onChange={(e) => setAlertId(e.target.value)}
          placeholder="Alert id"
        />
        <button
          type="button"
          disabled={!alertId.trim() || running}
          onClick={() => void run()}
          className="shrink-0 rounded-md border border-slate-700 px-3 py-1.5 text-sm text-slate-200 hover:bg-slate-800 disabled:opacity-50"
        >
          {running ? 'Checking...' : 'Preview'}
        </button>
      </div>
      {error && (
        <p role="alert" className="text-sm text-rose-300">
          {error}
        </p>
      )}
      {result && (
        <div className="space-y-1 text-sm">
          <p className="text-slate-100">{STATUS_TEXT[result.status] ?? result.status}</p>
          <p className="text-xs text-slate-400">
            Effect on review priority:{' '}
            <span className="font-mono">{result.effect === 'lower_review_priority' ? 'lowered (x0.8)' : 'none'}</span>
          </p>
          <p className="text-xs text-slate-400">
            Observed:{' '}
            <span className="font-mono">
              {result.observed.actor ?? '?'} · {result.observed.action ?? '?'} · {result.observed.target ?? '?'}
            </span>
          </p>
          {result.duty && (
            <p className="text-xs text-slate-400">
              Duty <span className="font-mono">{result.duty.id}</span> (version {result.duty.version})
            </p>
          )}
          {result.supporting.map((f) => (
            <p key={`s-${f.fact}`} className="text-xs text-emerald-300">
              Supports: {f.fact} ({f.source})
            </p>
          ))}
          {result.contradicting.map((f) => (
            <p key={`c-${f.fact}`} className="text-xs text-amber-300">
              Contradicts: {f.fact} ({f.source})
            </p>
          ))}
          {result.missing.length > 0 && (
            <p className="text-xs text-slate-500">
              Not in this event: <span className="font-mono">{result.missing.join(', ')}</span>. That is decided at ingest
              by the connector&apos;s activity projection; see the Expected activity docs page.
            </p>
          )}
        </div>
      )}
    </section>
  );
}
