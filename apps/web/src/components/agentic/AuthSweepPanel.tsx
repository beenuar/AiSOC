'use client';

import { useCallback, useEffect, useState } from 'react';
import { agenticApi, type AuthSweepFinding } from '@/lib/api';

const STATE: Record<AuthSweepFinding['state'], { label: string; style: string }> = {
  no_auth: { label: 'answers without a login', style: 'text-red-300' },
  auth_required: { label: 'asks for a login', style: 'text-fg-primary' },
  unreachable: { label: 'did not answer', style: 'text-fg-muted' },
  inconclusive: { label: 'answered as something else', style: 'text-fg-muted' },
  refused_target: { label: 'not probed', style: 'text-amber-300' },
};

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function AuthSweepPanel({ onSwept }: { onSwept?: () => void }) {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [services, setServices] = useState<string[]>([]);
  const [findings, setFindings] = useState<AuthSweepFinding[]>([]);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [summary, setSummary] = useState<string | null>(null);

  const load = useCallback(() => {
    agenticApi
      .authSweep()
      .then((body) => {
        setEnabled(body.enabled);
        setServices(body.probed_services);
        setFindings(body.findings);
      })
      .catch((e: unknown) => setFailure(errorText(e)));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function run() {
    setBusy(true);
    setFailure(null);
    try {
      const r = await agenticApi.runAuthSweep();
      const open = r.by_state.no_auth ?? 0;
      setSummary(
        r.checked === 0
          ? 'Nothing to ask: discovery has recorded no open port that one of these services listens on.'
          : `${r.checked} checked, ${open} answered without a login.${r.not_checked_over_limit ? ` ${r.not_checked_over_limit} more were over the limit.` : ''}`,
      );
      setFindings(r.findings);
      onSwept?.();
    } catch (e) {
      setFailure(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-label="Missing-login sweep" className="space-y-2">
      <h3 className="text-sm font-medium text-fg-primary">Services that answer without a login</h3>
      <p className="text-xs text-fg-muted">
        For each port discovery found open where a service with no login by default listens ({services.join(', ')}), the
        sweep asks one read-only question without a credential. It never tries a password and never probes a private
        address.
      </p>
      {enabled === false ? (
        <p className="text-xs text-amber-300">
          Active probing is off for this deployment, so the scores above use what usually listens on each port. An
          operator turns it on with AISOC_EASM_ACTIVE_SCAN_ENABLED.
        </p>
      ) : null}
      {enabled ? (
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => void run()}
            className="rounded border border-surface-border px-2.5 py-1 text-sm text-fg-primary disabled:opacity-60"
          >
            {busy ? 'Asking…' : 'Run the sweep'}
          </button>
          {summary ? (
            <span role="status" className="text-xs text-fg-muted">
              {summary}
            </span>
          ) : null}
        </div>
      ) : null}
      {failure ? (
        <p role="alert" className="text-sm text-red-300">
          The sweep did not run: {failure}
        </p>
      ) : null}
      {findings.length > 0 ? (
        <ul className="space-y-0.5 text-sm">
          {findings.map((f) => (
            <li key={`${f.target}:${f.port}`} className="flex flex-wrap gap-2">
              <span className="font-mono text-fg-primary">
                {f.target}:{f.port}
              </span>
              <span className="text-fg-primary">{f.service}</span>
              <span className={STATE[f.state].style}>{STATE[f.state].label}</span>
              <span className="text-xs text-fg-muted">{f.evidence}</span>
            </li>
          ))}
        </ul>
      ) : enabled ? (
        <p className="text-xs text-fg-muted">No sweep has run for this tenant yet.</p>
      ) : null}
    </section>
  );
}
