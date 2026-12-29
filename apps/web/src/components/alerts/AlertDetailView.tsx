'use client';

import { useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import useSWR from 'swr';
import Link from 'next/link';
import toast from 'react-hot-toast';
import {
  alertsApi,
  ApiError,
  casesApi,
  ledgerApi,
  feedbackApi, computeRedispositionToken,
  type Alert,
  type ConfidenceFactor,
  type ConfidenceLabel,
  type AnalystVerdict,
  type RedispositionCandidate,
} from '@/lib/api';
import { format } from 'date-fns';
import { clsx } from 'clsx';
import { Copy } from 'lucide-react';
import { ContextualActions } from '@/components/copilot/ContextualActions';
import { ExplainDrawer } from '@/components/alerts/ExplainDrawer';
import { CreateCaseModal, alertSeverityToCaseSeverity } from '@/components/alerts/CreateCaseModal';
import { demoFallback } from '@/lib/demoFallback';
import { ErrorState } from '@/components/ui/ErrorState';
import { AgentVerdict } from '@/components/agentic/AgentVerdict';

// ─── Helpers ──────────────────────────────────────────────────────────────────

const SEVERITY_CONFIG = {
  critical: { label: 'Critical', badge: 'bg-red-500/10 text-red-400 ring-red-500/20', dot: 'bg-red-500' },
  high: { label: 'High', badge: 'bg-orange-500/10 text-orange-400 ring-orange-500/20', dot: 'bg-orange-500' },
  medium: { label: 'Medium', badge: 'bg-yellow-500/10 text-yellow-400 ring-yellow-500/20', dot: 'bg-yellow-500' },
  low: { label: 'Low', badge: 'bg-blue-500/10 text-blue-400 ring-blue-500/20', dot: 'bg-blue-500' },
  info: { label: 'Info', badge: 'bg-gray-500/10 text-gray-400 ring-gray-500/20', dot: 'bg-gray-500' },
} as const;

const STATUS_CONFIG = {
  new: { label: 'New', badge: 'bg-blue-500/10 text-blue-400 ring-blue-500/20' },
  triaged: { label: 'Triaged', badge: 'bg-purple-500/10 text-purple-400 ring-purple-500/20' },
  investigating: { label: 'Investigating', badge: 'bg-yellow-500/10 text-yellow-400 ring-yellow-500/20' },
  resolved: { label: 'Resolved', badge: 'bg-green-500/10 text-green-400 ring-green-500/20' },
  false_positive: { label: 'False Positive', badge: 'bg-gray-500/10 text-gray-400 ring-gray-500/20' },
} as const;

const CONFIDENCE_CONFIG: Record<ConfidenceLabel, { label: string; badge: string; dot: string; description: string }> = {
  high: {
    label: 'High Confidence',
    badge: 'bg-emerald-500/10 text-emerald-400 ring-emerald-500/20',
    dot: 'bg-emerald-500',
    description: 'Multiple corroborating signals; low risk of false positive.',
  },
  medium: {
    label: 'Medium Confidence',
    badge: 'bg-amber-500/10 text-amber-400 ring-amber-500/20',
    dot: 'bg-amber-500',
    description: 'Mixed signals; review supporting evidence before action.',
  },
  low: {
    label: 'Low Confidence',
    badge: 'bg-slate-500/10 text-slate-300 ring-slate-500/20',
    dot: 'bg-slate-400',
    description: 'Weak or partial signal; likely needs analyst validation.',
  },
};

// Mock alert for development
const MOCK_ALERT: Alert = {
  id: 'alert-1',
  title: 'Suspicious PowerShell execution detected',
  description: 'A PowerShell script was executed with obfuscated content and attempted to download a payload from an external domain. The process was spawned by a user with administrative privileges outside of business hours.',
  severity: 'critical',
  status: 'new',
  source: 'CrowdStrike',
  sourceRef: 'CS-2024-789012',
  tenantId: 'tenant-1',
  riskScore: 95,
  mitreAttack: [
    { tactic: 'Execution', technique: 'PowerShell', techniqueId: 'T1059.001' },
    { tactic: 'Defense Evasion', technique: 'Obfuscated Files or Information', techniqueId: 'T1027' },
    { tactic: 'Command and Control', technique: 'Application Layer Protocol', techniqueId: 'T1071' },
  ],
  iocs: [
    { type: 'ip', value: '185.220.101.45', malicious: true },
    { type: 'domain', value: 'payload-c2.xyz', malicious: true },
    { type: 'hash', value: 'a1b2c3d4e5f6789012345678901234567890abcd', malicious: true },
  ],
  tags: ['powershell', 'c2-beacon', 'high-priority'],
  assignee: 'analyst@example.com',
  createdAt: '2026-05-06T11:00:00Z',
  updatedAt: '2026-05-06T11:30:00Z',
  confidenceLabel: 'high',
  // Canonical 0-100 scale, as `normalizeAlert` emits. This mock held `0.86`,
  // which is why the view's `* 100` looked correct in every test that used it.
  confidenceScore: 86,
  confidenceRationale: [
    {
      factor: 'severity',
      label: 'Critical severity from source',
      value: 1.0,
      contribution: 0.20,
      weight: 0.20,
    },
    {
      factor: 'mitre_coverage',
      label: '3 MITRE techniques mapped (T1059.001, T1027, T1071)',
      value: 1.0,
      contribution: 0.18,
      weight: 0.18,
    },
    {
      factor: 'threat_intel',
      label: 'IOC matched against known C2 infrastructure',
      value: 1.0,
      contribution: 0.20,
      weight: 0.20,
    },
    {
      factor: 'ml_score',
      label: 'Anomaly score 0.94 (UEBA baseline deviation)',
      value: 0.94,
      contribution: 0.14,
      weight: 0.15,
    },
    {
      factor: 'upstream_risk',
      label: 'Affected user is in elevated-risk cohort',
      value: 0.78,
      contribution: 0.08,
      weight: 0.10,
    },
    {
      factor: 'ioc_density',
      label: '3 distinct malicious IOCs in single event',
      value: 0.85,
      contribution: 0.06,
      weight: 0.07,
    },
  ],
  ledgerRunId: 'run-mock-c2-beacon-investigation',
};

// ─── Sections ─────────────────────────────────────────────────────────────────

function Section({ title, action, children }: { title: string; action?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="bg-gray-900/60 border border-gray-800/60 rounded-xl p-5">
      <div className="mb-4 flex items-center justify-between gap-3">
        <h3 className="text-xs font-semibold text-gray-400 uppercase tracking-wider">{title}</h3>
        {action}
      </div>
      {children}
    </div>
  );
}

async function copyRawEvent(json: string) {
  try {
    await navigator.clipboard.writeText(json);
    toast.success('Raw event data copied');
  } catch {
    toast.error('Could not copy raw event data. Select and copy the JSON manually.');
  }
}

function Field({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-start gap-4">
      <span className="text-xs text-gray-500 w-32 shrink-0 pt-0.5">{label}</span>
      <span className="text-sm text-gray-200">{value}</span>
    </div>
  );
}

function IOCBadge({ type, value, malicious }: { type: string; value: string; malicious?: boolean }) {
  return (
    <div className={clsx(
      'flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-mono',
      malicious
        ? 'bg-red-500/10 border border-red-500/20 text-red-300'
        : 'bg-gray-800/60 border border-gray-700/60 text-gray-300'
    )}>
      <span className={clsx(
        'px-1.5 py-0.5 rounded text-xs font-bold uppercase',
        malicious ? 'bg-red-500/20 text-red-400' : 'bg-gray-700 text-gray-400'
      )}>
        {type}
      </span>
      <span className="truncate max-w-xs">{value}</span>
      {malicious && <span className="ml-auto text-red-400 shrink-0 text-[10px] font-semibold uppercase tracking-wide">malicious</span>}
    </div>
  );
}

// ─── Detection Confidence ─────────────────────────────────────────────────────

function ConfidenceChip({ label, score }: { label: ConfidenceLabel; score?: number }) {
  const cfg = CONFIDENCE_CONFIG[label];
  // `score` is already the canonical 0-100 integer (see `normalizeAlert`).
  // This multiplied it by 100 and printed a real confidence of 21 as "2100%",
  // which the Investigation Rail was rendering correctly as "21/100" on the
  // same page. Rendered as `N/100` rather than a percentage because the value
  // is not a probability that the verdict is correct.
  const points = typeof score === 'number' ? Math.round(score) : null;
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded ring-1 ring-inset',
        cfg.badge,
      )}
      title={cfg.description}
    >
      <span className={clsx('w-2 h-2 rounded-full', cfg.dot)} />
      {cfg.label}
      {points !== null && (
        <span className="opacity-70 font-mono">{`· ${points}/100`}</span>
      )}
    </span>
  );
}

/** `+0.20` / `−0.30`, never `+-0.30`. Matches the narrative builder's glyphs. */
function signedContribution(contribution: number): string {
  const sign = contribution < 0 ? '\u2212' : '+';
  return `${sign}${Math.abs(contribution).toFixed(2)}`;
}

function ConfidenceFactorBar({ factor }: { factor: ConfidenceFactor }) {
  // A factor can push the score down as well as up. The magnitude drives the
  // bar width and the sign drives its colour, so a negative factor reads as
  // "this argued against the verdict" rather than as an empty bar: clamping
  // the signed ratio to [0, 1] rendered every negative factor at zero width.
  const magnitude = Math.min(1, Math.abs(factor.contribution) / Math.max(factor.weight, 0.001));
  const widthPct = Math.round(magnitude * 100);
  const negative = factor.contribution < 0;
  return (
    <div>
      <div className="flex items-baseline justify-between gap-3 mb-1">
        <span className="text-sm text-gray-200">{factor.label}</span>
        <span className="text-xs font-mono text-gray-500 shrink-0">
          {`${signedContribution(factor.contribution)} / ${factor.weight.toFixed(2)}`}
        </span>
      </div>
      <div className="h-1.5 bg-gray-800 rounded overflow-hidden">
        <div
          className={clsx('h-full', negative ? 'bg-red-500/70' : 'bg-emerald-500/70')}
          style={{ width: `${widthPct}%` }}
          aria-hidden="true"
        />
      </div>
      <div className="text-[10px] text-gray-600 uppercase tracking-wider mt-1 font-mono">
        {factor.factor}
      </div>
    </div>
  );
}

function ConfidenceExplainability({
  label,
  score,
  rationale,
  ledgerRunId,
}: {
  label: ConfidenceLabel;
  score?: number;
  rationale: ConfidenceFactor[];
  ledgerRunId?: string;
}) {
  const cfg = CONFIDENCE_CONFIG[label];
  const sortedRationale = [...rationale].sort((a, b) => b.contribution - a.contribution);

  return (
    <Section title="Detection Confidence">
      <div className="space-y-4">
        <div className="flex items-start gap-3">
          <span className={clsx('w-2.5 h-2.5 rounded-full mt-1.5 shrink-0', cfg.dot)} />
          <div className="flex-1">
            <div className="flex items-baseline gap-3">
              <span className="text-sm font-semibold text-gray-100">{cfg.label}</span>
              {typeof score === 'number' && (
                <span className="text-xs font-mono text-gray-500">
                  {`score ${Math.round(score)}/100`}
                </span>
              )}
            </div>
            <p className="text-xs text-gray-500 mt-0.5">{cfg.description}</p>
          </div>
        </div>

        {sortedRationale.length > 0 && (
          <div className="space-y-3 pt-2 border-t border-gray-800/60">
            <p className="text-xs font-medium text-gray-400">
              Why this score
            </p>
            <div className="space-y-3">
              {sortedRationale.map((factor) => (
                <ConfidenceFactorBar key={factor.factor} factor={factor} />
              ))}
            </div>
          </div>
        )}

        {ledgerRunId && (
          <div className="pt-3 border-t border-gray-800/60">
            <LedgerEvidenceChain runId={ledgerRunId} />
          </div>
        )}
      </div>
    </Section>
  );
}

function LedgerEvidenceChain({ runId }: { runId: string }) {
  const { data, error, isLoading } = useSWR(
    ['ledger-events', runId],
    () => ledgerApi.listEvents(runId, { limit: 8 }),
  );

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <p className="text-xs font-medium text-gray-400">Investigation Ledger evidence chain</p>
        <Link
          href={`/investigations/${runId}`}
          className="text-xs text-blue-400 hover:text-blue-300"
        >
          Open full ledger →
        </Link>
      </div>

      {isLoading && (
        <p className="text-xs text-gray-600">Loading evidence chain…</p>
      )}

      {error && !data && (
        <p className="text-xs text-gray-500">
          Evidence chain not yet available for this alert.
        </p>
      )}

      {data && data.items.length === 0 && (
        <p className="text-xs text-gray-500">
          No ledger events recorded yet — start an investigation to populate the chain.
        </p>
      )}

      {data && data.items.length > 0 && (
        <ol className="space-y-2">
          {data.items.map((event) => (
            <li key={event.id} className="flex gap-3">
              <div className="flex flex-col items-center shrink-0 pt-1">
                <span className="w-1.5 h-1.5 bg-blue-500 rounded-full" />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-baseline gap-2">
                  <span className="text-[10px] font-mono text-gray-600 shrink-0">
                    #{event.seq}
                  </span>
                  <span className="text-xs font-mono text-blue-400 shrink-0">
                    {event.kind}
                  </span>
                  <span className="text-xs text-gray-200 truncate">
                    {event.summary}
                  </span>
                </div>
                <div className="text-[10px] text-gray-600 mt-0.5" suppressHydrationWarning>
                  {event.agent} · {format(new Date(event.ts), 'HH:mm:ss')}
                </div>
              </div>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

// ─── AI Investigation Panel ───────────────────────────────────────────────────

type InvestigationLaunch =
  | { phase: 'pending' }
  | { phase: 'rejected'; message: string }
  | { phase: 'unknown' }
  | { phase: 'created'; href: string; label: string; confirmed: boolean };

// Keep both steps outside the Overview panel: changing tabs unmounts it.
function useAlertInvestigation(alertId: string) {
  const router = useRouter();
  const [launches, setLaunches] = useState<Record<string, InvestigationLaunch>>({});
  const launch = launches[alertId];
  // Block same-render double clicks and ignore navigation from a previous alert.
  const currentLaunch = useRef<symbol | null>(null);
  useEffect(() => () => { currentLaunch.current = null; }, [alertId]);

  // Investigations are owned by a case, not by a bare alert: the agent writes
  // its prompts, tool calls and rationale into that case's ledger, and the case
  // workspace is where they are rendered and replayed. So promote the alert to
  // a case, launch the real run, and hand the analyst to the surface that can
  // actually show it.
  //
  // This previously called `POST /api/v1/agents/investigate`, a route that
  // exists on no backend. The 404 was caught and the catch block rendered a
  // hardcoded "Advanced Persistent Threat - High Confidence" verdict naming a
  // specific IP, a specific C2 domain and three pending response actions, with
  // status 'completed' and no disclaimer. A security product must never invent
  // a finding about a customer's environment.
  const startInvestigation = async (alert: Alert) => {
    if (currentLaunch.current || (launch && launch.phase !== 'rejected')) return;
    const token = Symbol();
    currentLaunch.current = token;
    const update = (next: InvestigationLaunch) =>
      setLaunches((current) => ({ ...current, [alertId]: next }));
    update({ phase: 'pending' });
    const { title: alertTitle, severity: alertSeverity } = alert;
    let createdCase;
    try {
      // `alertIds` is the part that matters. The API reads it to load the
      // alerts' real `raw_event` payloads and sends those to the agent as
      // `raw_alert`; it used to forward only the string below, so the
      // forensic agent reasoned over a restated headline while auto-triage --
      // the same agent, the other entry point -- got the whole event.
      createdCase = await casesApi.create({
        title: alertTitle ? `Investigation — ${alertTitle}` : `Investigation — alert ${alertId}`,
        description: alertTitle ? `Opened from alert: ${alertTitle}` : `Opened from alert ${alertId}`,
        alertIds: [alertId],
        // Omitting this let the server default to `medium`, so a critical
        // alert opened a medium case. The same mapping the promotion modal
        // uses, because cases have no `info` tier.
        severity: alertSeverity ? alertSeverityToCaseSeverity(alertSeverity) : undefined,
      });
    } catch (err) {
      // A missing response does not prove the insert was rolled back.
      if (err instanceof ApiError && [400, 401, 403, 404, 422, 429].includes(err.status)) {
        if (currentLaunch.current === token) currentLaunch.current = null;
        update({ phase: 'rejected', message: err.message });
      } else {
        update({ phase: 'unknown' });
      }
      return;
    }
    // CaseResponse.id is a UUID; normalizeCase stringifies malformed IDs too.
    if (typeof createdCase?.id !== 'string' || !/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(createdCase.id)) {
      update({ phase: 'unknown' });
      return;
    }

    // The case already exists. If the launch acknowledgement is lost, the
    // run may also exist: hand off to the ledger instead of repeating either POST.
    const href = `/cases/${createdCase.id}?tab=ledger`;
    const label = typeof createdCase.caseNumber === 'string' && createdCase.caseNumber.trim()
      ? createdCase.caseNumber : createdCase.id;
    try {
      await casesApi.investigate(createdCase.id, 'Opened from the alert detail view by an analyst.');
    } catch {
      update({ phase: 'created', href, label, confirmed: false });
      return;
    }
    update({ phase: 'created', href, label, confirmed: true });
    if (currentLaunch.current === token) router.push(href);
  };
  return { launch, startInvestigation };
}

function AIInvestigation({
  alert, launch, startInvestigation,
}: { alert: Alert } & ReturnType<typeof useAlertInvestigation>) {
  if (launch?.phase === 'created') {
    return (
      <div role={launch.confirmed ? 'status' : 'alert'} className="py-6 text-sm text-gray-300">
        <p>{launch.confirmed
          ? 'Investigation requested.'
          : 'Case created. Could not confirm whether the investigation started. Check the ledger before starting another run.'}</p>
        <Link className="text-blue-400 underline" href={launch.href}>Open {launch.label} ledger</Link>
      </div>
    );
  }
  if (launch?.phase === 'unknown') {
    return (
      <div role="alert" className="py-6 text-sm text-gray-300">
        Could not confirm whether a case was created.{' '}
        <Link className="text-blue-400 underline" href="/cases">Check cases</Link> before trying again.
      </div>
    );
  }

  const isRunning = launch?.phase === 'pending';
  return (
    <div className="py-6">
      <p className="text-sm text-gray-400 mb-1">Agent investigation</p>
      <p className="text-xs text-gray-600 mb-4">
        Promotes this alert to a case and runs the agent against it. Every prompt, tool call and
        piece of cited evidence is written to that case&apos;s ledger, where the run can be replayed
        step by step. You&apos;ll be taken to the case when it starts.
      </p>

      {launch?.phase === 'rejected' && (
        <div role="alert" className="mb-4 rounded-lg border border-red-900/60 bg-red-950/40 px-3 py-2 text-xs text-red-300">
          {launch.message}
        </div>
      )}

      <button
        onClick={() => void startInvestigation(alert)}
        disabled={isRunning}
        className="bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium px-6 py-2 rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
      >
        {isRunning ? (
          <span className="flex items-center gap-2">
            <span className="w-3 h-3 border-2 border-white/30 border-t-white rounded-full animate-spin" />
            Starting investigation...
          </span>
        ) : (
          'Start AI investigation'
        )}
      </button>
    </div>
  );
}

// ─── Analyst Override Panel — Tier 1.5 feedback loop ────────────────────────
//
// When the AI agent gets a verdict wrong, the analyst clicks the corrected
// verdict here. The override:
//   1. updates the alert's ``disposition`` server-side
//   2. is persisted to ``aisoc_institutional_memory`` so future investigations
//      of similar alerts pull this up
//   3. surfaces *retroactive candidates* — past alerts that share the same
//      coarse signature (category + connector + primary MITRE technique) and
//      would now flip disposition. The analyst can bulk-apply with one click.
//
// This is the single highest-leverage learning loop in the platform: every
// override = one teaching moment that re-grades the past *and* improves the
// future. Without this UI, the backend pipeline is invisible to the SOC.

const VERDICT_OPTIONS: Array<{
  value: AnalystVerdict;
  label: string;
  description: string;
  badge: string;
}> = [
  {
    value: 'true_positive',
    label: 'True Positive',
    description: 'Real threat — the AI got it right or under-called it',
    badge: 'bg-red-500/10 text-red-300 ring-red-500/30',
  },
  {
    value: 'false_positive',
    label: 'False Positive',
    description: 'Not a threat — the AI over-called it',
    badge: 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/30',
  },
  {
    value: 'benign',
    label: 'Benign',
    description: 'Expected behaviour — suppress for the same signature in future',
    badge: 'bg-sky-500/10 text-sky-300 ring-sky-500/30',
  },
  {
    value: 'escalate',
    label: 'Escalate',
    description: 'Needs human follow-up beyond what the agent can do',
    badge: 'bg-amber-500/10 text-amber-300 ring-amber-500/30',
  },
];

const VERDICT_LABEL: Record<AnalystVerdict, string> = {
  true_positive: 'True Positive',
  false_positive: 'False Positive',
  benign: 'Benign',
  escalate: 'Escalate',
};

function AnalystOverridePanel({
  alert,
  onMutate,
}: {
  alert: Alert;
  onMutate: () => void;
}) {
  const currentDisposition = alert.disposition ?? null;
  const [verdict, setVerdict] = useState<AnalystVerdict | null>(null);
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [candidates, setCandidates] = useState<RedispositionCandidate[]>([]);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [applying, setApplying] = useState(false);
  const [memoryKey, setMemoryKey] = useState<string | null>(null);

  const submit = async () => {
    if (!verdict) return;
    setSubmitting(true);
    try {
      const resp = await feedbackApi.submitOverride({
        alert_id: alert.id,
        // We record the AI's confidence band as the original_verdict — it's
        // the most honest summary of what the AI thought before the analyst
        // intervened. Falls back to "unverified" when the AI never produced
        // a labelled output.
        original_verdict:
          currentDisposition ??
          alert.confidenceLabel ??
          'unverified',
        corrected_verdict: verdict,
        reason: reason.trim() || undefined,
      });
      setCandidates(resp.redisposition_candidates);
      setMemoryKey(resp.memory_key);
      // Pre-select every candidate; the analyst opts *out* by unchecking.
      setSelectedIds(new Set(resp.redisposition_candidates.map((c) => c.alert_id)));
      toast.success(
        resp.redisposition_candidates.length > 0
          ? `Recorded — ${resp.redisposition_candidates.length} similar past alerts found`
          : 'Recorded — institutional memory updated',
      );
      onMutate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to submit override');
    } finally {
      setSubmitting(false);
    }
  };

  const applyAll = async () => {
    if (!verdict || selectedIds.size === 0) return;
    setApplying(true);
    try {
      const ids = Array.from(selectedIds);
      const token = await computeRedispositionToken(ids, verdict);
      const resp = await feedbackApi.applyRedisposition({
        alert_ids: ids,
        new_disposition: verdict,
        confirmation_token: token,
      });
      toast.success(
        `Re-dispositioned ${resp.updated} past alert${resp.updated === 1 ? '' : 's'}`,
      );
      // Drop applied candidates from the panel so we don't bulk-apply twice.
      setCandidates((prev) =>
        prev.filter((c) => !selectedIds.has(c.alert_id)),
      );
      setSelectedIds(new Set());
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to apply re-disposition');
    } finally {
      setApplying(false);
    }
  };

  const toggle = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectAll = () => {
    setSelectedIds(new Set(candidates.map((c) => c.alert_id)));
  };
  const clearAll = () => setSelectedIds(new Set());

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium text-gray-300">
            Was the AI right?
          </p>
          <p className="text-[11px] text-gray-500 mt-0.5">
            Your correction is written to institutional memory and re-grades
            similar past alerts.
          </p>
        </div>
        {currentDisposition && (
          <span className="text-[10px] uppercase tracking-wider text-gray-500 shrink-0">
            current ·{' '}
            <span className="text-gray-300">
              {VERDICT_LABEL[currentDisposition as AnalystVerdict] ??
                currentDisposition}
            </span>
          </span>
        )}
      </div>

      <div className="grid grid-cols-2 gap-2">
        {VERDICT_OPTIONS.map((opt) => {
          const active = verdict === opt.value;
          return (
            <button
              key={opt.value}
              type="button"
              onClick={() => setVerdict(opt.value)}
              className={clsx(
                'text-left p-2.5 rounded-md ring-1 transition-colors',
                active
                  ? `${opt.badge} ring-inset`
                  : 'bg-gray-900/40 text-gray-300 ring-gray-800 hover:bg-gray-900/80 hover:ring-gray-700',
              )}
            >
              <div className="text-xs font-medium">{opt.label}</div>
              <div
                className={clsx(
                  'text-[10px] mt-0.5 leading-snug',
                  active ? 'opacity-90' : 'text-gray-500',
                )}
              >
                {opt.description}
              </div>
            </button>
          );
        })}
      </div>

      <div>
        <label className="text-[11px] text-gray-500 block mb-1">
          Reason (optional, surfaced in institutional memory)
        </label>
        <textarea
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="e.g. matches our weekly vuln-scanner sweep — known benign"
          rows={2}
          className="w-full bg-gray-900/60 border border-gray-800 rounded-md px-2.5 py-1.5 text-xs text-gray-200 placeholder-gray-600 focus:outline-none focus:border-blue-500 resize-none"
        />
      </div>

      <button
        type="button"
        onClick={submit}
        disabled={!verdict || submitting}
        className={clsx(
          'w-full text-sm font-medium px-3 py-2 rounded-md transition-colors',
          !verdict || submitting
            ? 'bg-gray-800 text-gray-500 cursor-not-allowed'
            : 'bg-blue-600 hover:bg-blue-500 text-white',
        )}
      >
        {submitting ? 'Recording…' : 'Record correction'}
      </button>

      {memoryKey && (
        <p className="text-[10px] text-gray-500 font-mono break-all">
          memory key · {memoryKey}
        </p>
      )}

      {candidates.length > 0 && (
        <div className="space-y-2 pt-3 border-t border-gray-800">
          <div className="flex items-center justify-between gap-2">
            <div>
              <p className="text-xs font-medium text-amber-300">
                {candidates.length} past alert
                {candidates.length === 1 ? '' : 's'} match this signature
              </p>
              <p className="text-[10px] text-gray-500 mt-0.5">
                Apply &ldquo;{verdict ? VERDICT_LABEL[verdict] : ''}&rdquo; to
                everything still selected.
              </p>
            </div>
            <div className="flex items-center gap-1.5 text-[10px]">
              <button
                type="button"
                onClick={selectAll}
                className="text-blue-400 hover:text-blue-300"
              >
                all
              </button>
              <span className="text-gray-700">·</span>
              <button
                type="button"
                onClick={clearAll}
                className="text-gray-400 hover:text-gray-300"
              >
                none
              </button>
            </div>
          </div>

          <div className="max-h-56 overflow-y-auto space-y-1 pr-1">
            {candidates.map((c) => {
              const checked = selectedIds.has(c.alert_id);
              return (
                <label
                  key={c.alert_id}
                  className={clsx(
                    'flex items-start gap-2 p-2 rounded-md ring-1 cursor-pointer transition-colors',
                    checked
                      ? 'bg-blue-500/5 ring-blue-500/40'
                      : 'bg-gray-900/40 ring-gray-800 hover:bg-gray-900/80',
                  )}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggle(c.alert_id)}
                    className="mt-0.5 accent-blue-500"
                  />
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-0.5">
                      <span className="text-[10px] uppercase tracking-wider text-gray-500">
                        {c.severity}
                      </span>
                      <span className="text-[10px] text-gray-600">·</span>
                      <span className="text-[10px] text-gray-500" suppressHydrationWarning>
                        {format(new Date(c.event_time), 'MMM d, HH:mm')}
                      </span>
                      {c.current_disposition && (
                        <>
                          <span className="text-[10px] text-gray-600">·</span>
                          <span className="text-[10px] text-gray-500">
                            was{' '}
                            <span className="text-gray-300">
                              {VERDICT_LABEL[
                                c.current_disposition as AnalystVerdict
                              ] ?? c.current_disposition}
                            </span>
                          </span>
                        </>
                      )}
                    </div>
                    <Link
                      href={`/alerts/${c.alert_id}`}
                      onClick={(e) => e.stopPropagation()}
                      className="text-xs text-gray-200 hover:text-blue-300 line-clamp-2 leading-snug block"
                    >
                      {c.title}
                    </Link>
                  </div>
                </label>
              );
            })}
          </div>

          <button
            type="button"
            onClick={applyAll}
            disabled={selectedIds.size === 0 || applying}
            className={clsx(
              'w-full text-xs font-medium px-3 py-2 rounded-md transition-colors',
              selectedIds.size === 0 || applying
                ? 'bg-gray-800 text-gray-500 cursor-not-allowed'
                : 'bg-amber-500/20 text-amber-200 hover:bg-amber-500/30 ring-1 ring-amber-500/30',
            )}
          >
            {applying
              ? 'Applying…'
              : `Re-disposition ${selectedIds.size} alert${
                  selectedIds.size === 1 ? '' : 's'
                }`}
          </button>
        </div>
      )}
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────────

// Survive leaving and reopening the same alert while a request is pending.
// This is a console-instance guard, not cross-tab or server-side locking.
const pendingStatusOperations = new Map<string, Promise<void>>();

function isAlertNotFound(error: unknown): error is ApiError {
  return error instanceof ApiError && error.status === 404;
}

function isNewerTimestamp(left: string, right: string): boolean {
  const leftMs = Date.parse(left);
  const rightMs = Date.parse(right);
  if (!Number.isFinite(leftMs) || !Number.isFinite(rightMs)) return false;
  if (leftMs !== rightMs) return leftMs > rightMs;
  // Server datetimes can have microsecond precision. Date.parse truncates
  // that precision, so compare the fractional second when millis tie.
  const fraction = /\.(\d+)(?:Z|[+-]\d{2}:\d{2})$/i;
  const a = fraction.exec(left)?.[1] ?? '';
  const b = fraction.exec(right)?.[1] ?? '';
  const width = Math.max(a.length, b.length);
  return a.padEnd(width, '0') > b.padEnd(width, '0');
}

export function AlertDetailView({ alertId }: { alertId: string }) {
  // The bound SWR cache updater and in-flight status write stay with the
  // old record if navigation swaps the alert ID while a PATCH is running.
  return <AlertDetailContent key={alertId} alertId={alertId} />;
}

function AlertDetailContent({ alertId }: { alertId: string }) {
  const [activeTab, setActiveTab] = useState<'overview' | 'timeline' | 'raw'>('overview');
  // Side drawer for the "Explain this alert" structured walkthrough
  // (`POST /api/v1/explain`). Kept local to the detail view because it
  // only makes sense while a single alert is on screen.
  const [explainOpen, setExplainOpen] = useState(false);
  const investigation = useAlertInvestigation(alertId);
  // Alert→case promotion modal (issue #293). Opened from the header
  // "Create Case" affordance; lets the analyst spin up a new case or attach
  // the alert to an existing one before running a playbook.
  const [createCaseOpen, setCreateCaseOpen] = useState(false);

  // Keep one status operation in flight, including the read before retry.
  const inFlight = useRef(false);
  const mounted = useRef(false);
  const latestRead = useRef(0);
  const confirmedRead = useRef<{ sequence: number; data?: Alert }>({ sequence: 0 });
  const missing = useRef<ApiError | null>(null);
  const absenceEpoch = useRef(0);
  const [statusPhase, setStatusPhase] = useState<'checking' | 'saving' | null>(null);
  const [awaitingPrevious, setAwaitingPrevious] = useState(() => pendingStatusOperations.get(alertId));
  const [failure, setFailure] = useState<{
    target: Alert['status'];
    phase: 'checking' | 'saving';
    message: string;
  } | null>(null);
  const [statusNotFound, setStatusNotFound] = useState<ApiError | null>(null);

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  const markMissing = (error: ApiError) => {
    missing.current = error;
    absenceEpoch.current++;
    setStatusNotFound(error);
  };

  const readCurrent = async () => {
    const read = ++latestRead.current;
    try {
      const current = await alertsApi.get(alertId);
      if (current.id !== alertId) throw new Error('The server returned a different alert.');
      if (read <= confirmedRead.current.sequence) {
        if (missing.current) throw missing.current;
        return confirmedRead.current.data ?? current;
      }
      if (mounted.current) {
        confirmedRead.current = { sequence: read, data: current };
        if (missing.current) {
          missing.current = null;
          setStatusNotFound(null);
        }
      }
      return current;
    } catch (error) {
      if (isAlertNotFound(error) && mounted.current && read > confirmedRead.current.sequence) {
        confirmedRead.current = { sequence: read };
        markMissing(error);
      }
      throw error;
    }
  };

  const { data: alert, error, isLoading, mutate } = useSWR(
    ['alert', alertId],
    readCurrent,
    {
      fallbackData: demoFallback({ ...MOCK_ALERT, id: alertId }),
      shouldRetryOnError: (failure: unknown) => !isAlertNotFound(failure),
    },
  );

  useEffect(() => {
    if (!awaitingPrevious) return;
    let cancelled = false;
    void awaitingPrevious.then(async () => {
      if (cancelled) return;
      // The prior mounted view did not put its result into this view's cache.
      // Read the authoritative result before allowing another change.
      await mutate().catch(() => undefined);
      if (!cancelled) setAwaitingPrevious(undefined);
    });
    return () => { cancelled = true; };
  }, [awaitingPrevious, mutate]);

  const save = async (target: Alert['status'], confirmCurrent: boolean) => {
    if (inFlight.current || !alert || missing.current || awaitingPrevious) return;
    const pending = pendingStatusOperations.get(alertId);
    if (pending) {
      setAwaitingPrevious(pending);
      return;
    }
    setFailure(null);
    if (!confirmCurrent && target === alert.status) return;

    inFlight.current = true;
    let settle!: () => void;
    pendingStatusOperations.set(alertId, new Promise<void>((resolve) => { settle = resolve; }));
    // A definitive 404 invalidates this operation, even if a newer read
    // brings the detail view back before the old PATCH completes.
    const epoch = absenceEpoch.current;
    const canComplete = () => mounted.current && absenceEpoch.current === epoch;
    let phase: 'checking' | 'saving' = confirmCurrent ? 'checking' : 'saving';
    setStatusPhase(phase);
    try {
      if (confirmCurrent) {
        // A failed response doesn't prove the PATCH didn't commit. Repeating
        // it could rewrite resolution time and the audit record.
        const current = await readCurrent();
        if (!canComplete()) return;
        await mutate(current, { revalidate: false });
        if (!canComplete() || current.status === target) return;
        phase = 'saving';
        setStatusPhase(phase);
      }

      const saved = await alertsApi.update(alertId, { status: target });
      if (!canComplete()) return;
      if (saved.id !== alertId) throw new Error('The server returned a different alert.');
      // PATCH returns the smaller AlertResponse. Keep the detail-only
      // evidence in the current cache, including any newer GET's fields.
      await mutate((current) => {
        if (!current || current.id !== alertId || isNewerTimestamp(current.updatedAt, saved.updatedAt)) {
          return current;
        }
        const latest = confirmedRead.current.data;
        if (latest && isNewerTimestamp(latest.updatedAt, saved.updatedAt)) return latest;
        return { ...current, status: saved.status, updatedAt: saved.updatedAt };
      }, { revalidate: false });
    } catch (error) {
      if (!canComplete()) return;
      if (phase === 'saving' && isAlertNotFound(error)) {
        // A GET that began before this 404 cannot prove the alert exists now.
        confirmedRead.current = { sequence: latestRead.current };
        markMissing(error);
      } else {
        setFailure({
          target,
          phase,
          message: error instanceof Error ? error.message : 'Please try again.',
        });
      }
    } finally {
      pendingStatusOperations.delete(alertId);
      settle();
      inFlight.current = false;
      if (mounted.current) setStatusPhase(null);
    }
  };

  const unavailable = statusNotFound ?? error;
  if (unavailable) {
    const missing = isAlertNotFound(unavailable);
    return (
      <ErrorState
        title={missing ? 'Alert not found' : 'Couldn’t load the alert'}
        description={missing ? 'This alert is no longer available.' : 'Retry to load this alert again.'}
        error={unavailable}
        onRetry={missing ? undefined : () => void mutate()}
        action={<Link href="/alerts" className="text-sm text-blue-400 underline">Back to alerts</Link>}
      />
    );
  }

  if (isLoading || !alert) {
    return (
      <div className="flex items-center justify-center h-64 text-gray-500 animate-pulse">
        Loading alert...
      </div>
    );
  }

  const sevCfg = SEVERITY_CONFIG[alert.severity];
  const stsCfg = STATUS_CONFIG[alert.status as keyof typeof STATUS_CONFIG] || STATUS_CONFIG.new;
  const rawEventJson = activeTab === 'raw' && alert.rawEvent
    ? JSON.stringify(alert.rawEvent, null, 2)
    : undefined;

  return (
    <div className="space-y-5 max-w-6xl">
      {/* Breadcrumb */}
      <div className="flex items-center gap-2 text-xs text-gray-500">
        <Link href="/alerts" className="hover:text-gray-300">Alerts</Link>
        <span>›</span>
        <span className="text-gray-300">{alert.id}</span>
      </div>

      {/* Header */}
      <div className="flex items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 mb-1 flex-wrap">
            <span className={clsx('inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded ring-1 ring-inset', sevCfg.badge)}>
              <span className={clsx('w-2 h-2 rounded-full', sevCfg.dot)} />
              {sevCfg.label}
            </span>
            <span className={clsx('inline-flex px-2.5 py-1 text-xs font-medium rounded ring-1 ring-inset', stsCfg.badge)}>
              {stsCfg.label}
            </span>
            {alert.confidenceLabel && (
              <ConfidenceChip
                label={alert.confidenceLabel}
                score={alert.confidenceScore}
              />
            )}
            {/* Omitted rather than shown as 0 when nothing scored the alert —
                the same honesty the rail's chip already applied. */}
            {typeof alert.riskScore === 'number' && (
              <span className="text-xs text-gray-500">Risk Score: <span className="text-white font-bold">{alert.riskScore}</span></span>
            )}
          </div>
          <h1 className="text-lg font-semibold text-gray-100">{alert.title}</h1>
          <p className="text-sm text-gray-500 mt-1" suppressHydrationWarning>{alert.source} · {format(new Date(alert.createdAt), 'MMM d, yyyy HH:mm:ss')}</p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <div>
            <select
              aria-label="Alert status"
              value={alert.status}
              disabled={statusPhase !== null || awaitingPrevious !== undefined}
              onChange={(event) => void save(event.target.value as Alert['status'], failure !== null)}
              className="bg-gray-800 border border-gray-700 text-sm text-gray-200 rounded-lg px-3 py-1.5 focus:outline-none focus:border-blue-500 disabled:opacity-50"
            >
              {Object.entries(STATUS_CONFIG).map(([key, cfg]) => (
                <option key={key} value={key}>{cfg.label}</option>
              ))}
            </select>
            {(statusPhase || awaitingPrevious) && (
              <p role="status" className="mt-1 text-xs text-gray-400">
                {awaitingPrevious || statusPhase === 'checking' ? 'Checking current status…' : 'Saving status…'}
              </p>
            )}
            {failure && (
              <div role="alert" className="mt-1 max-w-xs text-xs text-red-300 break-words">
                <p>
                  {failure.phase === 'checking' ? 'Could not verify the current status' : 'Could not save alert status'}: {failure.message}
                </p>
                <button
                  type="button"
                  onClick={() => void save(failure.target, true)}
                  className="mt-1 underline underline-offset-2"
                >
                  Retry status update
                </button>
              </div>
            )}
          </div>
          {/*
            Primary L1/L2 affordance: open the structured "What happened
            and what should I do?" drawer. Placed in the header so it's
            the first thing a triaging analyst sees, ahead of the heavier
            Create Case action.
          */}
          <button
            type="button"
            onClick={() => setExplainOpen(true)}
            className="bg-purple-600/90 hover:bg-purple-500 text-white text-sm font-medium px-4 py-1.5 rounded-lg transition-colors inline-flex items-center gap-1.5"
          >
            <svg
              xmlns="http://www.w3.org/2000/svg"
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M12 2a7 7 0 0 0-4 12.74V17a2 2 0 0 0 2 2h4a2 2 0 0 0 2-2v-2.26A7 7 0 0 0 12 2z" />
              <line x1="9" y1="22" x2="15" y2="22" />
            </svg>
            Explain
          </button>
          <button
            type="button"
            onClick={() => setCreateCaseOpen(true)}
            className="bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium px-4 py-1.5 rounded-lg transition-colors"
          >
            Create Case
          </button>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-1 border-b border-gray-800">
        {(['overview', 'timeline', 'raw'] as const).map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className={clsx(
              'px-4 py-2 text-sm font-medium capitalize transition-colors border-b-2 -mb-px',
              activeTab === tab
                ? 'text-blue-400 border-blue-400'
                : 'text-gray-500 border-transparent hover:text-gray-300'
            )}
          >
            {tab}
          </button>
        ))}
      </div>

      {/* Content */}
      {activeTab === 'overview' && (
        <div className="grid grid-cols-3 gap-4">
          {/* Left column - 2/3 */}
          <div className="col-span-2 space-y-4">
            {/*
              Ambient Copilot — quick contextual AI buttons. Backed by the
              `services/agents` `/api/v1/contextual` endpoints. We pass a
              compact snapshot of the alert (no rawEvent blob) so the LLM has
              grounding without ballooning token usage.
            */}
            <ContextualActions
              page="alerts"
              entityId={alert.id}
              entity={{
                title: alert.title,
                description: alert.description,
                severity: alert.severity,
                status: alert.status,
                source: alert.source,
                source_ref: alert.sourceRef,
                risk_score: alert.riskScore,
                tags: alert.tags,
                mitre_attack: alert.mitreAttack,
                iocs: alert.iocs,
                created_at: alert.createdAt,
              }}
              eyebrow="Ask AiSOC about this alert"
            />

            <Section title="Description">
              <p className="text-sm text-gray-300 leading-relaxed">{alert.description}</p>
            </Section>

            {alert.confidenceLabel && (
              <ConfidenceExplainability
                label={alert.confidenceLabel}
                score={alert.confidenceScore}
                rationale={alert.confidenceRationale ?? []}
                ledgerRunId={alert.ledgerRunId}
              />
            )}

            <Section title="Details">
              <div className="space-y-3">
                <Field label="Source" value={alert.source} />
                <Field label="Source Ref" value={alert.sourceRef || '—'} />
                <Field label="Tenant" value={alert.tenantId} />
                <Field label="Assignee" value={alert.assignee || <span className="text-gray-500">Unassigned</span>} />
                <Field label="Created" value={<span suppressHydrationWarning>{format(new Date(alert.createdAt), 'MMM d, yyyy HH:mm:ss')}</span>} />
                {alert.resolvedAt && (
                  <Field label="Resolved" value={<span suppressHydrationWarning>{format(new Date(alert.resolvedAt), 'MMM d, yyyy HH:mm:ss')}</span>} />
                )}
                {alert.tags && alert.tags.length > 0 && (
                  <Field label="Tags" value={
                    <div className="flex flex-wrap gap-1">
                      {alert.tags.map((tag) => (
                        <span key={tag} className="px-2 py-0.5 bg-gray-800 text-gray-300 text-xs rounded">{tag}</span>
                      ))}
                    </div>
                  } />
                )}
              </div>
            </Section>

            {/* MITRE ATT&CK */}
            {alert.mitreAttack && alert.mitreAttack.length > 0 && (
              <Section title="MITRE ATT&CK">
                <div className="space-y-2">
                  {alert.mitreAttack.map((m, i) => (
                    <div key={i} className="flex items-center gap-3 p-3 bg-purple-500/5 border border-purple-500/20 rounded-lg">
                      <span className="text-xs font-mono text-purple-400 bg-purple-500/10 px-2 py-1 rounded">{m.techniqueId}</span>
                      <div>
                        <div className="text-sm text-gray-200">{m.technique}</div>
                        <div className="text-xs text-gray-500">Tactic: {m.tactic}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </Section>
            )}

            {/* IOCs */}
            {alert.iocs && alert.iocs.length > 0 && (
              <Section title="Indicators of Compromise">
                <div className="space-y-2">
                  {alert.iocs.map((ioc, i) => (
                    <IOCBadge key={i} {...ioc} />
                  ))}
                </div>
              </Section>
            )}
          </div>

          {/* Right column - 1/3 */}
          <div className="space-y-4">
            <Section title="AI Investigation">
              <AIInvestigation alert={alert} {...investigation} />
            </Section>

            <Section title="Verdict & feedback">
              <AnalystOverridePanel alert={alert} onMutate={mutate} />
            </Section>

            <Section title="AI agent?">
              <AgentVerdict alertId={alert.id} />
            </Section>
          </div>
        </div>
      )}

      {activeTab === 'timeline' && (
        <Section title="Event Timeline">
          <div className="space-y-4">
            {[
              { time: alert.createdAt, type: 'alert_created', title: 'Alert Created', desc: `Alert ingested from ${alert.source}` },
              { time: alert.updatedAt, type: 'status_change', title: 'Status Updated', desc: `Status changed to ${alert.status}` },
            ].map((event, i) => (
              <div key={i} className="flex gap-4">
                <div className="flex flex-col items-center">
                  <div className="w-2 h-2 bg-blue-500 rounded-full mt-1.5 shrink-0" />
                  {i < 1 && <div className="w-px flex-1 bg-gray-800 mt-1" />}
                </div>
                <div className="pb-4">
                  <div className="text-sm font-medium text-gray-200">{event.title}</div>
                  <div className="text-xs text-gray-500 mt-0.5">{event.desc}</div>
                  <div className="text-xs text-gray-600 mt-1" suppressHydrationWarning>{format(new Date(event.time), 'MMM d, yyyy HH:mm:ss')}</div>
                </div>
              </div>
            ))}
          </div>
        </Section>
      )}

      {activeTab === 'raw' && (
        <Section
          title="Raw Event Data"
          action={rawEventJson !== undefined && (
            <button
              type="button"
              aria-label="Copy raw event data"
              title="Copy raw event data"
              onClick={() => void copyRawEvent(rawEventJson)}
              className="shrink-0 rounded-md p-2 text-gray-400 hover:bg-gray-800 hover:text-gray-200 focus-visible:outline-2 focus-visible:outline-blue-400"
            >
              <Copy className="h-4 w-4" aria-hidden="true" />
            </button>
          )}
        >
          {alert.wazuhLocator && Object.keys(alert.wazuhLocator).length > 0 && (
              <div className="mb-3 rounded-md border border-border bg-muted/40 p-3 text-xs">
                <div className="mb-2 font-semibold text-foreground">
                  Find this event in the source console
                </div>
                <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 font-mono">
                  {Object.entries(alert.wazuhLocator)
                    .filter(([k]) => k !== 'full_log')
                    .map(([k, v]) => (
                      <div key={k} className="contents">
                        <dt className="text-muted-foreground">{k}</dt>
                        <dd className="break-all select-all">{String(v)}</dd>
                      </div>
                    ))}
                </dl>
                {typeof alert.wazuhLocator.full_log === 'string' && (
                  <details className="mt-2">
                    <summary className="cursor-pointer text-muted-foreground">full_log</summary>
                    <pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded bg-background p-2 select-all">
                      {alert.wazuhLocator.full_log}
                    </pre>
                  </details>
                )}
              </div>
            )}
          <pre className="text-xs text-gray-400 font-mono bg-gray-950/60 rounded-lg p-4 overflow-x-auto">
            {rawEventJson ?? JSON.stringify({ message: 'Raw event data not available for this alert.' }, null, 2)}
          </pre>
        </Section>
      )}

      {/*
        Explain drawer is mounted at the root of the detail view so it
        can overlay tabs without unmounting on tab switch. It only fires
        a network call when `open` flips true (see useEffect inside).
      */}
      <ExplainDrawer
        open={explainOpen}
        onClose={() => setExplainOpen(false)}
        alert={alert}
      />

      <CreateCaseModal
        open={createCaseOpen}
        onClose={() => setCreateCaseOpen(false)}
        alert={alert}
      />
    </div>
  );
}
