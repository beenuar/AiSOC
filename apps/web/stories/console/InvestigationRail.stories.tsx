/**
 * Investigation rail — Phase 4 flagship baseline.
 *
 * The rail fetches its envelope through SWR, so the story supplies the
 * cache entry for its exact key via SWRConfig fallback — the component
 * runs its real data path against a deterministic envelope (no fetch, no
 * mock module). Covers the glass shell, the story-view AttackStory face,
 * and (via the details envelope) the timeline brush's six plotted events.
 */

import type { Meta, StoryObj } from '@storybook/react-vite';
import { SWRConfig, unstable_serialize } from 'swr';
import { InvestigationRail } from '@/components/alerts/InvestigationRail';
import type { Alert } from '@/lib/api';

function minutesAgo(minutes: number): string {
  return new Date(Date.now() - minutes * 60_000).toISOString();
}

const STORY_ALERT_ID = 'ALT-STORY-1';

const ENVELOPE: Partial<Alert> = {
  id: STORY_ALERT_ID,
  title: 'Encoded PowerShell from Office process',
  description: 'A macro-enabled document spawned an encoded PowerShell command.',
  severity: 'high',
  status: 'investigating',
  source: 'CrowdStrike Falcon',
  createdAt: minutesAgo(95),
  updatedAt: minutesAgo(10),
  tenantId: 'story',
  tags: ['phishing'],
  iocs: [],
  riskScore: 82,
  confidenceScore: 78,
  confidenceLabel: 'high',
  disposition: 'escalate',
  aiScore: 0.74,
  aiSummary:
    'LLM auto-triage verdict: the encoded command decodes to a download cradle reaching a newly registered domain; the parent chain (WINWORD → cmd → powershell) matches macro delivery.',
  triageGroundedness: 0.86,
  mitreAttack: [
    { tactic: 'Execution', technique: 'PowerShell', techniqueId: 'T1059.001' },
    { tactic: 'Defense Evasion', technique: 'Obfuscated Files', techniqueId: 'T1027' },
  ],
  narrative:
    '**High** alert: an Office process on **WIN-FIN-01** spawned PowerShell with an encoded command. The decoded payload reaches **updates.evil-cdn.xyz**, first seen today.',
  relatedEntities: [
    { kind: 'principal', type: 'user', value: 'alice@corp.example', label: 'alice@corp.example' },
    { kind: 'principal', type: 'host', value: 'WIN-FIN-01', label: 'WIN-FIN-01', pivotPath: '/graph?entity=host:WIN-FIN-01' },
    { kind: 'network', type: 'domain', value: 'updates.evil-cdn.xyz', label: 'updates.evil-cdn.xyz' },
    { kind: 'workflow', type: 'case', value: 'CASE-0042', label: 'CASE-0042' },
  ],
  miniTimeline: [
    { id: 'e1', timestamp: minutesAgo(95), title: 'Process created', type: 'process', source: 'audit_log' },
    { id: 'e2', timestamp: minutesAgo(80), title: 'Encoded command decoded', type: 'analysis', source: 'case_timeline' },
    { id: 'e3', timestamp: minutesAgo(64), title: 'DNS resolution observed', type: 'network', source: 'audit_log' },
    { id: 'e4', timestamp: minutesAgo(41), title: 'Alert promoted by fusion', type: 'fusion', source: 'case_timeline' },
    { id: 'e5', timestamp: minutesAgo(25), title: 'Case linked', type: 'case', source: 'case_timeline', actor: 'alice@corp.example' },
    { id: 'e6', timestamp: minutesAgo(10), title: 'Triage verdict recorded', type: 'triage', source: 'case_timeline' },
  ],
  recommendedActions: [
    { priority: 'critical', action: 'Isolate WIN-FIN-01', rationale: 'Active C2 channel to a first-seen domain.', risk: 'Interrupts the finance close if the host is in use.' },
    { priority: 'high', action: 'Revoke alice@corp.example sessions', rationale: 'The macro ran under this identity.' },
  ],
} as Partial<Alert>;

const meta: Meta = {
  title: 'Console/Investigation Rail',
  parameters: { layout: 'padded' },
};

export default meta;

export const GlassRail: StoryObj = {
  render: () => (
    <SWRConfig
      value={{
        fallback: {
          [unstable_serialize(['alerts', STORY_ALERT_ID, 'rail'])]: ENVELOPE,
        },
        revalidateOnMount: false,
        revalidateOnFocus: false,
      }}
    >
      <div className="h-[720px] max-w-md">
        <InvestigationRail alertId={STORY_ALERT_ID} onClose={() => {}} />
      </div>
    </SWRConfig>
  ),
};
