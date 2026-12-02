/**
 * MITRE field normalization — both wire shapes, no "[object Object]".
 *
 * The split `mitre_techniques` / `mitre_tactics` fields arrive as bare id
 * strings from older rows and as `{id, name}` objects from the current
 * API (seed_demo ships the latter). The normalizer used to coerce with
 * `String(t)`, which renders an object as the literal "[object Object]"
 * — on the queue's technique chip and in every AttackStory stage — which
 * is exactly how the v24.1.0 release-screenshot review caught it. Locked
 * here through the public list surface for both shapes plus the mixed
 * and malformed cases.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { alertsApi } from './api';

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function respondWithAlert(extra: Record<string, unknown>) {
  const body = {
    alerts: [
      {
        id: 'a1',
        title: 'Encoded PowerShell',
        severity: 'high',
        status: 'new',
        source: 'edr',
        created_at: '2026-12-01T00:00:00Z',
        updated_at: '2026-12-01T00:00:00Z',
        tenant_id: 't1',
        ...extra,
      },
    ],
    total: 1,
    page: 1,
    page_size: 25,
  };
  fetchMock.mockResolvedValue({
    ok: true,
    status: 200,
    statusText: 'OK',
    headers: new Headers({ 'content-type': 'application/json' }),
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response);
}

describe('normalizeAlert — MITRE wire shapes', () => {
  it('maps {id, name} technique/tactic objects to names and ids', async () => {
    respondWithAlert({
      mitre_techniques: [
        { id: 'T1059.001', name: 'PowerShell' },
        { id: 'T1027', name: 'Obfuscated Files' },
      ],
      mitre_tactics: [
        { id: 'TA0002', name: 'Execution' },
        { id: 'TA0005', name: 'Defense Evasion' },
      ],
    });
    const { alerts } = await alertsApi.list({});
    expect(alerts[0].mitreAttack).toEqual([
      { tactic: 'Execution', technique: 'PowerShell', techniqueId: 'T1059.001' },
      { tactic: 'Defense Evasion', technique: 'Obfuscated Files', techniqueId: 'T1027' },
    ]);
  });

  it('keeps supporting bare id strings', async () => {
    respondWithAlert({
      mitre_techniques: ['T1059.001'],
      mitre_tactics: ['Execution'],
    });
    const { alerts } = await alertsApi.list({});
    expect(alerts[0].mitreAttack).toEqual([
      { tactic: 'Execution', technique: 'T1059.001', techniqueId: 'T1059.001' },
    ]);
  });

  it('never renders the literal "[object Object]" from any shape', async () => {
    respondWithAlert({
      mitre_techniques: [
        { id: 'T1486', name: 'Data Encrypted for Impact' },
        'T1021.002',
        { unexpected: true },
      ],
      mitre_tactics: [{ id: 'TA0040', name: 'Impact' }],
    });
    const { alerts } = await alertsApi.list({});
    const rendered = JSON.stringify(alerts[0].mitreAttack);
    expect(rendered).not.toContain('[object Object]');
    expect(alerts[0].mitreAttack?.[0]).toEqual({
      tactic: 'Impact',
      technique: 'Data Encrypted for Impact',
      techniqueId: 'T1486',
    });
    // The malformed third entry degrades to empty strings, not noise.
    expect(alerts[0].mitreAttack?.[2]).toEqual({ tactic: '', technique: '', techniqueId: '' });
  });
});
