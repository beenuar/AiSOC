/**
 * The heatmap's summary says what its technique count is: tags, not detection.
 *
 * A reviewer read the heatmap's "Techniques covered" card as "we have all the
 * techniques covered". The number counts techniques that an enabled rule in the
 * library is tagged with. The Coverage page already calls the same kind of
 * figure "Techniques tagged"; the heatmap said more than the data does.
 */
import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';
import type { DetectionCoverage } from '@/lib/api';

const coverage: DetectionCoverage = {
  tactics: ['execution'],
  cells: [
    { techniqueId: 'T1059', tactic: 'execution', techniqueName: 'Command and Scripting Interpreter', totalRules: 4, activeRules: 4, inactiveRules: 0 },
  ],
  summary: { totalRules: 4, activeRules: 4, inactiveRules: 0, techniques: 1, coveredTechniques: 1 },
  generatedAt: '2027-01-02T00:00:00Z',
};

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, detectionApi: { ...actual.detectionApi, coverage: vi.fn(async () => coverage) } };
});

import { MitreRuleHeatmap } from './MitreRuleHeatmap';

const fresh = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
);

describe('MitreRuleHeatmap summary', () => {
  it('calls its technique count tagged, not covered', async () => {
    render(<MitreRuleHeatmap />, { wrapper: fresh });
    expect(await screen.findByText('Techniques tagged')).toBeInTheDocument();
    expect(screen.queryByText('Techniques covered')).not.toBeInTheDocument();
  });

  it('says a tag is not evidence the rule would catch the technique', async () => {
    render(<MitreRuleHeatmap />, { wrapper: fresh });
    expect(await screen.findByText(/not that it would catch/i)).toBeInTheDocument();
  });
});
