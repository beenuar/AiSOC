import { render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { describe, expect, it, vi } from 'vitest';

import RuleNoisePanel from './RuleNoisePanel';

const noiseMock = vi.hoisted(() => vi.fn());

vi.mock('@/lib/api', () => ({
  __esModule: true,
  tuningApi: { noise: noiseMock },
}));

function renderPanel() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <RuleNoisePanel />
    </SWRConfig>,
  );
}

describe('RuleNoisePanel', () => {
  it('shows each rule with its measured rate and flags suppression candidates', async () => {
    noiseMock.mockResolvedValue({
      window_days: 30,
      total_fires: 28,
      suppression_candidates: 1,
      rules: [
        {
          rule_id: 'r-noisy',
          rule_name: 'Noisy rule',
          fires: 16,
          decided: 13,
          false_positives: 12,
          valid_detections: 0,
          fp_rate: 0.9231,
          last_fired: '2026-12-15T10:00:00Z',
          suppression_candidate: true,
        },
        {
          rule_id: 'wd-bruteforce-auth',
          rule_name: null,
          fires: 12,
          decided: 0,
          false_positives: 0,
          valid_detections: 0,
          fp_rate: null,
          last_fired: null,
          suppression_candidate: false,
        },
      ],
    });
    renderPanel();

    const noisy = await screen.findByTestId('rule-noise-row-r-noisy');
    expect(noisy).toHaveTextContent('92.3%');
    expect(noisy).toHaveTextContent('Suppression candidate');
    const undecided = screen.getByTestId('rule-noise-row-wd-bruteforce-auth');
    expect(undecided).toHaveTextContent('not measured');
    expect(undecided).not.toHaveTextContent('0.0%');
    expect(screen.getByTestId('rule-noise-totals')).toHaveTextContent('28 fires · 1 suppression candidate');
    expect(noiseMock).toHaveBeenCalledWith(30);
  });

  it('says so when no rule fired', async () => {
    noiseMock.mockResolvedValue({ window_days: 30, total_fires: 0, suppression_candidates: 0, rules: [] });
    renderPanel();
    expect(await screen.findByText('No rule raised an alert in this window.')).toBeInTheDocument();
  });
});
