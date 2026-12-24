/**
 * ThreatInformedView: asks for a profile before ranking, saves it, and shows
 * the ranking with its blind spot stated.
 */
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const api = vi.hoisted(() => ({ profile: vi.fn(), saveProfile: vi.fn(), gaps: vi.fn() }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, threatInformedApi: api };
});

import { ThreatInformedView } from './ThreatInformedView';

const VOCAB = {
  sectors: ['finance', 'government', 'private_sector'],
  countries: [
    { code: 'US', name: 'United States', continent: 'NA' },
    { code: 'GB', name: 'United Kingdom', continent: 'EU' },
  ],
};
const RANKED = {
  profile: { sectors: ['finance'], countries: ['US'] },
  groups_total: 178,
  groups_without_sector_or_country: 90,
  relevant_groups: [{ id: 'G0032', name: 'Lazarus Group', weight: 2, sectors: ['finance'], countries: ['US'] }],
  summary: { techniques_used: 40, techniques_with_executable_rule: 30, gaps: 10, weighted_coverage: 0.71 },
  techniques: [{ id: 'T1027.002', name: 'Software Packing', tactics: ['defense-evasion'], score: 2, groups: ['Lazarus Group'], executable_rules: 0 }],
  sources: {},
  note: 'A technique score orders the work and is not a likelihood.',
};

function renderView() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <ThreatInformedView />
    </SWRConfig>,
  );
}

beforeEach(() => Object.values(api).forEach((fn) => fn.mockReset()));

describe('ThreatInformedView', () => {
  it('asks for a profile instead of showing an empty ranking', async () => {
    api.profile.mockResolvedValue({ profile: null, vocabulary: VOCAB });
    api.gaps.mockResolvedValue({ ...RANKED, profile: null, techniques: [], note: 'No threat profile is set for this tenant.' });
    renderView();
    expect(await screen.findByText('No threat profile is set for this tenant.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save profile' })).toBeDisabled();
  });

  it('saves the sectors and countries chosen', async () => {
    api.profile.mockResolvedValue({ profile: null, vocabulary: VOCAB });
    api.gaps.mockResolvedValue({ ...RANKED, profile: null, techniques: [] });
    api.saveProfile.mockResolvedValue({ profile: { sectors: ['finance'], countries: ['GB'] }, vocabulary: VOCAB });
    renderView();
    await userEvent.click(await screen.findByRole('button', { name: 'Finance' }));
    await userEvent.type(screen.getByLabelText('Countries you operate in'), 'king');
    await userEvent.click(screen.getByRole('button', { name: 'United Kingdom' }));
    await userEvent.click(screen.getByRole('button', { name: 'Save profile' }));
    expect(api.saveProfile).toHaveBeenCalledWith({ sectors: ['finance'], countries: ['GB'] });
  });

  it('ranks gaps and says which groups it cannot see', async () => {
    api.profile.mockResolvedValue({ profile: { sectors: ['finance'], countries: ['US'] }, vocabulary: VOCAB });
    api.gaps.mockResolvedValue(RANKED);
    renderView();
    expect(await screen.findByText('Software Packing')).toBeInTheDocument();
    expect(screen.getByText(/90 of 178 groups have no recorded sector or country/)).toBeInTheDocument();
    expect(screen.getByText('71%')).toBeInTheDocument();
    expect(screen.getByText('none')).toBeInTheDocument();
  });
});
