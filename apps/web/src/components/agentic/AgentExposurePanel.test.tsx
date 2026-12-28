import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';

const exposure = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, agenticApi: { exposure: () => exposure() } };
});

import { AgentExposurePanel } from './AgentExposurePanel';

const gpu = {
  value: '198.51.100.10',
  asset_type: 'ip',
  host: '198.51.100.10',
  score: 20,
  band: 'critical' as const,
  matched_asset: { id: 'a1', name: 'gpu-01', criticality: 'critical' },
  reasons: [
    { factor: 'internet_facing', points: 1, detail: 'found by attack-surface discovery' },
    { factor: 'ai_service_unauthenticated_by_default', points: 4, detail: 'Ollama on 11434 (by default)' },
    { factor: 'exploited_vulnerability', points: 5, detail: 'CVE-2024-0001' },
  ],
};

const summary = (n: number, vulns = true) => ({
  assets_scored: n,
  by_band: { critical: n ? 1 : 0, high: 0, medium: 0, low: 0 },
  matched_to_inventory: n ? 1 : 0,
  with_vulnerability_data: vulns,
});

beforeEach(() => exposure.mockReset());

describe('AgentExposurePanel', () => {
  it('ranks assets and opens the reasons behind a score', async () => {
    exposure.mockResolvedValue({ assets: [gpu], summary: summary(1), next_step: 'Close the reasons first.', note: 'n' });
    render(<AgentExposurePanel />);
    const row = await screen.findByRole('button', { name: /198\.51\.100\.10/ });
    expect(row).toHaveTextContent('20');
    expect(row).toHaveTextContent('gpu-01 (critical)');
    expect(screen.queryByRole('list', { name: /Why 198/ })).toBeNull();
    fireEvent.click(row);
    const why = screen.getByRole('list', { name: 'Why 198.51.100.10 scores 20' });
    expect(within(why).getByText('AI service with no login by default')).toBeInTheDocument();
    expect(within(why).getByText('Ollama on 11434 (by default)')).toBeInTheDocument();
    expect(within(why).getByText('+5')).toBeInTheDocument();
    expect(screen.queryByText(/No vulnerability findings are loaded/)).toBeNull();
  });

  it('says when scores cover only what assets answer on', async () => {
    exposure.mockResolvedValue({ assets: [gpu], summary: summary(1, false), next_step: 's', note: 'n' });
    render(<AgentExposurePanel />);
    expect(await screen.findByText(/No vulnerability findings are loaded/)).toBeInTheDocument();
  });

  it('guides a tenant with no inventory to discovery instead of showing an empty list', async () => {
    exposure.mockResolvedValue({ assets: [], summary: summary(0, false), next_step: 'Nothing to rank yet: run discovery.', note: 'n' });
    render(<AgentExposurePanel />);
    expect(await screen.findByText('Nothing to rank yet: run discovery.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open attack surface discovery' })).toHaveAttribute('href', '/easm');
  });

  it('shows a read failure as a failure, not as no exposure', async () => {
    exposure.mockRejectedValueOnce(new Error('403 forbidden'));
    render(<AgentExposurePanel />);
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not read the exposure score: 403 forbidden');
    expect(screen.queryByText(/Nothing to rank/)).toBeNull();
  });
});
