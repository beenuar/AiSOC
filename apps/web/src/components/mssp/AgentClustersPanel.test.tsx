import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';

const listAgenticClusters = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, msspApi: { listAgenticClusters: () => listAgenticClusters() } };
});

import { AgentClustersPanel } from './AgentClustersPanel';

function renderIt() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
      <AgentClustersPanel />
    </SWRConfig>,
  );
}

const tenant = (id: string, name: string, first: string) => ({
  tenant_id: id,
  tenant_name: name,
  first_seen: first,
  last_seen: first,
  alerts: 1,
  actor_keys: ['fp:abc'],
});

beforeEach(() => listAgenticClusters.mockReset());

describe('AgentClustersPanel', () => {
  it('shows the customers in the order the agent reached them and who it has not reached', async () => {
    listAgenticClusters.mockResolvedValue({
      window_hours: 168,
      min_tenants: 2,
      totals: { clusters: 1, tenants_affected: 2, tenants_in_scope: 3 },
      clusters: [
        {
          cluster_id: 'c1',
          mode: 'agentic',
          highest_severity: 'high',
          actor_keys: ['fp:abc'],
          fingerprints: ['t13d'],
          addresses: ['203.0.113.5'],
          addresses_total: 1,
          signals: ['blocked_then_mutated'],
          alerts: 2,
          tenants: [tenant('a', 'Customer A', '2026-12-28T08:00:00+00:00'), tenant('b', 'Customer B', '2026-12-28T08:40:00+00:00')],
          first_tenant: tenant('a', 'Customer A', '2026-12-28T08:00:00+00:00'),
          spread_minutes: 40,
          not_yet_hit: [{ tenant_id: 'e', tenant_name: 'Customer E' }],
          not_yet_hit_total: 1,
        },
      ],
    });
    renderIt();
    expect(await screen.findByText(/in 2 customers, reaching them over 40 min/)).toBeTruthy();
    const order = screen.getByRole('list', { name: 'Customers in the order it reached them' });
    expect(order.textContent).toMatch(/1\. Customer A.*2\. Customer B/);
    expect(screen.getByText(/Not reached yet: Customer E/)).toBeTruthy();
  });

  it('explains an empty portfolio view instead of showing nothing', async () => {
    listAgenticClusters.mockResolvedValue({
      window_hours: 168,
      min_tenants: 2,
      totals: { clusters: 0, tenants_affected: 0, tenants_in_scope: 4 },
      clusters: [],
    });
    renderIt();
    expect(await screen.findByText(/No AI attack agent has been seen in more than one of your 4 customers in the last 7 days/)).toBeTruthy();
    expect(screen.getByText(/connect them to see an agent move between customers/)).toBeTruthy();
  });

  it('shows the failure, not a crashed dashboard, when the answer has the wrong shape', async () => {
    // What a proxy or a stale route returning the portfolio object would hand it.
    listAgenticClusters.mockResolvedValue({ org_name: 'Example Operator', tenants: [] });
    renderIt();
    expect(await screen.findByText('Could not load agents across customers')).toBeTruthy();
  });

  it('says so when the view cannot be loaded', async () => {
    listAgenticClusters.mockRejectedValueOnce(new Error('HTTP 500'));
    renderIt();
    expect(await screen.findByText('Could not load agents across customers')).toBeTruthy();
  });
});
