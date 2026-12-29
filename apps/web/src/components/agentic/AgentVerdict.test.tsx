import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';

const verdict = vi.fn();
const alertVerdict = vi.fn();
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    agenticApi: {
      verdict: (key: string, hours: number) => verdict(key, hours),
      alertVerdict: (id: string) => alertVerdict(id),
    },
  };
});

import { AgentVerdict } from './AgentVerdict';

function wrap(node: React.ReactNode) {
  return render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>{node}</SWRConfig>);
}

const base = {
  question: 'Is this an AI agent?',
  confidence: 'high',
  actor_key: 'fp:abc',
  mode: 'agentic',
  score: 4,
  threshold: 2,
  authorised_test: null,
};

beforeEach(() => {
  verdict.mockReset();
  alertVerdict.mockReset();
});

describe('AgentVerdict', () => {
  it('answers for an actor with the evidence on both sides and what would change it', async () => {
    verdict.mockResolvedValue({
      ...base,
      verdict: 'ai_agent',
      headline: 'Yes. It changed what it did after it was blocked.',
      evidence_for: [{ kind: 'blocked_then_mutated', strength: 'strong', detail: '3 blocked payloads retried in a different form' }],
      evidence_against: [{ kind: 'single_address', strength: 'weak', detail: 'One source address' }],
      would_change: ['A signed authorised test would mark it as your own test.'],
    });
    wrap(<AgentVerdict actorKey="fp:abc" hours={24} />);
    expect(await screen.findByText('Yes, an AI agent')).toBeTruthy();
    expect(verdict).toHaveBeenCalledWith('fp:abc', 72);
    expect(screen.getByText('3 blocked payloads retried in a different form')).toBeTruthy();
    expect(screen.getByText('One source address')).toBeTruthy();
    expect(screen.getByText('A signed authorised test would mark it as your own test.')).toBeTruthy();
  });

  it('answers for an alert, and says what to send when there is nothing to judge', async () => {
    alertVerdict.mockResolvedValue({
      ...base,
      actor_key: null,
      verdict: 'inconclusive',
      confidence: 'low',
      headline: 'This alert did not come from traffic the agent scorer reads.',
      evidence_for: [],
      evidence_against: [],
      would_change: ['Send the WAF, CDN, load balancer or API gateway logs for the targets in this alert.'],
    });
    wrap(<AgentVerdict alertId="a-1" />);
    expect(await screen.findByText('Cannot tell')).toBeTruthy();
    expect(alertVerdict).toHaveBeenCalledWith('a-1');
    expect(screen.getByText(/Send the WAF, CDN/)).toBeTruthy();
    expect(verdict).not.toHaveBeenCalled();
  });

  it('says so when the verdict cannot be loaded', async () => {
    verdict.mockRejectedValueOnce(new Error('HTTP 404'));
    wrap(<AgentVerdict actorKey="fp:gone" />);
    expect(await screen.findByText(/The verdict could not be loaded: HTTP 404/)).toBeTruthy();
  });

  it('does not crash on a body that carries no verdict it knows', async () => {
    verdict.mockResolvedValue({ id: 'not-a-verdict' });
    wrap(<AgentVerdict actorKey="fp:odd" />);
    expect(await screen.findByText(/The verdict could not be loaded/)).toBeTruthy();
  });
});
