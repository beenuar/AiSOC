/**
 * RuleFixturesPanel: counts, a pass/fail that is "not measured" without a
 * positive, per-fixture outcomes, and refusals shown as the API words them.
 */
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const api = vi.hoisted(() => ({ list: vi.fn(), add: vi.fn(), remove: vi.fn() }));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, ruleFixturesApi: api };
});

import { ApiError } from '@/lib/api';
import { RuleFixturesPanel } from './RuleFixturesPanel';

const POS = { id: 'f1', kind: 'positive' as const, label: 'root login', event: { user_type: 'Root' }, created_at: null };
const NEG = { id: 'f2', kind: 'negative' as const, label: 'iam login', event: { user_type: 'IAMUser' }, created_at: null };

function renderPanel() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <RuleFixturesPanel ruleId="r1" />
    </SWRConfig>,
  );
}

beforeEach(() => Object.values(api).forEach((fn) => fn.mockReset()));

describe('RuleFixturesPanel', () => {
  it('says not measured when there is no true-positive fixture', async () => {
    api.list.mockResolvedValue({ rule_id: 'r1', status: 'testing', fixtures: [NEG], positive: 0, negative: 1, evaluation: null });
    renderPanel();
    expect(await screen.findByText(/not measured: add a true-positive fixture/)).toBeInTheDocument();
  });

  it('marks the fixture the saved rule fails', async () => {
    api.list.mockResolvedValue({
      rule_id: 'r1',
      status: 'testing',
      fixtures: [POS, NEG],
      positive: 1,
      negative: 1,
      evaluation: {
        passed: false,
        reason: 'negative fired',
        outcomes: [
          { index: 0, kind: 'positive', fired: true, expected_fire: true, ok: true, error: null },
          { index: 0, kind: 'negative', fired: true, expected_fire: false, ok: false, error: null },
        ],
      },
    });
    renderPanel();
    expect(await screen.findByText(/the saved rule fails: negative fired/)).toBeInTheDocument();
    expect(screen.getByText('passes')).toBeInTheDocument();
    expect(screen.getByText('fired')).toBeInTheDocument();
  });

  it('refuses non-object JSON locally and shows an API refusal verbatim', async () => {
    api.list.mockResolvedValue({ rule_id: 'r1', status: 'active', fixtures: [POS, NEG], positive: 1, negative: 1, evaluation: { passed: true, reason: '', outcomes: [] } });
    api.add.mockRejectedValue(
      new ApiError('409', 409, JSON.stringify({ detail: { reason: 'the active rule does not pass the new fixtures' } })),
    );
    renderPanel();
    await screen.findByText(/passes all of them/);
    const box = screen.getByLabelText('Fixture event (JSON)');
    await userEvent.click(box);
    await userEvent.paste('[1]');
    await userEvent.click(screen.getByRole('button', { name: 'Add fixture' }));
    expect(screen.getByRole('alert')).toHaveTextContent('The event must be a JSON object.');
    expect(api.add).not.toHaveBeenCalled();

    await userEvent.clear(box);
    await userEvent.paste('{"user_type": "Root2"}');
    await userEvent.click(screen.getByRole('button', { name: 'Add fixture' }));
    expect(api.add).toHaveBeenCalledWith('r1', [{ kind: 'positive', label: '', event: { user_type: 'Root2' } }]);
    expect(await screen.findByRole('alert')).toHaveTextContent('the active rule does not pass the new fixtures');
  });
});
