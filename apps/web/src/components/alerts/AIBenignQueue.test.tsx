/**
 *The alerts list page exposes AI-benign verdicts as a real queue.
 * 
 * An AI benign verdict is not an escalation, so it never appears in the
 * Needs-Review queue. Until the closure gate existed it also never closed,
 * which left those alerts outside every default view — the operator could not
 * see them, and nothing said how many there were. Both halves need to be true:
 * the queue must be reachable, and it must not silently redefine the
 * needs-review default.
 * 
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';

vi.mock('swr', () => ({
  __esModule: true,
  useSWRConfig: () => ({ mutate: vi.fn() }),
  default: () => ({ data: undefined, error: undefined, isLoading: false, mutate: vi.fn() }),
}));

vi.mock('@/components/alerts/EntityRiskQueue', () => ({
  EntityRiskQueue: () => <div data-testid="entity-queue" />,
}));

import { AlertsView } from './AlertsView';

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('the AI-benign pending-closure queue', () => {
  it('is reachable from the alerts toolbar', () => {
    render(<AlertsView />);
    const chip = screen.getByRole('button', { name: /ai-benign/i });
    expect(chip).toBeInTheDocument();
    expect(chip).toHaveAttribute('aria-pressed', 'false');
  });

  it('does not replace the Needs Review default', () => {
    render(<AlertsView />);
    const needsReview = screen.getByRole('button', { name: /needs review/i });
    expect(needsReview).toHaveAttribute('aria-pressed', 'true');
  });
});
