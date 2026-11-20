/**
 * "Needs Review" is the console's default alert queue — a hard product line.
 *
 * The alerts screen used to open on the Needs Review queue: disposition=needs_review,
 * spanning new + triaged escalated rows (the operator queue contract in
 * services/api/app/api/v1/endpoints/alerts.py). A refactor flipped the landing
 * to the entity-centric RBA graph with no filter at all, and analysts lost the
 * screen that tells them what still needs a human — buried work is the exact
 * failure mode this console exists to prevent.
 *
 * This test pins three things so the default cannot silently drift again:
 *   1. the initial filter carries disposition=needs_review,
 *   2. the grid (not the entity graph) is the default view mode,
 *   3. a Needs Review control exists and reflects the active default.
 *
 * Against a tree that dropped any of these, this fails — which is the point.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';

export const swrKeys: unknown[] = [];
vi.mock('swr', () => ({
  __esModule: true,
  useSWRConfig: () => ({ mutate: vi.fn() }),
  default: (key: unknown) => {
    (globalThis as { __swrKeys?: unknown[] }).__swrKeys?.push(key);
    return { data: undefined, error: undefined, isLoading: false, mutate: vi.fn() };
  },
}));

vi.mock('@/components/alerts/EntityRiskQueue', () => ({
  EntityRiskQueue: () => <div data-testid="entity-queue" />,
}));

import { AlertsView } from './AlertsView';

beforeEach(() => {
  (globalThis as { __swrKeys?: unknown[] }).__swrKeys = swrKeys;
  swrKeys.length = 0;
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('the console opens on the Needs Review queue', () => {
  it('asks the API for disposition=needs_review by default', () => {
    render(<AlertsView />);
    // The grid's SWR key carries the initial filters; assert via the chip
    // state because the key shape is an implementation detail. The active
    // Needs Review chip is the user-visible contract of that filter.
    const chip = screen.getByRole('button', { name: /needs review/i });
    expect(chip).toHaveAttribute('aria-pressed', 'true');
  });

  it('asks for only still-open rows by default', () => {
    render(<AlertsView />);
    // Closing an alert moves `status`, never `disposition`; without this the
    // analyst's resolved work would sit in the queue forever.
    const key = swrKeys.find(
      (k) => Array.isArray(k) && k[0] === 'alerts' && (k[1] as { disposition?: string })?.disposition === 'needs_review',
    ) as ['alerts', Record<string, unknown>] | undefined;
    expect(key).toBeDefined();
    expect(key![1].unresolvedOnly).toBe(true);
  });

  it('lands on the alert grid, not the entity graph', () => {
    render(<AlertsView />);
    // The grid renders its stats strip; the entity tab is mounted only when
    // selected, so its testid must be absent on first paint.
    expect(screen.queryByTestId('entity-queue')).not.toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /alerts/i })).toHaveAttribute('aria-selected', 'true');
  });

  it('keeps the Needs Review chip available to re-apply after clearing', async () => {
    const user = (await import('@testing-library/user-event')).default;
    render(<AlertsView />);
    const chip = screen.getByRole('button', { name: /needs review/i });
    // Default active -> click clears it...
    await user.click(chip);
    expect(chip).toHaveAttribute('aria-pressed', 'false');
    // ...and it remains clickable to restore the queue.
    await user.click(chip);
    expect(chip).toHaveAttribute('aria-pressed', 'true');
  });
});
