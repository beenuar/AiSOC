/**
 * The fast-confirm band queue (calibrated closure scorer, workflow D).
 *
 * Alerts the scorer rates closeable but below the auto-close bar must have a
 * reachable one-click lane. Reachability is three links in one chain: the
 * chip sets `fastConfirm`, the SWR request key then carries `fast_confirm`,
 * and Needs Review stays the untouched default.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

const seenKeys: unknown[] = [];

vi.mock('swr', () => ({
  __esModule: true,
  useSWRConfig: () => ({ mutate: vi.fn() }),
  default: (key: unknown) => {
    seenKeys.push(key);
    return { data: undefined, error: undefined, isLoading: false, mutate: vi.fn() };
  },
}));

vi.mock('@/components/alerts/EntityRiskQueue', () => ({
  EntityRiskQueue: () => <div data-testid="entity-queue" />,
}));

import { AlertsView } from './AlertsView';

afterEach(() => {
  cleanup();
  seenKeys.length = 0;
  // The view syncs filters into the URL; without a reset the next test
  // inherits the previous one's query string (by design in the product,
  // wrong as a test fixture).
  window.history.replaceState({}, '', '/');
  vi.clearAllMocks();
});

describe('the fast-confirm band queue', () => {
  it('is reachable from the alerts toolbar, inactive by default', () => {
    render(<AlertsView />);
    const chip = screen.getByRole('button', { name: /fast confirm/i });
    expect(chip).toBeInTheDocument();
    expect(chip).toHaveAttribute('aria-pressed', 'false');
  });

  it('activating the chip puts fast_confirm into the list request', async () => {
    render(<AlertsView />);
    await userEvent.click(screen.getByRole('button', { name: /fast confirm/i }));
    // The grid's SWR key is ['alerts', filters]; alertListParams (covered by
    // the sibling unit test below the fold in api) turns fastConfirm into
    // the fast_confirm query param, so the filters object is the contract.
    const key = seenKeys.find(
      (k) => Array.isArray(k) && k[0] === 'alerts' && (k[1] as { fastConfirm?: boolean })?.fastConfirm === true,
    );
    expect(key).toBeDefined();
    expect(screen.getByRole('button', { name: /fast confirm/i })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
  });

  it('does not steal the Needs Review default', () => {
    render(<AlertsView />);
    expect(screen.getByRole('button', { name: /needs review/i })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
  });
});
