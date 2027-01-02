/**
 * The connector catalog recovers from a slow start without a page refresh.
 *
 * Right after a restart the API is not up yet, so the first catalog request
 * fails. The page used to say "Failed to load connector catalog. Refresh the
 * page" and stop there; a reviewer read that as a broken install. It now
 * says the stack may still be starting and offers a retry in place.
 */
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';

vi.mock('next/link', () => ({
  default: ({ children, href }: { children: ReactNode; href: string }) => <a href={href}>{children}</a>,
}));
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock('framer-motion', () => {
  const factory = (Tag: React.ElementType) =>
    function MotionStub(props: Record<string, unknown>) {
      const { children, initial: _i, animate: _a, transition: _t, whileHover: _h, whileTap: _w, ...rest } =
        props as { children?: ReactNode } & Record<string, unknown>;
      return <Tag {...rest}>{children}</Tag>;
    };
  return {
    AnimatePresence: ({ children }: { children?: ReactNode }) => <>{children}</>,
    motion: new Proxy({}, { get: (_t, key: string) => factory(key as React.ElementType) }) };
});
vi.mock('react-hot-toast', () => ({ default: { error: vi.fn(), success: vi.fn() } }));

const catalog = vi.fn();
vi.mock('@/lib/api', () => ({
  connectorsApi: {
    catalog: () => catalog(),
    list: async () => ({ connectors: [] }),
  },
}));

import { OnboardingView } from './OnboardingView';

const fresh = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, errorRetryInterval: 60_000 }}>
    {children}
  </SWRConfig>
);

describe('OnboardingView connector catalog', () => {
  it('explains a failed load and recovers from Try again, no refresh', async () => {
    catalog
      .mockRejectedValueOnce(new Error('502'))
      .mockResolvedValue({
        connectors: [{ connector_id: 'crowdstrike', connector_name: 'CrowdStrike Falcon', category: 'edr' }],
      });
    render(<OnboardingView />, { wrapper: fresh });

    const alert = await screen.findByText(/still be starting/i);
    expect(alert).not.toHaveTextContent(/Refresh the page/i);

    fireEvent.click(screen.getByRole('button', { name: /try again/i }));
    expect(await screen.findByText('CrowdStrike Falcon')).toBeInTheDocument();
    expect(screen.queryByText(/still be starting/i)).not.toBeInTheDocument();
  });
});
