import { describe, expect, it, vi } from 'vitest';

vi.mock('next/navigation', () => ({ usePathname: () => '/', useRouter: () => ({ push: vi.fn() }) }));

import { activeNavHref } from './Sidebar';

describe('activeNavHref', () => {
  it('picks the most specific link, so one item is active', () => {
    expect(activeNavHref('/detection/coverage/ai-threats')).toBe('/detection/coverage/ai-threats');
    expect(activeNavHref('/detection/coverage')).toBe('/detection/coverage');
    expect(activeNavHref('/detection/catalog')).toBe('/detection/catalog');
  });

  it('keeps detail pages under their list', () => {
    expect(activeNavHref('/cases/0a1b')).toBe('/cases');
    expect(activeNavHref('/alerts')).toBe('/alerts');
  });

  it('matches on path segments, not characters', () => {
    expect(activeNavHref('/dashboards/soc-insights')).toBe('/dashboards/soc-insights');
    expect(activeNavHref('/dashboard')).toBe('/dashboard');
    expect(activeNavHref('/casesfoo')).toBeNull();
  });
});
