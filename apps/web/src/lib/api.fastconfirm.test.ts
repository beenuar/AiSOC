/**
 * The fast-confirm band queue is a filter, not a re-decision: the toolbar
 * preset must reach the API as fast_confirm and must not smuggle a
 * disposition along (D).
 */
import { describe, expect, it } from 'vitest';
import { alertListParams } from './api';

describe('fast-confirm band queue filter (D)', () => {
  it('maps the fastConfirm filter to the fast_confirm query param', () => {
    const params = alertListParams({
      page: 1,
      pageSize: 25,
      fastConfirm: true,
      sort: 'newest',
    } as never);
    expect(params['fast_confirm']).toBe('true');
  });

  it('does not send fast_confirm when the band is off', () => {
    const params = alertListParams({ page: 1, pageSize: 25, sort: 'newest' } as never);
    expect(params['fast_confirm']).toBeUndefined();
  });
});
