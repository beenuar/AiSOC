/**
 * #2558: the recorded expected-activity snapshot reaches the rail as-is, and
 * anything malformed reads as "not recorded", never as a match.
 */
import { describe, expect, it } from 'vitest';

import { toExpectedActivityRail } from './api';

describe('toExpectedActivityRail', () => {
  it('maps the snapshot the ledger records', () => {
    const rail = toExpectedActivityRail({
      status: 'match',
      effect: 'lower_review_priority',
      observed: { actor: 'jordan.lee@example.com', action: 'group.member.add', target: 'finance-payroll' },
      duty: { id: 'd-1', version: 2, actor: 'jordan.lee@example.com', reason: 'Finance IT' },
      supporting: [{ fact: 'source_in_expected_network', source: 'duty.source_networks' }],
      contradicting: [],
      missing: [],
      evaluated_at: '2026-12-26T00:00:00Z',
    });
    expect(rail?.status).toBe('match');
    expect(rail?.duty).toEqual({ id: 'd-1', version: 2, actor: 'jordan.lee@example.com', reason: 'Finance IT' });
    expect(rail?.supporting).toEqual([{ fact: 'source_in_expected_network', source: 'duty.source_networks' }]);
  });

  it.each([null, undefined, 'match', 42, {}, { effect: 'lower_review_priority' }])('reads %j as not recorded', (raw) => {
    expect(toExpectedActivityRail(raw)).toBeNull();
  });

  it('treats a missing effect as no effect', () => {
    expect(toExpectedActivityRail({ status: 'match' })?.effect).toBe('none');
  });
});
