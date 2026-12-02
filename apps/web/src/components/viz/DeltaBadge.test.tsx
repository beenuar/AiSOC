/**
 * DeltaBadge direction semantics (UI program Phase 0).
 *
 * The badge's whole job is tone: on a SOC surface "up" is bad for alert
 * volume and good for resolutions, and the consumer declares which. A
 * zero is neither — "no change" renders neutrally.
 */

import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { DeltaBadge } from './DeltaBadge';

describe('DeltaBadge', () => {
  it('renders a rising value as unhealthy when goodWhen="down"', () => {
    render(<DeltaBadge value={12} goodWhen="down" label="vs prior window" />);
    const badge = screen.getByLabelText('up 12% vs prior window');
    expect(badge.className).toContain('text-red-400');
    expect(badge).toHaveTextContent('↑');
    expect(badge).toHaveTextContent('12%');
  });

  it('renders a falling value as healthy when goodWhen="down"', () => {
    render(<DeltaBadge value={-8} goodWhen="down" />);
    const badge = screen.getByLabelText('down 8%');
    expect(badge.className).toContain('text-green-400');
    expect(badge).toHaveTextContent('↓');
  });

  it('renders a rising value as healthy when goodWhen="up"', () => {
    render(<DeltaBadge value={5} goodWhen="up" />);
    expect(screen.getByLabelText('up 5%').className).toContain('text-green-400');
  });

  it('renders zero neutrally — no change is not a direction', () => {
    render(<DeltaBadge value={0} goodWhen="down" />);
    const badge = screen.getByLabelText('unchanged');
    expect(badge.className).toContain('text-gray-400');
    expect(badge).toHaveTextContent('—');
    expect(badge).not.toHaveTextContent('%');
  });

  it('formats counts without a percent sign', () => {
    render(<DeltaBadge value={1400} format="count" goodWhen="up" />);
    expect(screen.getByLabelText('up 1,400')).toHaveTextContent('1,400');
  });
});
