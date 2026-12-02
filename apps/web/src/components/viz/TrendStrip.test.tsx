/**
 * TrendStrip honesty rules (UI program Phase 0).
 *
 * The strip is a measurement surface: a zero segment must not paint a
 * sliver that implies presence, and an all-zero window must say so in
 * words rather than render an empty gray bar that reads as "loading".
 */

import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { TrendStrip, type TrendSegment } from './TrendStrip';

const SEGMENTS: TrendSegment[] = [
  { key: 'critical', label: 'Critical', value: 3, colorClass: 'bg-severity-critical' },
  { key: 'high', label: 'High', value: 9, colorClass: 'bg-severity-high' },
  { key: 'medium', label: 'Medium', value: 0, colorClass: 'bg-severity-medium' },
];

describe('TrendStrip', () => {
  it('sizes segments proportionally and skips zero-valued ones', () => {
    const { container } = render(
      <TrendStrip segments={SEGMENTS} ariaLabel="Severity distribution" />,
    );
    const bar = screen.getByRole('img', { name: /severity distribution/i });
    const painted = bar.querySelectorAll('div');
    // Two non-zero segments paint; the zero one must not.
    expect(painted).toHaveLength(2);
    expect((painted[0] as HTMLElement).style.width).toBe('25%');
    expect((painted[1] as HTMLElement).style.width).toBe('75%');
    expect(container.querySelector('.bg-severity-medium.h-full')).toBeNull();
  });

  it('keeps the zero in the legend — counted and found none is a result', () => {
    render(<TrendStrip segments={SEGMENTS} ariaLabel="Severity distribution" />);
    expect(screen.getByText('Medium')).toBeInTheDocument();
    expect(screen.getByText('0')).toBeInTheDocument();
  });

  it('renders the empty message instead of a bar when the total is zero', () => {
    render(
      <TrendStrip
        segments={SEGMENTS.map((segment) => ({ ...segment, value: 0 }))}
        ariaLabel="Severity distribution"
        emptyMessage="No alerts in this window"
      />,
    );
    expect(screen.getByRole('status')).toHaveTextContent('No alerts in this window');
    expect(screen.queryByRole('img')).toBeNull();
  });

  it('names every segment and its count in the accessible label', () => {
    render(<TrendStrip segments={SEGMENTS} ariaLabel="Severity distribution" />);
    expect(
      screen.getByRole('img', {
        name: 'Severity distribution: Critical 3, High 9, Medium 0',
      }),
    ).toBeInTheDocument();
  });
});
