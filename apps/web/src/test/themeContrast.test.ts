/**
 * Every text token meets WCAG 2.2 AA (4.5:1) on every surface it sits on,
 * in both themes.
 *
 * axe's `color-contrast` rule cannot run here: jsdom does not resolve CSS
 * variables, so it answers "incomplete". The tokens are the single place the
 * console's text colours are set, so this reads them straight out of
 * globals.css and computes the ratio itself. A token that fails is fixed in
 * globals.css, never by lowering the bar here.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const css = readFileSync(join(__dirname, '..', 'app', 'globals.css'), 'utf8');

/** The first `[data-theme="…"] { … }` block, which holds the base tokens. */
function tokens(theme: 'dark' | 'light'): Record<string, string> {
  const block = new RegExp(`\\[data-theme="${theme}"\\]\\s*\\{([^}]*)\\}`).exec(css);
  if (!block) throw new Error(`no ${theme} token block in globals.css`);
  const out: Record<string, string> = {};
  for (const match of block[1].matchAll(/--([a-z-]+):\s*(#[0-9a-fA-F]{6})\b/g)) out[match[1]] = match[2];
  return out;
}

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

const TEXT = ['fg-primary', 'fg-secondary', 'fg-muted', 'fg-subtle'];
const SURFACES = ['surface-base', 'surface-raised', 'surface-card', 'surface-hover', 'surface-subtle'];

describe.each(['dark', 'light'] as const)('%s theme', (theme) => {
  const t = tokens(theme);

  it('defines every text and surface token as a hex colour', () => {
    for (const name of [...TEXT, ...SURFACES]) expect(t[name], `--${name}`).toMatch(/^#[0-9a-fA-F]{6}$/);
  });

  it.each(TEXT)('--%s reads at 4.5:1 or better on every surface', (fg) => {
    const failures = SURFACES.map((bg) => ({ bg, ratio: contrast(t[fg], t[bg]) }))
      .filter(({ ratio }) => ratio < 4.5)
      .map(({ bg, ratio }) => `${bg} ${ratio.toFixed(2)}:1`);
    expect(failures, `--${fg} ${t[fg]}`).toEqual([]);
  });
});

it('the ratio matches the WCAG reference values', () => {
  expect(contrast('#000000', '#ffffff')).toBeCloseTo(21, 5);
  expect(contrast('#767676', '#ffffff')).toBeGreaterThanOrEqual(4.5);
  expect(contrast('#777777', '#ffffff')).toBeLessThan(4.5);
});
