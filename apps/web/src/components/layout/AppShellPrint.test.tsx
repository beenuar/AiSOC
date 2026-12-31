/**
 * Printing a page prints the page, not the console around it.
 *
 * Ctrl+P on a case used to print the sidebar, the top bar and the floating
 * Copilot, in light-grey text on a background the browser drops. The chrome
 * carries `data-print="hide"` and globals.css removes it under `@media print`
 * and sets dark text on white. jsdom cannot evaluate a media query, so this
 * checks both halves: the markers on the rendered shell, and the rule.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

vi.mock('./Sidebar', () => ({ Sidebar: () => <nav>sidebar</nav> }));
vi.mock('./TopBar', () => ({ TopBar: () => <header>topbar</header> }));
vi.mock('./CommandPalette', () => ({ CommandPalette: () => null }));
vi.mock('./ShortcutOverlay', () => ({ ShortcutOverlay: () => null }));
vi.mock('./TenantProvider', () => ({ TenantProvider: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
vi.mock('./BrandedDocumentTitle', () => ({ BrandedDocumentTitle: () => null }));
vi.mock('@/components/copilot/CopilotDock', () => ({ CopilotDock: () => <div>copilot</div> }));
vi.mock('@/components/demo/DemoBanner', () => ({ DemoBanner: () => <div>Demo data</div> }));

import { AppShell } from './AppShell';

const css = readFileSync(join(__dirname, '..', '..', 'app', 'globals.css'), 'utf8');

describe('printing', () => {
  it('marks the console chrome to hide and leaves the page and the demo banner', async () => {
    render(<AppShell demoMode>page body</AppShell>);
    for (const chrome of ['sidebar', 'topbar', 'copilot']) {
      const element = await screen.findByText(chrome);
      expect(element.closest('[data-print="hide"]'), chrome).not.toBeNull();
    }
    expect(screen.getByText('page body').closest('[data-print="hide"]')).toBeNull();
    // A printout of demo data must still say it is demo data.
    expect(screen.getByText('Demo data').closest('[data-print="hide"]')).toBeNull();
  });

  it('has a print rule that removes the chrome and prints dark text on white', () => {
    const block = /@media print\s*\{([\s\S]*?)\n\}/.exec(css)?.[1] ?? '';
    expect(block).toMatch(/\[data-print="hide"\][^{]*\{[^}]*display:\s*none\s*!important/);
    expect(block).toMatch(/color:\s*#000/);
    expect(block).toMatch(/\[data-print="content"\][^{]*\{[^}]*margin-left:\s*0/);
  });
});
