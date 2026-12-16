import { fireEvent, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { CopilotDock } from './CopilotDock';
import { CopilotView } from './CopilotView';

const api = vi.hoisted(() => ({
  chat: vi.fn(),
  getConversation: vi.fn(),
  listConversations: vi.fn(),
}));
vi.mock('@/lib/api', async (original) => ({
  ...(await original<typeof import('@/lib/api')>()),
  copilotApi: api,
}));
vi.mock('next/navigation', () => ({ usePathname: () => '/alerts' }));

const alertId = '00000000-0000-4000-8000-000000000001';
const caseId = '00000000-0000-4000-8000-000000000002';
const reply = { id: 'm', role: 'assistant', content: 'Answer', timestamp: '2026-12-16T00:00:00Z' };

async function ask(dock = false) {
  render(dock ? <CopilotDock /> : <CopilotView />);
  if (dock) fireEvent.click(screen.getByRole('button', { name: 'Open AI Copilot' }));
  fireEvent.change(await screen.findByRole('textbox'), { target: { value: 'Show evidence' } });
  fireEvent.click(screen.getByRole('button', { name: 'Send' }));
  await screen.findByText(/Answer/);
}

describe('Copilot evidence', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    api.listConversations.mockResolvedValue({ conversations: [] });
  });

  it.each(['page', 'dock'])('links the server’s grounded records on the %s, not prose', async (surface) => {
    const grounding = {
      citations: [
        { claim: '192.0.2.1', refs: [`alert:${alertId}`, `case:${caseId}`, `alert:${alertId}`] },
        { claim: '192.0.2.2', refs: ['entity_risk:ip:192.0.2.2'] },
      ],
      uncited: ['192.0.2.3'],
    };
    api.chat.mockResolvedValue({ conversationId: 'c', reply: { ...reply, grounding }, grounding });
    await ask(surface === 'dock');
    expect(screen.getByRole('link', { name: `ref:192.0.2.1 · alert:${alertId}` })).toHaveAttribute('href', `/alerts/${alertId}`);
    expect(screen.getByRole('link', { name: `ref:192.0.2.1 · case:${caseId}` })).toHaveAttribute('href', `/cases/${caseId}`);
    expect(screen.getByText(/entity_risk:ip:192\.0\.2\.2/).closest('a')).toBeNull();
    expect(screen.getByText(/Not supported.*192\.0\.2\.3/)).toBeInTheDocument();
  });

  it('keeps labels without a supported record destination as text', async () => {
    api.chat.mockResolvedValue({ conversationId: 'c', reply: {
      ...reply,
      citations: [
        { kind: 'alert', label: 'Open finding', href: '/alerts/example' },
        { kind: 'rule', label: 'Rule only' },
        { kind: 'doc', label: 'Unknown destination', href: '/missing' },
      ],
    } });
    await ask();
    expect(screen.getByRole('link', { name: /Open finding/ })).toHaveAttribute('href', '/alerts/example');
    expect(screen.getByText(/Rule only/).closest('a')).toBeNull();
    expect(screen.getByText(/Unknown destination/).closest('a')).toBeNull();
  });

  it('shows a stored citation without turning malformed or unknown references into links', async () => {
    const grounding = {
      citations: [
        null,
        { claim: 'x', refs: 'not a list' },
        { claim: '192.0.2.5', refs: ['case:c-3', 'ledger:run#7', 'alert:', null] },
      ],
    };
    api.listConversations.mockResolvedValue({ conversations: [{ id: 'c', title: 'Previous chat' }] });
    api.getConversation.mockResolvedValue({ id: 'c', messages: [{ ...reply, grounding }] });
    render(<SWRConfig value={{ provider: () => new Map() }}><CopilotView /></SWRConfig>);
    fireEvent.click(await screen.findByRole('button', { name: 'Previous chat' }));
    await screen.findByText('Answer');
    expect(screen.getByRole('link')).toHaveAttribute('href', '/cases/c-3');
    expect(screen.getByText(/ledger:run#7/).closest('a')).toBeNull();
  });

  it('does not invent a source from an answer without grounding', async () => {
    api.chat.mockResolvedValue({ conversationId: 'c', reply: { ...reply, content: 'Answer: alert:a-1' } });
    await ask();
    expect(screen.queryByRole('link', { name: /alert:a-1/ })).toBeNull();
  });
});
