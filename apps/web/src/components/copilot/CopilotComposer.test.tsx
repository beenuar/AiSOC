import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { copilotApi, type CopilotChatResponse } from '@/lib/api';
import { CopilotDock } from './CopilotDock';
import { CopilotView } from './CopilotView';

vi.mock('next/navigation', () => ({ usePathname: () => '/alerts' }));
vi.mock('@/lib/demoFallback', () => ({ canUseDemoData: () => false }));

function answer(id: string, suggestions: string[] = []): CopilotChatResponse {
  return {
    conversationId: 'thread',
    reply: {
      id, role: 'assistant', content: id, suggestions, createdAt: '2026-01-01T00:00:00Z',
    },
  };
}

function typeDraft(value: string) {
  const input = screen.getByRole('textbox');
  fireEvent.change(input, { target: { value } });
  return input;
}

beforeEach(() => {
  vi.spyOn(copilotApi, 'listConversations').mockResolvedValue({ conversations: [] });
  vi.spyOn(copilotApi, 'chat').mockResolvedValue(answer('Answer'));
});

afterEach(() => { vi.restoreAllMocks(); });

describe.each(['page', 'dock'])('Copilot %s composer', (surface) => {
  beforeEach(async () => {
    if (surface === 'page') {
      await act(async () => { render(<CopilotView />); });
    } else {
      render(<CopilotDock />);
      fireEvent.click(screen.getByRole('button', { name: 'Open AI Copilot' }));
    }
  });

  it.each([
    { isComposing: true, keyCode: 13 },
    { isComposing: false, keyCode: 229 },
  ])('leaves candidate selection to the IME (%o)', (ime) => {
    const input = typeDraft('查詢');
    const allowed = fireEvent.keyDown(input, { key: 'Enter', ...ime });
    expect(copilotApi.chat).not.toHaveBeenCalled();
    expect(allowed).toBe(true);
    expect(input).toHaveValue('查詢');
  });

  it('allows Shift+Enter and sends the committed text once on plain Enter', async () => {
    const input = typeDraft(' 查詢 ');
    expect(fireEvent.keyDown(input, { key: 'Enter', shiftKey: true })).toBe(true);
    expect(copilotApi.chat).not.toHaveBeenCalled();
    expect(fireEvent.keyDown(input, { key: 'Enter' })).toBe(false);
    await screen.findByText('Answer');
    expect(copilotApi.chat).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ message: '查詢' }));
    expect(input).toHaveValue('');
  });

  it('sends a quick prompt without consuming the draft', async () => {
    const input = typeDraft('My own question');
    const name = surface === 'page' ? 'Top critical alerts' : 'Summarize critical alerts in the last 24h.';
    fireEvent.click(screen.getByRole('button', { name }));
    await screen.findByText('Answer');
    expect(copilotApi.chat).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ message: expect.stringMatching(/^Summarize/) }),
    );
    expect(input).toHaveValue('My own question');
  });

  it('keeps a draft when selecting a reply suggestion and disables it while sending', async () => {
    let resolve!: (value: CopilotChatResponse) => void;
    vi.mocked(copilotApi.chat)
      .mockResolvedValueOnce(answer('First reply', ['Follow up']))
      .mockReturnValueOnce(new Promise((done) => { resolve = done; }));
    const input = typeDraft('Initial question');
    fireEvent.click(screen.getByRole('button', { name: 'Send' }));
    const suggestion = await screen.findByRole('button', { name: 'Follow up' });
    expect(input).toHaveValue('');
    typeDraft('Separate draft');
    fireEvent.click(suggestion);
    expect(copilotApi.chat).toHaveBeenLastCalledWith(
      expect.objectContaining({ conversationId: 'thread', message: 'Follow up' }),
    );
    expect.soft(input).toHaveValue('Separate draft');
    expect.soft(suggestion).toBeDisabled();
    if (surface === 'page') {
      expect.soft(screen.getByRole('button', { name: 'Top critical alerts' })).toBeDisabled();
    }
    typeDraft('Edited while waiting');
    fireEvent.keyDown(input, { key: 'Enter' });
    fireEvent.click(suggestion);
    expect(copilotApi.chat).toHaveBeenCalledTimes(2);
    await act(async () => resolve(answer('Second reply')));
    expect(suggestion).toBeEnabled();
    expect(input).toHaveValue('Edited while waiting');
  });
});

it('retries the failed question once without duplicating it or clearing a newer draft', async () => {
  vi.mocked(copilotApi.chat).mockRejectedValueOnce(new Error('No response'));
  render(<CopilotView />);
  const input = typeDraft('Original');
  fireEvent.click(screen.getByRole('button', { name: 'Send' }));
  const retry = await screen.findByRole('button', { name: 'Retry that question' });
  typeDraft('New draft');
  fireEvent.click(retry);
  await screen.findByText('Answer');
  expect(copilotApi.chat).toHaveBeenCalledTimes(2);
  expect(copilotApi.chat).toHaveBeenLastCalledWith(expect.objectContaining({ message: 'Original' }));
  expect(screen.getAllByText('Original')).toHaveLength(1);
  expect(input).toHaveValue('New draft');
});

it('keeps the draft when launching a welcome card', async () => {
  render(<CopilotView />);
  const input = typeDraft('Another question');
  fireEvent.click(screen.getByRole('button', { name: /^Host alert history/ }));
  await screen.findByText('Answer');
  expect(copilotApi.chat).toHaveBeenCalledExactlyOnceWith(
    expect.objectContaining({ message: expect.stringMatching(/^Ask me for a hostname/) }),
  );
  expect(input).toHaveValue('Another question');
});
