import { act, fireEvent, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { CopilotView } from './CopilotView';
import { ApiError } from '@/lib/api';

const api = vi.hoisted(() => ({ chat: vi.fn(), getConversation: vi.fn(), listConversations: vi.fn() }));
vi.mock('@/lib/api', async importOriginal => ({
  ...await importOriginal<typeof import('@/lib/api')>(),
  copilotApi: api,
}));
const demo = vi.hoisted(() => vi.fn());
vi.mock('@/lib/demoFallback', () => ({canUseDemoData: demo}));

function reply(id: string, content: string) {
  return { id, role: 'assistant', content, timestamp: '2026-12-16T00:00:00Z' };
}

describe('Copilot normal conversation lifecycle', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    demo.mockReturnValue(false);
    api.listConversations.mockResolvedValue({ conversations: [{id: 'a', title: 'Notes A'}, {id: 'b', title: 'Notes B'}] });
    api.getConversation.mockImplementation(async (id: string) => ({
      id, messages: [reply('saved-'+id, id === 'a' ? 'A prior answer.' : 'B prior answer.')],
    }));
  });

  async function openA() {
    render(<SWRConfig value={{provider: () => new Map()}}><CopilotView /></SWRConfig>);
    fireEvent.click(await screen.findByRole('button',{name:'Notes A'}));
    await screen.findByText('A prior answer.');
  }

  function send(text: string) {
    const input=screen.getByRole('textbox');
    fireEvent.change(input,{target:{value:text}});
    fireEvent.click(screen.getByRole('button',{name:'Send'}));
    return input;
  }

  it('locks only navigation and duplicate submit while a normal reply is pending, then keeps the answer in A', async () => {
    let finish!: (res: unknown) => void;
    api.chat.mockReturnValueOnce(new Promise(resolve => { finish=resolve; }));
    await openA();
    const input = send('First question.');
    fireEvent.change(input,{target:{value:'Draft for A'}});
    fireEvent.keyDown(input,{key:'Enter'});
    expect(screen.getByRole('button',{name:'Notes B'})).toBeDisabled();
    expect(screen.getByRole('button',{name:'New chat'})).toBeDisabled();
    fireEvent.click(screen.getByRole('button',{name:'Notes B'}));
    expect(api.getConversation.mock.calls).toEqual([['a']]);
    expect(api.chat).toHaveBeenCalledTimes(1);
    await act(async()=>finish({conversationId:'a',reply:reply('latest-a','A latest answer.')}));
    expect(await screen.findByText('A latest answer.')).toBeInTheDocument();
    expect(input).toHaveValue('Draft for A');
    expect(screen.getByRole('button',{name:'Notes A'})).toHaveAttribute('aria-current','true');
    expect(screen.getByRole('button',{name:'Notes B'})).toBeEnabled();
  });

  it('keeps an unconfirmed first send separate from the New chat draft without retrying', async () => {
    api.chat.mockRejectedValueOnce(new ApiError('unavailable', 503, ''));
    render(<SWRConfig value={{provider: () => new Map()}}><CopilotView /></SWRConfig>);
    const question = 'Keep the very first question available.';
    const input = send(question);
    await screen.findByRole('button', {name:'Retry that question'});
    fireEvent.change(input, {target:{value:'Independent unsent draft.'}});
    fireEvent.click(await screen.findByRole('button', {name:'Notes B'}));
    await screen.findByText('B prior answer.');
    expect(screen.queryByText(question)).toBeNull();
    fireEvent.click(screen.getByRole('button', {name:'New chat'}));
    expect(input).toHaveValue('Independent unsent draft.');
    expect(screen.getByText(question)).toBeInTheDocument();
    expect(screen.queryByRole('button', {name:'Retry that question'})).toBeNull();
    expect(api.chat).toHaveBeenCalledTimes(1);
  });

  it('does not attribute a failed first send to a new thread started by a different successful prompt', async () => {
    api.chat.mockRejectedValueOnce(new ApiError('unavailable', 503, ''));
    api.chat.mockResolvedValueOnce({conversationId:'a',reply:reply('reply-a','Answer to Q2 only.')});
    render(<SWRConfig value={{provider: () => new Map()}}><CopilotView /></SWRConfig>);
    send('Q1 unsaved.');
    await screen.findByRole('button',{name:'Retry that question'});
    send('Q2 succeeds.');
    await screen.findByText('Answer to Q2 only.');
    expect(api.chat.mock.calls.map(([req])=>[req.conversationId,req.message])).toEqual([[undefined,'Q1 unsaved.'],[undefined,'Q2 succeeds.']]);
    expect(screen.queryByText('Q1 unsaved.')).toBeNull();
    fireEvent.click(screen.getByRole('button',{name:'New chat'}));
    expect(screen.getByText('Q1 unsaved.')).toBeInTheDocument();
    expect(screen.queryByRole('button',{name:'Retry that question'})).toBeNull();
    expect(api.chat).toHaveBeenCalledTimes(2);
  });

  it('same-thread retry does not duplicate the failed question and targets A', async () => {
    api.chat.mockRejectedValueOnce(new ApiError('unavailable',503,''));
    api.chat.mockResolvedValueOnce({conversationId:'a',reply:reply('r','A retried answer.')});
    await openA();
    send('Please check the task handover.');
    expect(await screen.findByText('No answer:')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button',{name:'Retry that question'}));
    expect(await screen.findByText('A retried answer.')).toBeInTheDocument();
    expect(screen.getAllByText('Please check the task handover.')).toHaveLength(1);
    expect(api.chat.mock.calls.map(([req])=>[req.conversationId,req.message])).toEqual([
      ['a','Please check the task handover.'],['a','Please check the task handover.'],
    ]);
  });

  it('restores the unsent draft and failed question when the analyst returns to the saved conversation', async () => {
    api.chat.mockRejectedValueOnce(new ApiError('unavailable',503,''));
    await openA();
    const failedQuestion='Compare the three open tasks with yesterday’s handover notes.';
    const input=send(failedQuestion);
    await screen.findByRole('button',{name:'Retry that question'});
    expect(screen.getByText(failedQuestion)).toBeInTheDocument();
    fireEvent.change(input,{target:{value:'My separate unfinished draft.'}});
    fireEvent.click(screen.getByRole('button',{name:'Notes B'}));
    await screen.findByText('B prior answer.');
    expect(input).toHaveValue('');
    fireEvent.click(screen.getByRole('button',{name:'Notes A'}));
    await screen.findByText('A prior answer.');
    expect(input).toHaveValue('My separate unfinished draft.');
    expect(api.chat).toHaveBeenCalledTimes(1);
    expect(screen.getByText(failedQuestion)).toBeInTheDocument();
    api.chat.mockResolvedValueOnce({conversationId: 'a', reply: reply('retried', 'Recovered reply.')});
    fireEvent.click(screen.getByRole('button',{name:'Retry that question'}));
    await screen.findByText('Recovered reply.');
    expect(screen.getAllByText(failedQuestion)).toHaveLength(1);
    expect(api.chat).toHaveBeenLastCalledWith(expect.objectContaining({conversationId: 'a', message: failedQuestion}));
    expect(api.chat).toHaveBeenCalledTimes(2);
    expect(input).toHaveValue('My separate unfinished draft.');
  });
  it('keeps the server-persisted question and answer instead of offering a duplicate retry', async () => {
    const text = 'Summarize the latest case notes.';
    api.chat.mockRejectedValueOnce(new ApiError('unavailable', 503, ''));
    await openA();
    send(text);
    await screen.findByRole('button', { name: 'Retry that question' });
    fireEvent.click(screen.getByRole('button', { name: 'Notes B' }));
    await screen.findByText('B prior answer.');
    api.getConversation.mockResolvedValueOnce({id:'a', messages: [
      reply('saved-a','A prior answer.'),
      {...reply('saved-user',text),role:'user'},
      reply('saved-answer','Answer stored before the response was lost.'),
    ]});
    fireEvent.click(screen.getByRole('button', { name: 'Notes A' }));
    await screen.findByText('Answer stored before the response was lost.');
    expect(screen.getAllByText(text)).toHaveLength(1);
    expect(screen.queryByRole('button', { name: 'Retry that question' })).toBeNull();
    expect(screen.queryByText(/Previous questions? retained/)).toBeNull();
    expect(api.chat).toHaveBeenCalledTimes(1);
  });

  it('keeps failed text available without Retry when the history has an unrelated newer turn', async () => {
    const text = 'Summarize the latest case notes.';
    api.chat.mockRejectedValueOnce(new ApiError('unavailable', 503, ''));
    await openA();
    const input = send(text);
    await screen.findByRole('button', { name: 'Retry that question' });
    fireEvent.change(input, {target:{value:'A distinct draft.'}});
    fireEvent.click(screen.getByRole('button', { name: 'Notes B' }));
    await screen.findByText('B prior answer.');
    api.getConversation.mockResolvedValueOnce({id:'a', messages: [
      reply('saved-a','A prior answer.'),
      {...reply('other-user','Something else.'),role:'user'},
      reply('other-reply','Another tab added a reply.'),
    ]});
    fireEvent.click(screen.getByRole('button', { name: 'Notes A' }));
    await screen.findByText('Another tab added a reply.');
    expect(screen.getByText(/Previous questions? retained/)).toBeInTheDocument();
    expect(screen.getAllByText(text)).toHaveLength(1);
    expect(input).toHaveValue('A distinct draft.');
    expect(screen.queryByRole('button', { name: 'Retry that question' })).toBeNull();
    expect(api.chat).toHaveBeenCalledTimes(1);
  });

  it('does not let a late history response replace a recovered failure', async () => {
    const text = 'Summarize the latest case notes.';
    api.chat.mockRejectedValueOnce(new ApiError('unavailable', 503, ''));
    await openA();
    send(text);
    await screen.findByRole('button', { name: 'Retry that question' });
    let finish!: (response: unknown) => void;
    api.getConversation.mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
    fireEvent.click(screen.getByRole('button', { name: 'Notes B' }));
    await screen.findByText('Loading conversation…');
    fireEvent.click(screen.getByRole('button', { name: 'Notes A' }));
    await screen.findByRole('button', { name: 'Retry that question' });
    await act(async () => finish({id: 'b', messages: [reply('late-b','Late reply for B.')]}));
    expect(screen.getByRole('button', { name: 'Notes A' })).toHaveAttribute('aria-current', 'true');
    expect(screen.queryByText('Late reply for B.')).toBeNull();
    expect(screen.getAllByText(text)).toHaveLength(1);
    expect(api.chat).toHaveBeenCalledTimes(1);
  });

  it.each(['success', 'failure'] as const)('keeps an unconfirmed Q1 visible during and after an unrelated Q2 %s', async (outcome) => {
    const q1 = 'Preserve my first question.';
    const q2 = 'Separate second question.';
    api.chat.mockRejectedValueOnce(new ApiError('unavailable', 503, ''));
    await openA();
    send(q1);
    await screen.findByRole('button', {name:'Retry that question'});
    fireEvent.click(screen.getByRole('button', {name:'Notes B'}));
    await screen.findByText('B prior answer.');
    const changedHistory = [reply('saved-a','A prior answer.'), reply('other','Another tab added to this chat.')];
    api.getConversation.mockResolvedValueOnce({id:'a',messages:changedHistory});
    fireEvent.click(screen.getByRole('button', {name:'Notes A'}));
    await screen.findByText(q1);
    expect(screen.queryByRole('button', {name:'Retry that question'})).toBeNull();

    let settle!: () => void;
    api.chat.mockReturnValueOnce(new Promise((resolve,reject) => {
      settle=() => outcome === 'success'
        ? resolve({conversationId:'a',reply:reply('q2-reply','An answer to Q2.')})
        : reject(new ApiError('unavailable', 503, ''));
    }));
    send(q2);
    expect(screen.getByText(q1)).toBeInTheDocument();
    await act(async()=>settle());

    if (outcome === 'failure') {
      expect(screen.getByText(q1)).toBeInTheDocument();
      api.chat.mockResolvedValueOnce({conversationId:'a',reply:reply('q2-reply','An answer to Q2.')});
      fireEvent.click(screen.getByRole('button',{name:'Retry that question'}));
      expect(api.chat).toHaveBeenLastCalledWith(expect.objectContaining({conversationId:'a',message:q2}));
    }
    await screen.findByText('An answer to Q2.');
    expect(screen.getByText(q1)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', {name:'Notes B'}));
    await screen.findByText('B prior answer.');
    api.getConversation.mockResolvedValueOnce({id:'a', messages:[
      ...changedHistory, {...reply('q2-persisted',q2),role:'user'}, reply('q2-reply','An answer to Q2.'),
    ]});
    fireEvent.click(screen.getByRole('button', {name:'Notes A'}));
    await screen.findByText('An answer to Q2.');
    expect(screen.getByText(q1)).toBeInTheDocument();
    expect(screen.getAllByText(q2)).toHaveLength(1);
    expect(screen.queryByRole('button', {name:'Retry that question'})).toBeNull();
    expect(api.chat).toHaveBeenCalledTimes(outcome === 'success' ? 2 : 3);
  });

  it('does not clear several identical failed attempts from one visible server pair', async () => {
    const text = 'Check the same task.';
    api.chat.mockRejectedValue(new ApiError('unavailable', 503, ''));
    await openA();
    send(text);
    await screen.findByRole('button', {name:'Retry that question'});
    send(text);
    await screen.findByRole('button', {name:'Retry that question'});
    fireEvent.click(screen.getByRole('button', {name:'Notes B'}));
    await screen.findByText('B prior answer.');
    api.getConversation.mockResolvedValueOnce({id:'a', messages:[
      reply('saved-a','A prior answer.'),
      {...reply('persisted-user',text),role:'user'},
      reply('persisted-reply','One answer was stored.'),
    ]});
    fireEvent.click(screen.getByRole('button', {name:'Notes A'}));
    await screen.findByText('One answer was stored.');
    expect(screen.getAllByText(text)).toHaveLength(3);
    expect(screen.queryByRole('button', {name:'Retry that question'})).toBeNull();
    expect(api.chat).toHaveBeenCalledTimes(2);
  });

  it('does not mistake a known successful repeat for a prior failed attempt with the same text', async () => {
    const text = 'Check the same task.';
    api.chat.mockRejectedValueOnce(new ApiError('unavailable', 503, ''));
    api.chat.mockResolvedValueOnce({conversationId:'a', reply:reply('second-reply','Second request succeeded.')});
    await openA();
    send(text);
    await screen.findByRole('button', {name:'Retry that question'});
    send(text);
    await screen.findByText('Second request succeeded.');
    expect(screen.getByText(/Previous questions? retained/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', {name:'Notes B'}));
    await screen.findByText('B prior answer.');
    api.getConversation.mockResolvedValueOnce({id:'a', messages:[
      reply('saved-a','A prior answer.'),
      {...reply('persisted-second-user',text),role:'user'},
      reply('second-reply','Second request succeeded.'),
    ]});
    fireEvent.click(screen.getByRole('button', {name:'Notes A'}));
    await screen.findByText('Second request succeeded.');
    expect(screen.getAllByText(text)).toHaveLength(2);
    expect(screen.getByText(/Previous questions? retained/)).toBeInTheDocument();
    expect(screen.queryByRole('button', {name:'Retry that question'})).toBeNull();
    expect(api.chat).toHaveBeenCalledTimes(2);
  });

  it('does not orphan a demo-only fallback response when sending another question', async () => {
    demo.mockReturnValue(true);
    const text = 'My original demo question.';
    api.chat.mockRejectedValueOnce(new ApiError('unavailable', 503, ''));
    api.chat.mockResolvedValueOnce({conversationId:'a', reply:reply('second-reply','Second request succeeded.')});
    await openA();
    send(text);
    await screen.findByText(/this reply is a stub/);
    send('My second demo question.');
    await screen.findByText('Second request succeeded.');
    expect(screen.queryByText(/Previous questions? retained/)).toBeNull();
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(screen.getByText(/this reply is a stub/)).toBeInTheDocument();
  });
});
