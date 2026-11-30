/**
 * The setup wizard's model step.
 *
 * It reports where a local model landed, and lets a hosted provider be
 * configured without leaving the wizard. Both halves matter: the local one
 * cannot configure anything (switching Ollama onto a GPU needs the Docker
 * socket, which a web service must not have), and the hosted one used to
 * send a first-run operator to a settings page to find the same form.
 *
 * `swr` is mocked with a keyed cache, the way `SettingsView.byok.test.tsx`
 * does it, so a test states the data each hook sees rather than racing a
 * real fetch in jsdom.
 */

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { ModelPlacement } from './ModelPlacement';

const swrData = vi.hoisted(() => new Map<string, unknown>());
const swrErrors = vi.hoisted(() => new Map<string, unknown>());
const swrLoadingKeys = vi.hoisted(() => new Set<string>());

vi.mock('swr', () => ({
  __esModule: true,
  default: (key: unknown) => {
    const k = typeof key === 'string' ? key : JSON.stringify(key);
    return {
      data: swrData.get(k),
      error: swrErrors.get(k),
      isLoading: swrLoadingKeys.has(k),
      mutate: vi.fn(),
    };
  },
}));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    llmApi: { runtime: vi.fn() },
    deploymentApi: { ...actual.deploymentApi, getLlmCredential: vi.fn() },
  };
});

const RUNTIME_KEY = 'onboarding:llm-runtime';
const CREDENTIAL_KEY = 'onboarding:llm-credential';

const CPU_RUNTIME = {
  placement: 'cpu',
  detail: 'Running on the CPU.',
  options: ['make up-gpu'],
  model: 'llama3.2:3b-instruct-q4_K_M',
  vram_bytes: 0,
};

describe('ModelPlacement', () => {
  beforeEach(() => {
    swrData.clear();
    swrErrors.clear();
    swrLoadingKeys.clear();
    swrData.set(RUNTIME_KEY, CPU_RUNTIME);
    swrData.set(CREDENTIAL_KEY, null);
  });

  it('reports where the local model is running without offering to move it', async () => {
    render(<ModelPlacement />);

    expect(await screen.findByText('On the CPU')).toBeInTheDocument();
    expect(screen.getByText('Running on the CPU.')).toBeInTheDocument();
    // The remedy is a shell command, shown rather than offered as a button:
    // a web service that could restart containers would need the Docker
    // socket, which is a container-escape path rather than a feature.
    expect(screen.getByText('make up-gpu')).toBeInTheDocument();
  });

  it('configures a hosted provider in place rather than sending the operator away', async () => {
    render(<ModelPlacement />);

    // One click to the form. The card carries its own empty state, so there
    // is deliberately no wrapper button in front of it.
    await userEvent.click(await screen.findByRole('button', { name: /configure byok/i }));

    await waitFor(() => {
      expect(screen.getByRole('combobox', { name: /provider/i })).toBeInTheDocument();
    });
    // The same form Settings renders, including the cloud families, rather
    // than a second copy that could drift from it.
    const options = Array.from(
      screen.getByRole('combobox', { name: /provider/i }).querySelectorAll('option'),
    ).map((o) => o.getAttribute('value'));
    expect(options).toEqual(
      expect.arrayContaining(['openai', 'azure-openai', 'google-gemini', 'google-vertex', 'aws-bedrock']),
    );
  });

  it('shows the saved credential straight away when one already exists', async () => {
    swrData.set(CREDENTIAL_KEY, {
      provider: 'google-gemini',
      base_url: null,
      model: 'gemini-2.0-flash',
      has_api_key: true,
      settings: {},
      enabled: true,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      last_rotated_at: null,
    });

    render(<ModelPlacement />);

    expect(await screen.findByText(/Google Gemini/)).toBeInTheDocument();
  });

  it('says the probe failed rather than inventing a placement', async () => {
    swrData.delete(RUNTIME_KEY);
    swrErrors.set(RUNTIME_KEY, new Error('unreachable'));

    render(<ModelPlacement />);

    expect(await screen.findByText(/Could not determine where the model is running/)).toBeInTheDocument();
  });
});
