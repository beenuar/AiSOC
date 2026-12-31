import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi, beforeEach } from 'vitest';

import { UpdateNotice } from './UpdateNotice';
import { deploymentApi, type UpdateStatus } from '@/lib/api';

function answer(status: Partial<UpdateStatus> | Error) {
  vi.spyOn(deploymentApi, 'getUpdateStatus').mockImplementation(() =>
    status instanceof Error
      ? Promise.reject(status)
      : Promise.resolve({
          state: 'current',
          running: '25.2.0',
          latest: null,
          url: null,
          detail: '',
          checked_at: null,
          ...status,
        } as UpdateStatus),
  );
}

describe('UpdateNotice', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('names the newer release and links to it', async () => {
    answer({ state: 'available', latest: '25.3.0', url: 'https://github.com/beenuar/AiSOC/releases/tag/v25.3.0' });
    render(<UpdateNotice />);
    const link = await screen.findByRole('link', { name: /25\.3\.0/ });
    expect(link).toHaveAttribute('href', 'https://github.com/beenuar/AiSOC/releases/tag/v25.3.0');
  });

  it('says the check is off and how to turn it on, rather than claiming up to date', async () => {
    answer({ state: 'disabled', detail: 'Update checks are off. Set AISOC_UPDATE_CHECK_URL to the release feed to let the API ask.' });
    render(<UpdateNotice />);
    expect(await screen.findByText(/AISOC_UPDATE_CHECK_URL/)).toBeInTheDocument();
    expect(screen.queryByText(/latest release/i)).not.toBeInTheDocument();
  });

  it('shows an unanswered check as unknown with its reason', async () => {
    answer({ state: 'unknown', detail: 'The release feed answered HTTP 500.' });
    render(<UpdateNotice />);
    expect(await screen.findByText(/could not check/i)).toBeInTheDocument();
    expect(screen.getByText(/HTTP 500/)).toBeInTheDocument();
  });

  it('treats a failed request as unknown, not as up to date', async () => {
    answer(new Error('network'));
    render(<UpdateNotice />);
    expect(await screen.findByText(/could not check/i)).toBeInTheDocument();
    expect(screen.queryByText(/latest release/i)).not.toBeInTheDocument();
  });

  it('says so when this is the latest release', async () => {
    answer({ state: 'current', latest: '25.2.0' });
    render(<UpdateNotice />);
    expect(await screen.findByText(/latest release/i)).toBeInTheDocument();
  });
});
