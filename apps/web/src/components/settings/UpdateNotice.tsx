'use client';

/**
 * Settings > About: whether a newer AiSOC release is out.
 *
 * The API only asks the release feed when the operator has turned the check
 * on (AISOC_UPDATE_CHECK_URL), so "off" is the normal answer and is shown as
 * that, with how to change it. A check that could not be answered, whether
 * the API said so or the request failed, reads "could not check", never
 * "up to date".
 */

import { useEffect, useState } from 'react';

import { deploymentApi, type UpdateStatus } from '@/lib/api';

type Shown = UpdateStatus | 'loading' | 'failed';

export function UpdateNotice() {
  const [status, setStatus] = useState<Shown>('loading');

  useEffect(() => {
    let active = true;
    deploymentApi
      .getUpdateStatus()
      .then((s) => active && setStatus(s))
      .catch(() => active && setStatus('failed'));
    return () => {
      active = false;
    };
  }, []);

  if (status === 'loading') {
    return <p className="text-sm text-gray-500">Checking for updates…</p>;
  }
  if (status === 'failed') {
    return <p className="text-sm text-amber-300">Could not check for updates: the API did not answer.</p>;
  }
  if (status.state === 'available') {
    return (
      <p className="text-sm text-emerald-300">
        A newer release is available:{' '}
        {status.url ? (
          <a className="underline hover:text-emerald-200" href={status.url} target="_blank" rel="noreferrer">
            AiSOC {status.latest}
          </a>
        ) : (
          <span>AiSOC {status.latest}</span>
        )}
        . This install runs {status.running}. The upgrade guide covers each kind of install.
      </p>
    );
  }
  if (status.state === 'current') {
    return <p className="text-sm text-gray-400">This is the latest release.</p>;
  }
  if (status.state === 'unknown') {
    return <p className="text-sm text-amber-300">Could not check for updates. {status.detail}</p>;
  }
  return <p className="text-sm text-gray-500">{status.detail}</p>;
}
