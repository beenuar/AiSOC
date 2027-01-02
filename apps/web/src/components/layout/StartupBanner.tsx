'use client';

/**
 * Says "AiSOC is still starting" while core services come up.
 *
 * Without it, a freshly booted stack looks broken: panels fail one by one
 * and the onboarding page says "Failed to load connector catalog". This
 * polls `/api/startup` (served by the console itself, so it answers while
 * the API is down) and disappears once every service responds. If the
 * check itself cannot be reached it shows nothing rather than guessing.
 */
import useSWR from 'swr';
import { Loader2 } from 'lucide-react';
import { useLocale } from '@/components/i18n/LocaleProvider';

interface StartupState {
  ready: boolean;
  services: { name: string; ready: boolean }[];
}

async function readStartup(): Promise<StartupState> {
  const res = await fetch('/api/startup', { cache: 'no-store' });
  if (!res.ok) throw new Error(`startup ${res.status}`);
  return (await res.json()) as StartupState;
}

export function StartupBanner() {
  const { t } = useLocale();
  const { data } = useSWR('aisoc-startup', readStartup, {
    // Poll only while something is still starting; stop once ready.
    refreshInterval: (latest) => (latest && !latest.ready ? 5_000 : 0),
    revalidateOnFocus: false,
    shouldRetryOnError: false,
  });

  if (!data || data.ready) return null;
  const waiting = data.services.filter((s) => !s.ready).map((s) => s.name);
  if (waiting.length === 0) return null;

  return (
    <div
      role="status"
      aria-live="polite"
      className="mb-4 flex items-start gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-200"
    >
      <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
      <div>
        <p className="font-medium">{t('startup.title')}</p>
        <p className="text-amber-200/80">
          {t('startup.waiting', { services: waiting.join(', ') })}
        </p>
      </div>
    </div>
  );
}
