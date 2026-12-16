import Link from 'next/link';
import type { CopilotMessage } from '@/lib/api';

const chip = 'inline-flex max-w-full items-center gap-1 break-all rounded-full border border-slate-700/70 bg-slate-900/60 px-2 py-0.5 text-[11px]';

export function CopilotCitations({ citations }: Pick<CopilotMessage, 'citations'>) {
  if (!citations?.length) return null;
  return (
    <div className="mt-3 flex flex-wrap gap-1.5">
      {citations.map(({ label, kind, href }, idx) => {
        const text = (
          <>
            <span className="text-slate-500">{kind ?? 'ref'}:</span>
            {label}
          </>
        );
        // Only link to known record detail pages. Demo labels and other evidence stay readable.
        return typeof href === 'string' && /^\/(alerts|cases)\/[\w-]+$/.test(href) ? (
          <Link
            key={idx}
            href={href}
            prefetch={false}
            className={`${chip} text-emerald-300 underline hover:text-emerald-200`}
          >
            {text}
          </Link>
        ) : (
          <span key={idx} className={`${chip} text-slate-300`}>{text}</span>
        );
      })}
    </div>
  );
}
