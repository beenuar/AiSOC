import type { CopilotMessage } from './api';

/** Provenance travels with persisted messages as well as the first response. */
export interface CopilotProvenance {
  source?: 'llm' | 'template' | null;
  notice?: string | null;
  grounding?: {
    uncited?: string[];
    citations?: Array<{ claim: string; refs: string[] }>;
  } | null;
  data_access?: Array<{ status: string; truncated?: boolean }>;
}

/** The dock and full page must not silently discard the same server warning. */
export function presentCopilotReply(
  reply: CopilotMessage & CopilotProvenance,
  metadata: CopilotProvenance = reply,
): CopilotMessage {
  if (reply.role !== 'assistant') return reply;
  const notices: string[] = [];
  if (metadata.notice) notices.push(metadata.notice);
  if (metadata.source === 'template' && !metadata.notice) {
    notices.push('This reply came from a built-in template, not a language model, and is not analysis of your environment.');
  }
  if (metadata.data_access?.some((read) => read.status !== 'ok')) {
    notices.push('Some data could not be checked. A failed read is not evidence of no activity.');
  }
  if (metadata.data_access?.some((read) => read.truncated)) {
    notices.push('Evidence was truncated. This answer does not cover all matching records.');
  }
  const grounding = metadata.grounding ?? reply.grounding;
  const uncited = grounding?.uncited ?? [];
  if (uncited.length > 0) {
    notices.push(`Not supported by anything this answer was given: ${uncited.join(', ')}. Verify before acting.`);
  }
  // Grounding comes from the records actually read, not IDs mentioned in prose.
  const sources = [];
  if (Array.isArray(grounding?.citations)) {
    for (const citation of grounding.citations) {
      if (!citation?.claim || typeof citation.claim !== 'string' || !Array.isArray(citation.refs)) continue;
      for (const ref of new Set(citation.refs)) {
        if (typeof ref !== 'string' || !ref.trim()) continue;
        const record = /^(alert|case):([\w-]+)$/.exec(ref);
        sources.push({
          label: `${citation.claim} · ${ref}`,
          href: record ? `/${record[1]}s/${record[2]}` : undefined,
        });
      }
    }
  }
  if (!notices.length && !sources.length) return reply;
  return {
    ...reply,
    content: notices.length ? [...new Set(notices), '', '---', '', reply.content].join('\n') : reply.content,
    citations: sources.length ? [...(reply.citations ?? []), ...sources] : reply.citations,
  };
}

export function presentCopilotResponse(
  response: { reply: CopilotMessage } & CopilotProvenance,
): CopilotMessage {
  return presentCopilotReply(response.reply, response);
}
