"use client";

import { useState } from "react";
import Link from "next/link";
import useSWR from "swr";
import { agenticApi, type AgenticBriefing } from "@/lib/api";

const PERIODS = [7, 30, 90] as const;

function duration(seconds: number | null): string {
  if (seconds === null) return "Not measured";
  if (seconds < 120) return `${Math.round(seconds)} seconds`;
  if (seconds < 7200) return `${Math.round(seconds / 60)} minutes`;
  return `${(seconds / 3600).toFixed(1)} hours`;
}

function Figure({ label, value, tone }: { label: string; value: string | number; tone?: string }) {
  return (
    <div className="rounded-lg border border-border-subtle p-3">
      <div className="text-xs text-fg-muted">{label}</div>
      <div className={`mt-1 text-lg font-semibold ${tone ?? "text-fg-primary"}`}>{value}</div>
    </div>
  );
}

function download(b: AgenticBriefing) {
  const blob = new Blob([b.markdown], { type: "text/markdown" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `ai-attack-agents-briefing-${b.period.to.slice(0, 10)}.md`;
  link.click();
  URL.revokeObjectURL(url);
}

/** One page for leadership: attacked, stopped and how fast, what is exposed, our own AI, and the decisions. */
export function ExecutiveBriefing() {
  const [days, setDays] = useState<(typeof PERIODS)[number]>(7);
  const { data, error, isLoading } = useSWR(
    ["agentic-briefing", days],
    () => agenticApi.briefing(days),
    { shouldRetryOnError: false }
  );

  return (
    <div className="mx-auto max-w-4xl space-y-6 p-6 print:p-0">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-fg-primary">
            AI attack agents: executive briefing
          </h1>
          <p className="mt-0.5 text-sm text-fg-muted print:hidden">
            Every figure is counted from this tenant&apos;s rows. Anything that could not be
            measured says so.{" "}
            <Link href="/agentic" className="text-accent hover:underline">
              Back to AI attack agents
            </Link>
          </p>
        </div>
        <div className="flex gap-2 print:hidden">
          <label className="text-xs text-fg-muted">
            <span className="sr-only">Period</span>
            <select
              value={days}
              onChange={(e) => setDays(Number(e.target.value) as (typeof PERIODS)[number])}
              className="rounded border border-border-subtle bg-transparent px-2 py-1 text-sm text-fg-primary"
            >
              {PERIODS.map((p) => (
                <option key={p} value={p}>
                  Last {p} days
                </option>
              ))}
            </select>
          </label>
          <button
            type="button"
            disabled={!data}
            onClick={() => data && void navigator.clipboard?.writeText(data.markdown)}
            className="rounded border border-border-subtle px-2 py-1 text-sm text-fg-primary disabled:opacity-50"
          >
            Copy as text
          </button>
          <button
            type="button"
            disabled={!data}
            onClick={() => data && download(data)}
            className="rounded border border-border-subtle px-2 py-1 text-sm text-fg-primary disabled:opacity-50"
          >
            Download
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="rounded border border-border-subtle px-2 py-1 text-sm text-fg-primary"
          >
            Print
          </button>
        </div>
      </div>

      {isLoading ? (
        <p className="text-sm text-fg-muted">Building the briefing…</p>
      ) : error || !data ? (
        <p aria-live="polite" className="text-sm text-fg-muted">
          The briefing could not be built{error instanceof Error ? `: ${error.message}` : ""}.
          Nothing is shown in its place.
        </p>
      ) : (
        <>
          <p className="text-base font-medium text-fg-primary">{data.headline}</p>

          <section aria-label="Were we attacked by AI agents?" className="space-y-2">
            <h2 className="text-sm font-semibold text-fg-primary">
              Were we attacked by AI agents?
            </h2>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <Figure
                label="AI attack agents"
                value={data.agents.ai_agents}
                tone={data.agents.ai_agents ? "text-red-300" : undefined}
              />
              <Figure label="Confirmed by behaviour" value={data.agents.confirmed} />
              <Figure label="Automated, not reasoning" value={data.agents.automated} />
              <Figure label="Our own authorised tests" value={data.agents.authorised_tests} />
            </div>
          </section>

          <section aria-label="Did we stop them?" className="space-y-2">
            <h2 className="text-sm font-semibold text-fg-primary">
              Did we stop them, and how fast?
            </h2>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <Figure
                label="Contained"
                value={data.response.ai_agents_contained}
                tone="text-emerald-300"
              />
              <Figure
                label="Not contained"
                value={data.response.ai_agents_not_contained}
                tone={data.response.ai_agents_not_contained ? "text-red-300" : undefined}
              />
              <Figure
                label="Median time to contain"
                value={duration(data.response.median_time_to_contain_seconds)}
              />
              <Figure
                label="Faster than the attacker"
                value={
                  data.response.ahead_of_attacker_rate === null
                    ? "Not measured"
                    : `${Math.round(data.response.ahead_of_attacker_rate * 100)}%`
                }
              />
            </div>
            {data.response.furthest_stage_uncontained ? (
              <p className="text-sm text-fg-primary">
                The furthest an uncontained agent got:{" "}
                <span className="text-red-200">{data.response.furthest_stage_uncontained}</span>.
              </p>
            ) : null}
          </section>

          <section aria-label="What would an AI agent reach first?" className="space-y-2">
            <h2 className="text-sm font-semibold text-fg-primary">
              What would an AI agent reach first?
            </h2>
            {data.exposure.measured ? (
              <>
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <Figure
                    label="Critical exposure"
                    value={data.exposure.critical ?? "Not measured"}
                  />
                  <Figure label="High exposure" value={data.exposure.high ?? "Not measured"} />
                  <Figure label="Assets scored" value={data.exposure.assets_scored} />
                </div>
                <ul className="list-disc pl-5 text-sm text-fg-primary">
                  {data.exposure.top.map((a) => (
                    <li key={a.name}>
                      {a.name} <span className="text-xs text-fg-muted">{a.band}</span>
                    </li>
                  ))}
                </ul>
              </>
            ) : (
              <p className="text-sm text-fg-muted">
                Not measured: no exposed asset has been discovered and scored. Run attack surface
                discovery to fill this in.
              </p>
            )}
          </section>

          <section aria-label="Are our own AI tools a way in?" className="space-y-2">
            <h2 className="text-sm font-semibold text-fg-primary">
              Are our own AI tools a way in?
            </h2>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
              <Figure label="AI tools nobody reviewed" value={data.own_ai.unreviewed_ai_assets} />
              <Figure label="Refused but still running" value={data.own_ai.refused_still_running} />
              <Figure
                label="Attempts to instruct our triage agent"
                value={data.own_ai.prompt_infections}
              />
            </div>
          </section>

          <section aria-label="How ready are we?" className="space-y-2">
            <h2 className="text-sm font-semibold text-fg-primary">How ready are we?</h2>
            <p className="text-sm text-fg-primary">
              Readiness {data.readiness.score}/100 ({data.readiness.stage}), over {data.readiness.measured} of {data.readiness.of} dimensions
              measured.
            </p>
            {data.readiness.next_steps.length ? (
              <ul className="list-disc pl-5 text-sm text-fg-primary">
                {data.readiness.next_steps.map((s) => (
                  <li key={s.key}>
                    {s.label}: {s.step}
                  </li>
                ))}
              </ul>
            ) : null}
          </section>

          <section aria-label="Decisions" className="space-y-2">
            <h2 className="text-sm font-semibold text-fg-primary">Decisions</h2>
            {data.decisions.length ? (
              <ol className="list-decimal space-y-1 pl-5 text-sm text-fg-primary">
                {data.decisions.map((d) => (
                  <li key={d.kind}>
                    <span className="font-medium">{d.title}.</span> {d.detail}
                  </li>
                ))}
              </ol>
            ) : (
              <p className="text-sm text-fg-muted">None this period.</p>
            )}
          </section>
        </>
      )}
    </div>
  );
}
