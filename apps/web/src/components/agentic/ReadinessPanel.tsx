"use client";

import useSWR from "swr";
import { agenticApi, type AgenticMaturity } from "@/lib/api";

function Bar({ level }: { level: number | null }) {
  return (
    <span className="flex gap-0.5" aria-hidden>
      {[1, 2, 3].map((i) => (
        <span
          key={i}
          className={`h-2 w-5 rounded-sm ${level !== null && level >= i ? "bg-emerald-400" : "bg-gray-700"}`}
        />
      ))}
    </span>
  );
}

/** Readiness against AI attack agents, measured from what is configured and seen. */
export function ReadinessPanel() {
  const { data, error } = useSWR<AgenticMaturity>("agentic-maturity", () => agenticApi.maturity(), {
    shouldRetryOnError: false,
  });
  if (error) return <p className="text-sm text-fg-muted">Readiness could not be measured.</p>;
  if (!data) return <p className="text-sm text-fg-muted">Measuring readiness…</p>;
  return (
    <section
      aria-label="Readiness against AI attack agents"
      className="space-y-3 rounded-lg border border-border-subtle p-4"
    >
      <div className="flex flex-wrap items-baseline gap-3">
        <h2 className="text-sm font-semibold text-fg-primary">
          Readiness against AI attack agents
        </h2>
        <span className="text-lg font-semibold text-fg-primary">{data.score}/100</span>
        <span className="text-xs text-fg-muted">
          {data.stage}, over {data.measured} of {data.of} dimensions measured
        </span>
      </div>
      <ul className="grid gap-2 sm:grid-cols-2">
        {data.dimensions.map((d) => (
          <li key={d.key} className="space-y-1">
            <div className="flex items-center gap-2 text-sm text-fg-primary">
              <Bar level={d.level} />
              <span>{d.label}</span>
              <span className="text-xs text-fg-muted">
                {d.level === null ? "not measured" : `${d.level}/${d.of}`}
              </span>
            </div>
            <p className="text-xs text-fg-muted">{d.evidence.join("; ")}</p>
            {d.next_step ? <p className="text-xs text-amber-200">Next: {d.next_step}</p> : null}
          </li>
        ))}
      </ul>
    </section>
  );
}
