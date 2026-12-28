"use client";

import { useState } from "react";
import Link from "next/link";
import useSWR from "swr";
import {
  agenticApi,
  type AgenticLabAnswers,
  type AgenticLabDrill,
  type AgenticLabResult,
} from "@/lib/api";

const EMPTY: AgenticLabAnswers = { verdict: "", scenario: "", action: "", evidence: [] };

function Choice({
  name,
  legend,
  options,
  value,
  onChange,
  disabled,
}: {
  name: string;
  legend: string;
  options: { value: string; label: string }[];
  value: string;
  onChange: (v: string) => void;
  disabled: boolean;
}) {
  return (
    <fieldset className="space-y-1">
      <legend className="text-sm font-medium text-fg-primary">{legend}</legend>
      {options.map((o) => (
        <label key={o.value} className="flex items-center gap-2 text-sm text-fg-primary">
          <input
            type="radio"
            name={name}
            value={o.value}
            checked={value === o.value}
            onChange={() => onChange(o.value)}
            disabled={disabled}
          />
          {o.label}
        </label>
      ))}
    </fieldset>
  );
}

function Result({ result }: { result: AgenticLabResult }) {
  const parts: [keyof AgenticLabResult["breakdown"], string][] = [
    ["verdict", "Is it an AI agent?"],
    ["scenario", "Containment scenario"],
    ["action", "First action"],
    ["evidence", "Deciding evidence"],
  ];
  return (
    <section
      aria-label="Your result"
      className="space-y-2 rounded-lg border border-border-subtle p-4"
    >
      <p className="text-lg font-semibold text-fg-primary">Score: {result.score} / 100</p>
      <ul className="space-y-1 text-sm">
        {parts.map(([part, label]) => {
          const p = result.breakdown[part];
          const show = (v: string | string[]) =>
            Array.isArray(v) ? v.join(", ") || "nothing" : v || "no answer";
          return (
            <li key={part} className={p.points === p.of ? "text-emerald-200" : "text-amber-200"}>
              {label}: {p.points}/{p.of} (you said {show(p.given)}; the answer is {show(p.expected)}
              )
            </li>
          );
        })}
      </ul>
      <p className="text-sm text-fg-primary">{result.explanation}</p>
    </section>
  );
}

function Drill({ id, onDone }: { id: string; onDone: () => void }) {
  const { data, error } = useSWR<AgenticLabDrill>(
    ["agentic-lab-drill", id],
    () => agenticApi.labDrill(id),
    { shouldRetryOnError: false }
  );
  const [answers, setAnswers] = useState<AgenticLabAnswers>(EMPTY);
  const [result, setResult] = useState<AgenticLabResult | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  if (error) return <p className="text-sm text-fg-muted">The drill could not be loaded.</p>;
  if (!data) return <p className="text-sm text-fg-muted">Loading the drill…</p>;
  const ready =
    answers.verdict && answers.scenario && answers.action && answers.evidence.length > 0;
  const submit = async () => {
    setFailed(null);
    try {
      setResult(await agenticApi.labAttempt(id, answers));
      onDone();
    } catch (e) {
      setFailed(e instanceof Error ? e.message : "the answer could not be scored");
    }
  };
  return (
    <section aria-label={data.title} className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold text-fg-primary">{data.title}</h2>
        <p className="text-xs text-amber-200">
          Training scenario: synthetic data, written to teach.
        </p>
        <p className="mt-2 text-sm text-fg-primary">{data.briefing}</p>
      </div>
      <fieldset className="space-y-1">
        <legend className="text-sm font-medium text-fg-primary">
          Evidence (tick what decided it)
        </legend>
        {data.evidence.map((e) => (
          <label key={e.id} className="flex items-start gap-2 text-sm text-fg-primary">
            <input
              type="checkbox"
              className="mt-1"
              checked={answers.evidence.includes(e.id)}
              disabled={!!result}
              onChange={(ev) =>
                setAnswers((a) => ({
                  ...a,
                  evidence: ev.target.checked
                    ? [...a.evidence, e.id]
                    : a.evidence.filter((x) => x !== e.id),
                }))
              }
            />
            {e.text}
          </label>
        ))}
      </fieldset>
      <div className="grid gap-4 sm:grid-cols-3">
        <Choice
          name="verdict"
          legend="Is it an AI agent?"
          options={data.questions.verdict}
          value={answers.verdict}
          onChange={(v) => setAnswers((a) => ({ ...a, verdict: v }))}
          disabled={!!result}
        />
        <Choice
          name="scenario"
          legend="Containment scenario"
          options={data.questions.scenario}
          value={answers.scenario}
          onChange={(v) => setAnswers((a) => ({ ...a, scenario: v }))}
          disabled={!!result}
        />
        <Choice
          name="action"
          legend="First action"
          options={data.questions.action}
          value={answers.action}
          onChange={(v) => setAnswers((a) => ({ ...a, action: v }))}
          disabled={!!result}
        />
      </div>
      {result ? (
        <Result result={result} />
      ) : (
        <button
          type="button"
          disabled={!ready}
          onClick={() => void submit()}
          className="rounded border border-border-subtle px-3 py-1.5 text-sm text-fg-primary disabled:opacity-50"
        >
          Submit answers
        </button>
      )}
      {failed ? (
        <p className="text-sm text-red-300">Your answers could not be scored: {failed}</p>
      ) : null}
    </section>
  );
}

/** Drills on AI attack agents: decide what it is, which scenario, the first action, and the evidence that decided it. */
export function TrainingLab() {
  const { data, error, mutate } = useSWR("agentic-lab", () => agenticApi.lab(), {
    shouldRetryOnError: false,
  });
  const [open, setOpen] = useState<string | null>(null);
  const best = new Map<string, number>();
  for (const a of data?.attempts ?? [])
    best.set(a.scenario_id, Math.max(best.get(a.scenario_id) ?? 0, a.score));
  return (
    <div className="mx-auto max-w-4xl space-y-6 p-6">
      <div>
        <h1 className="text-xl font-semibold text-fg-primary">AI attack agents: training lab</h1>
        <p className="mt-0.5 text-sm text-fg-muted">
          Drills on what an AI attack agent looks like and what to do about it. The scenarios are
          synthetic and say so; to replay your own closed incidents, use{" "}
          <Link href="/training" className="text-accent hover:underline">
            training mode
          </Link>
          .{" "}
          <Link href="/agentic" className="text-accent hover:underline">
            Back to AI attack agents
          </Link>
        </p>
      </div>
      {error ? (
        <p className="text-sm text-fg-muted">The lab could not be loaded.</p>
      ) : !data ? (
        <p className="text-sm text-fg-muted">Loading the lab…</p>
      ) : open ? (
        <>
          <button
            type="button"
            onClick={() => setOpen(null)}
            className="text-sm text-accent hover:underline"
          >
            All drills
          </button>
          <Drill key={open} id={open} onDone={() => void mutate()} />
        </>
      ) : (
        <ul className="divide-y divide-border-subtle rounded-lg border border-border-subtle">
          {data.drills.map((d) => (
            <li key={d.id} className="flex items-center gap-4 px-4 py-3">
              <div className="min-w-0 flex-1">
                <button
                  type="button"
                  onClick={() => setOpen(d.id)}
                  className="text-sm font-medium text-fg-primary hover:underline"
                >
                  {d.title}
                </button>
                <p className="text-xs text-fg-muted">{d.summary}</p>
              </div>
              <span className="text-xs text-fg-muted">{d.difficulty}</span>
              <span className="w-24 text-right text-xs text-fg-muted">
                {best.has(d.id) ? `best ${best.get(d.id)}/100` : "not tried"}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
