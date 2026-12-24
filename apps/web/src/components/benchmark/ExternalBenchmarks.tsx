/**
 * Outside benchmarks on the public scoreboard.
 *
 * Every other card on `/benchmark` grades AiSOC on incidents AiSOC wrote.
 * This one renders `src/data/external-benchmarks.json`, which
 * `scripts/external_benchmarks.py` writes from CyberSOCEval's own upstream
 * scorer in the weekly wet eval. CI fails when the snapshot and the docs page
 * disagree, and a suite with no run reads "not measured", never 0%.
 */
import snapshot from '@/data/external-benchmarks.json';

type ModelResult = {
  model: string;
  measured: boolean;
  reason?: string;
  exact_match?: number;
  jaccard?: number;
  correct?: number;
  graded?: number;
};

type SuiteResult = { title: string; measures: string; models: ModelResult[] };

type Snapshot = {
  generated_at: string | null;
  purplellama_commit: string;
  data_commit: string;
  measured: boolean;
  reason: string;
  suites: Record<string, SuiteResult>;
};

const data = snapshot as Snapshot;

function pct(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

export function ExternalBenchmarks() {
  const suites = Object.entries(data.suites);
  return (
    <div className="rounded-2xl border border-white/10 bg-white/[0.02] p-8">
      <h3 className="text-xl font-semibold tracking-tight text-white">Outside benchmarks</h3>
      <p className="mt-2 max-w-3xl text-sm text-gray-400">
        CyberSOCEval, run through its own upstream scorer at a pinned commit (PurpleLlama{' '}
        <code className="text-gray-300">{data.purplellama_commit.slice(0, 12)}</code>, data{' '}
        <code className="text-gray-300">{data.data_commit.slice(0, 12)}</code>) against the models AiSOC
        is configured with. These are questions AiSOC did not write.
      </p>
      {!data.measured && (
        <p className="mt-4 rounded-md border border-amber-500/20 bg-amber-500/[0.04] px-4 py-3 text-sm text-amber-200">
          Not measured: {data.reason || 'no run has been recorded'}. The weekly wet eval runs these when a model
          key is configured.
        </p>
      )}
      <div className="mt-6 overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="text-gray-400">
            <tr>
              <th className="py-2 pr-4 font-medium">Suite</th>
              <th className="py-2 pr-4 font-medium">Model</th>
              <th className="py-2 pr-4 font-medium">Exact match</th>
              <th className="py-2 pr-4 font-medium">Mean Jaccard</th>
            </tr>
          </thead>
          <tbody className="text-gray-200">
            {suites.flatMap(([key, suite]) =>
              suite.models.length === 0
                ? [
                    <tr key={key} className="border-t border-white/5">
                      <td className="py-2 pr-4">{suite.title}</td>
                      <td className="py-2 pr-4 text-gray-500">none</td>
                      <td className="py-2 pr-4 text-gray-500">not measured</td>
                      <td className="py-2 pr-4 text-gray-500">not measured</td>
                    </tr>,
                  ]
                : suite.models.map((m) => (
                    <tr key={`${key}-${m.model}`} className="border-t border-white/5">
                      <td className="py-2 pr-4">{suite.title}</td>
                      <td className="py-2 pr-4 font-mono text-xs">{m.model}</td>
                      <td className="py-2 pr-4">
                        {m.measured && m.exact_match !== undefined
                          ? `${pct(m.exact_match)} (${m.correct}/${m.graded})`
                          : `not measured${m.reason ? ` (${m.reason})` : ''}`}
                      </td>
                      <td className="py-2 pr-4">
                        {m.measured && m.jaccard !== undefined ? m.jaccard.toFixed(3) : 'not measured'}
                      </td>
                    </tr>
                  )),
            )}
          </tbody>
        </table>
      </div>
      {data.generated_at && <p className="mt-4 text-xs text-gray-500">Run at {data.generated_at}.</p>}
    </div>
  );
}
