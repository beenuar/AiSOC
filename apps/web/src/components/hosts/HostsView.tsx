"use client";

import { useState } from "react";
import Link from "next/link";
import useSWR from "swr";
import { hostsApi, type ExpectedSource, type HostInventory } from "@/lib/api";

const WINDOWS = [1, 24, 24 * 7] as const;
const STATUS_STYLE: Record<ExpectedSource["status"], string> = {
  reporting: "text-emerald-300",
  quiet: "text-sky-300",
  stale: "text-amber-300",
  silent: "text-red-300",
};

function when(iso: string | null): string {
  if (!iso) return "never";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().replace("T", " ").slice(0, 16);
}

function Figure({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="rounded-lg border border-border-subtle p-3">
      <div className="text-xs text-fg-muted">{label}</div>
      <div className="mt-1 text-lg font-semibold text-fg-primary">{value}</div>
    </div>
  );
}

function ExpectedForm({ onAdded }: { onAdded: () => void }) {
  const [kind, setKind] = useState<"host" | "collector">("host");
  const [name, setName] = useState("");
  const [minutes, setMinutes] = useState(60);
  const [error, setError] = useState<string | null>(null);
  const submit = async () => {
    setError(null);
    try {
      await hostsApi.addExpected({ kind, name: name.trim(), stale_after_minutes: minutes });
      setName("");
      onAdded();
    } catch (e) {
      setError(e instanceof Error ? e.message : "could not be added");
    }
  };
  return (
    <div className="flex flex-wrap items-end gap-2 text-sm">
      <label className="flex flex-col text-xs text-fg-muted">
        Kind
        <select
          value={kind}
          onChange={(e) => setKind(e.target.value as "host" | "collector")}
          className="rounded border border-border-subtle bg-transparent px-2 py-1 text-sm text-fg-primary"
        >
          <option value="host">Host</option>
          <option value="collector">Collector</option>
        </select>
      </label>
      <label className="flex flex-col text-xs text-fg-muted">
        Name
        <input
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="WS-01 or the collector's token label"
          className="rounded border border-border-subtle bg-transparent px-2 py-1 text-sm text-fg-primary"
        />
      </label>
      <label className="flex flex-col text-xs text-fg-muted">
        Stale after (minutes)
        <input
          type="number"
          min={5}
          max={10080}
          value={minutes}
          onChange={(e) => setMinutes(Number(e.target.value))}
          className="w-28 rounded border border-border-subtle bg-transparent px-2 py-1 text-sm text-fg-primary"
        />
      </label>
      <button
        type="button"
        disabled={!name.trim()}
        onClick={() => void submit()}
        className="rounded border border-border-subtle px-3 py-1 text-sm text-fg-primary disabled:opacity-50"
      >
        Expect it
      </button>
      {error ? <p className="w-full text-xs text-red-300">Not added: {error}</p> : null}
    </div>
  );
}

/** Hosts that send telemetry whether or not they alerted, the collectors that relay them, and expected sources that went quiet. */
export function HostsView() {
  const [hours, setHours] = useState<(typeof WINDOWS)[number]>(24);
  const [q, setQ] = useState("");
  const { data, error, isLoading, mutate } = useSWR<HostInventory>(
    ["hosts-inventory", hours, q],
    () => hostsApi.inventory({ hours, q }),
    {
      shouldRetryOnError: false,
    }
  );

  return (
    <div className="space-y-6 p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-fg-primary">Hosts and telemetry</h1>
          <p className="mt-0.5 text-sm text-fg-muted">
            Every host that sent an event, whether or not it alerted, and the collectors that
            relayed it. A host with no alerts is not healthy by default: register the ones you
            expect, and a silent one is flagged.
          </p>
        </div>
        <div className="flex gap-2">
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Filter hosts"
            aria-label="Filter hosts"
            className="rounded border border-border-subtle bg-transparent px-2 py-1 text-sm text-fg-primary"
          />
          <select
            aria-label="Window"
            value={hours}
            onChange={(e) => setHours(Number(e.target.value) as (typeof WINDOWS)[number])}
            className="rounded border border-border-subtle bg-transparent px-2 py-1 text-sm text-fg-primary"
          >
            <option value={1}>Last hour</option>
            <option value={24}>Last 24 hours</option>
            <option value={168}>Last 7 days</option>
          </select>
        </div>
      </div>

      {isLoading ? (
        <p className="text-sm text-fg-muted">Reading the event lake…</p>
      ) : error || !data ? (
        <p aria-live="polite" className="text-sm text-fg-muted">
          The host inventory could not be read{error instanceof Error ? `: ${error.message}` : ""}.
          It is built from the event lake; if the lake is not set up, nothing can be counted.
        </p>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <Figure label="Hosts sending telemetry" value={data.totals.hosts} />
            <Figure label="Collectors" value={data.totals.collectors} />
            <Figure label="Events" value={data.totals.events} />
            <Figure label="Events naming no host" value={data.totals.events_without_host} />
            <Figure
              label="Expected sources stale or silent"
              value={data.totals.stale + data.totals.silent}
            />
          </div>

          <section aria-label="Expected sources" className="space-y-2">
            <h2 className="text-sm font-semibold text-fg-primary">Expected hosts and collectors</h2>
            {data.expected.length ? (
              <ul className="divide-y divide-border-subtle rounded-lg border border-border-subtle">
                {data.expected.map((e) => (
                  <li key={e.id} className="flex flex-wrap items-center gap-3 px-3 py-2 text-sm">
                    <span className={`w-20 ${STATUS_STYLE[e.status]}`}>{e.status}</span>
                    <span className="text-fg-primary">{e.name}</span>
                    <span className="text-xs text-fg-muted">{e.kind}</span>
                    <span className="flex-1 text-xs text-fg-muted">{e.explanation}</span>
                    <button
                      type="button"
                      onClick={() => void hostsApi.removeExpected(e.id).then(() => mutate())}
                      className="text-xs text-fg-muted hover:underline"
                    >
                      Stop expecting
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-fg-muted">
                None registered. Name the hosts and collectors that should always report, and each
                is shown as reporting, quiet (within its own usual rhythm), stale or silent.
              </p>
            )}
            <ExpectedForm onAdded={() => void mutate()} />
          </section>

          <section aria-label="Collectors" className="space-y-2">
            <h2 className="text-sm font-semibold text-fg-primary">Collectors</h2>
            {data.collectors.length ? (
              <table className="w-full text-sm">
                <thead className="text-left text-xs text-fg-muted">
                  <tr>
                    <th className="py-1">Collector</th>
                    <th>Route</th>
                    <th>Hosts relayed</th>
                    <th>Events</th>
                    <th>Last event</th>
                  </tr>
                </thead>
                <tbody>
                  {data.collectors.map((c) => (
                    <tr key={c.name} className="border-t border-border-subtle text-fg-primary">
                      <td className="py-1">{c.name}</td>
                      <td className="text-fg-muted">{c.kind ?? ""}</td>
                      <td>{c.hosts}</td>
                      <td>{c.events}</td>
                      <td className="text-fg-muted">{when(c.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className="text-sm text-fg-muted">
                No collector named in this window. Events sent through an ingest token or the syslog
                listener carry the token&apos;s label as their collector; give each forwarder its
                own token to see it here.
              </p>
            )}
          </section>

          <section aria-label="Hosts" className="space-y-2">
            <h2 className="text-sm font-semibold text-fg-primary">Hosts</h2>
            {data.hosts.length ? (
              <table className="w-full text-sm">
                <thead className="text-left text-xs text-fg-muted">
                  <tr>
                    <th className="py-1">Host</th>
                    <th>Last event</th>
                    <th>Events</th>
                    <th>Alerts</th>
                    <th>Sources</th>
                    <th>Collectors</th>
                  </tr>
                </thead>
                <tbody>
                  {data.hosts.map((h) => (
                    <tr key={h.host} className="border-t border-border-subtle text-fg-primary">
                      <td className="py-1">
                        <Link href={h.explore} className="text-accent hover:underline">
                          {h.host}
                        </Link>
                      </td>
                      <td className="text-fg-muted">{when(h.last_seen)}</td>
                      <td>{h.events}</td>
                      <td>{h.alerts}</td>
                      <td className="text-xs text-fg-muted">{h.sources.join(", ")}</td>
                      <td className="text-xs text-fg-muted">{h.collectors.join(", ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className="text-sm text-fg-muted">
                No host sent telemetry in this window. Hosts are counted from events that name a
                machine:{" "}
                <Link href="/connectors" className="text-accent hover:underline">
                  connect a source
                </Link>{" "}
                or point a collector at the ingest inbox or syslog listener.
              </p>
            )}
          </section>
        </>
      )}
    </div>
  );
}
