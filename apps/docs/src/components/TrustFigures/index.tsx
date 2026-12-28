import React from "react";
import trustData from "@site/static/data/trust.json";
import styles from "./styles.module.css";

type Trust = {
  requiredChecks: { count: number; branch: string | null; enforcedFrom: string | null };
  gateScripts: number;
  claims: { total: number; gated: number; partial: number; noGate: number };
  detections: { executable: number; onDisk: number };
  benchmark: { date: string; agentVersion: string; commit: string; kind: "substrate" | "live"; mitreAccuracy: number | null } | null;
  codeScanning: { openAlerts: number | null; measured: boolean; note: string };
  agenticTempo: {
    synthetic: boolean;
    seed: number;
    precision: number | null;
    recall: number | null;
    agents: number;
    agentsCaught: number;
    peopleCalledAgents: number;
    people: number;
    scannersCalledAgents: number;
    scanners: number;
    knownMisses: string;
  };
};

const data = trustData as Trust;

function Figure({ value, label, detail }: { value: string; label: string; detail: React.ReactNode }) {
  return (
    <div className={styles.figure}>
      <div className={styles.value}>{value}</div>
      <div className={styles.label}>{label}</div>
      <div className={styles.detail}>{detail}</div>
    </div>
  );
}

export default function TrustFigures(): JSX.Element {
  const b = data.benchmark;
  return (
    <div className={styles.grid}>
      <Figure
        value={String(data.requiredChecks.count)}
        label="required checks on every change to main"
        detail={<>A pull request cannot merge until all of them pass.</>}
      />
      <Figure value={String(data.gateScripts)} label="gate scripts" detail={<>Each runs alone from <code>scripts/</code>; most have a self-test.</>} />
      <Figure
        value={`${data.claims.gated} of ${data.claims.total}`}
        label="documented claims with a gate behind them"
        detail={
          <>
            {data.claims.partial} partly gated, {data.claims.noGate} with none.
          </>
        }
      />
      <Figure
        value={`${data.detections.executable.toLocaleString("en-US")}`}
        label={`of ${data.detections.onDisk.toLocaleString("en-US")} detection rules proven to fire`}
        detail={<>Replayed through their real connector and the real engine and watched to fire.</>}
      />
      <Figure
        value={b ? b.date : "none"}
        label="last benchmark run"
        detail={
          b ? (
            <>
              {b.agentVersion} at {b.commit},{" "}
              {b.kind === "substrate" ? "a deterministic substrate run with no model call" : "a live run against a model"}.
            </>
          ) : (
            <>No run has been published.</>
          )
        }
      />
      <Figure
        value={`${data.agenticTempo.agentsCaught} of ${data.agenticTempo.agents}`}
        label="simulated AI attack agents called agents"
        detail={
          <>
            {data.agenticTempo.peopleCalledAgents} of {data.agenticTempo.people} simulated people and{" "}
            {data.agenticTempo.scannersCalledAgents} of {data.agenticTempo.scanners} scanners were called agents.{" "}
            {data.agenticTempo.synthetic ? "Synthetic, labelled traces run through the real tracker; not field traffic." : null}
          </>
        }
      />
      <Figure
        value={data.codeScanning.measured ? String(data.codeScanning.openAlerts) : "not measured"}
        label="open code-scanning alerts"
        detail={
          data.codeScanning.measured ? (
            <>Counted from the code-scanning API when this site was built.</>
          ) : (
            <>This build did not count them; a zero would claim a measurement nobody took.</>
          )
        }
      />
    </div>
  );
}
