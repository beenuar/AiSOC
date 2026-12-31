import React, { useEffect, useMemo, useState } from "react";
import useBaseUrl from "@docusaurus/useBaseUrl";
import styles from "./styles.module.css";

/**
 * Every detection rule's status, read from /data/rule-status.csv, which
 * scripts/detection_rule_status.py writes and validate-detections.yml keeps
 * current. Fetched at runtime rather than imported, so a 1.6 MB table is not
 * bundled into every docs page.
 */

type Row = Record<string, string>;

const STATUSES = ["executable", "cannot_fire", "not_executable"] as const;
const LABEL: Record<string, string> = {
  executable: "Executable",
  cannot_fire: "Cannot fire",
  not_executable: "Not executable",
};
const PAGE = 100;

export function parseCsv(text: string): Row[] {
  const records: string[][] = [];
  let field = "";
  let record: string[] = [];
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') {
        field += '"';
        i++;
      } else if (c === '"') {
        quoted = false;
      } else {
        field += c;
      }
    } else if (c === '"') {
      quoted = true;
    } else if (c === ",") {
      record.push(field);
      field = "";
    } else if (c === "\n") {
      record.push(field);
      records.push(record);
      record = [];
      field = "";
    } else if (c !== "\r") {
      field += c;
    }
  }
  if (field || record.length) {
    record.push(field);
    records.push(record);
  }
  const [header, ...body] = records;
  if (!header) return [];
  return body.map((r) => Object.fromEntries(header.map((h, i) => [h, r[i] ?? ""])));
}

export default function RuleStatus(): JSX.Element {
  const url = useBaseUrl("/data/rule-status.csv");
  const [rows, setRows] = useState<Row[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string>("not_executable");
  const [category, setCategory] = useState<string>("");
  const [needsSample, setNeedsSample] = useState(false);
  const [query, setQuery] = useState("");
  const [shown, setShown] = useState(PAGE);

  useEffect(() => {
    let live = true;
    fetch(url)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.text();
      })
      .then((text) => live && setRows(parseCsv(text)))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [url]);

  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const r of rows ?? []) c[r.status] = (c[r.status] ?? 0) + 1;
    return c;
  }, [rows]);

  const categories = useMemo(
    () => Array.from(new Set((rows ?? []).map((r) => r.category))).sort(),
    [rows],
  );

  const matching = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (rows ?? []).filter(
      (r) =>
        (!status || r.status === status) &&
        (!category || r.category === category) &&
        (!needsSample || r.sample === "no") &&
        (!q || `${r.id} ${r.name} ${r.techniques} ${r.reason}`.toLowerCase().includes(q)),
    );
  }, [rows, status, category, needsSample, query]);

  if (error) {
    return (
      <p className={styles.note}>
        The rule list could not be loaded ({error}). The same data is in{" "}
        <a href={url}>rule-status.csv</a>.
      </p>
    );
  }
  if (!rows) return <p className={styles.note}>Loading the rule list…</p>;

  return (
    <div>
      <div className={styles.counts}>
        {STATUSES.map((s) => (
          <button
            key={s}
            type="button"
            className={s === status ? styles.active : styles.count}
            onClick={() => {
              setStatus(s === status ? "" : s);
              setShown(PAGE);
            }}
          >
            <strong>{(counts[s] ?? 0).toLocaleString("en-US")}</strong> {LABEL[s]}
          </button>
        ))}
      </div>
      <div className={styles.filters}>
        <label>
          Category{" "}
          <select value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">All</option>
            {categories.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        </label>
        <label>
          <input type="checkbox" checked={needsSample} onChange={(e) => setNeedsSample(e.target.checked)} /> Needs a
          sample
        </label>
        <input
          className={styles.search}
          type="search"
          placeholder="Search id, name, technique, reason"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          aria-label="Search rules"
        />
        <a href={url} download>
          Download CSV
        </a>
      </div>
      <p className={styles.note}>
        {matching.length.toLocaleString("en-US")} rules match
        {matching.length > shown ? `, showing the first ${shown.toLocaleString("en-US")}` : ""}.
      </p>
      <table className={styles.table}>
        <thead>
          <tr>
            <th>Rule</th>
            <th>Status</th>
            <th>Why</th>
            <th>ATT&amp;CK</th>
            <th>Sample</th>
          </tr>
        </thead>
        <tbody>
          {matching.slice(0, shown).map((r) => (
            <tr key={r.path}>
              <td>
                <a href={`https://github.com/beenuar/AiSOC/blob/main/${r.path}`}>{r.id || r.path}</a>
                <div className={styles.name}>{r.name}</div>
              </td>
              <td>{LABEL[r.status] ?? r.status}</td>
              <td>{r.reason || (r.needs_vendor ? `needs vendor field ${r.needs_vendor}` : "")}</td>
              <td>{r.techniques}</td>
              <td>{r.sample === "yes" ? "yes" : "needed"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {matching.length > shown && (
        <button type="button" className={styles.more} onClick={() => setShown(shown + PAGE)}>
          Show {Math.min(PAGE, matching.length - shown)} more
        </button>
      )}
    </div>
  );
}
