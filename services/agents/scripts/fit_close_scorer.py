#!/usr/bin/env python3
"""Fit the closure scorer on analyst-labelled outcomes and version it.

Reads every alert an analyst has personally dispositioned (the only labels
with ground-truth authority), fits a small logistic model over the same
observable features ``app.closure.scorer`` computes at decision time, runs a
5-fold cross-validated operating table so the chosen auto-close threshold is
a measured number rather than a wish, and installs the result as the new
active model row.

Run inside ``aisoc-agents`` (asyncpg + DATABASE_URL are already there):

    docker exec aisoc-agents python3 /app/scripts/fit_close_scorer.py --dry-run
    docker exec aisoc-agents python3 /app/scripts/fit_close_scorer.py

Rerun weekly; analyst overrides keep accruing as fresh labels.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import random
import sys

LABELLED_SQL = """
SELECT
    CASE WHEN disposition IN ('benign','false_positive','dismissed','likely_benign',
                              'benign_true_positive') THEN 1 ELSE 0 END AS y,
    COALESCE(triage_groundedness, 0)::float8 AS grounded,
    CASE WHEN triage_ungrounded THEN 1.0 ELSE 0.0 END AS ungrounded,
    CASE WHEN lower(severity) IN ('critical','high','severe') THEN 1.0 ELSE 0.0 END AS crit,
    LEAST(GREATEST(jsonb_array_length(COALESCE(source_event_ids,'[]'::jsonb)), 1), 50)::float8 AS events,
    CASE WHEN src_ip_class = 'internal' THEN 1.0 ELSE 0.0 END AS internal
FROM alerts
WHERE disposition_source = 'analyst'
  AND disposition IS NOT NULL
"""

FEATURES = ("grounded", "ungrounded", "crit", "events", "internal")


def _normalise_dsn(dsn: str) -> str:
    return dsn.replace("postgresql+asyncpg://", "postgresql://")


def sigmoid(z: float) -> float:
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


def fit(rows, iters=6000, lr=0.3, l2=0.01):
    """Plain logistic regression, L2 on the coefficients (bias unpenalised).

    250 rows and 5 features do not deserve an ML dependency; this is the same
    gradient descent a library would run, visible and deterministic.
    """
    dim = 1 + len(FEATURES)
    w = [0.0] * dim
    n = max(1, len(rows))
    for _ in range(iters):
        g = [0.0] * dim
        for y, x in rows:
            p = sigmoid(sum(wi * xi for wi, xi in zip(w, x))) - y
            for j, xi in enumerate(x):
                g[j] += p * xi
        for j in range(dim):
            pen = l2 * w[j] if j > 0 else 0.0
            w[j] -= lr * (g[j] / n + pen)
    return w


def predict(w, x):
    return sigmoid(sum(wi * xi for wi, xi in zip(w, x)))


def operating_table(scored, grid=(0.99, 0.97, 0.95, 0.9, 0.85, 0.8, 0.7, 0.6)):
    n = len(scored)
    total_good = sum(y for _, y in scored)
    out = []
    for th in grid:
        cl = [y for p, y in scored if p >= th]
        if not cl:
            out.append((th, 0.0, None, 0, 0.0))
            continue
        good = sum(cl)
        out.append((th, len(cl) / n, good / len(cl), len(cl) - good, good / max(1, total_good)))
    return out


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="print the fitted model and calibration; install nothing")
    ap.add_argument("--precision-target", type=float, default=0.995, help="min CV precision for the auto-close threshold")
    ap.add_argument("--min-coverage", type=float, default=0.05, help="auto-close threshold must cover at least this share")
    ap.add_argument("--source", default="manual")
    args = ap.parse_args()

    import asyncpg

    dsn = _normalise_dsn(os.environ.get("DATABASE_URL", "").strip())
    if not dsn:
        print("DATABASE_URL not set", file=sys.stderr)
        return 2
    conn = await asyncpg.connect(dsn=dsn)
    try:
        data = await conn.fetch(LABELLED_SQL)
        # asyncpg hands numeric-typed CASE literals back as Decimal; the fit
        # works on plain floats.
        rows = [
            (
                int(r["y"]),
                [1.0] + [float(v) for v in (r["grounded"], r["ungrounded"], r["crit"], r["events"], r["internal"])],
            )
            for r in data
        ]
        if len(rows) < 50 or sum(y for y, _ in rows) == 0 or sum(y for y, _ in rows) == len(rows):
            print(f"not enough signal to fit (n={len(rows)})", file=sys.stderr)
            return 3

        random.seed(11)  # deterministic fit; reruns only change with new data
        idx = list(range(len(rows)))
        random.shuffle(idx)
        folds = [idx[i::5] for i in range(5)]
        cv: list[tuple[float, int]] = []
        for f in range(5):
            test = set(folds[f])
            tr = [rows[i] for i in idx if i not in test]
            w_cv = fit(tr)
            cv.extend((predict(w_cv, rows[i][1]), rows[i][0]) for i in sorted(test))

        table = operating_table(cv)
        print("CV operating table  (threshold, close-share, precision, missed-TP, recall)")
        for th, share, prec, miss, rec in table:
            prec_s = "  n/a" if prec is None else f"{prec * 100:5.1f}%"
            print(f"  {th:.2f}  {share * 100:5.1f}%  {prec_s}  miss={miss}  recall={rec * 100:5.1f}%")

        chosen = 0.95
        for th, share, prec, _miss, _rec in table:
            if prec is not None and prec >= args.precision_target and share >= args.min_coverage and th <= 0.97:
                chosen = th
        w = fit(rows)
        weights = {"intercept": w[0], **{name: w[j + 1] for j, name in enumerate(FEATURES)}}
        fast_floor = round(chosen - 0.10, 3)
        chosen_row = next((t for t in table if abs(t[0] - chosen) < 1e-9), None)
        metrics = {
            "cv_threshold": chosen,
            "cv_close_share": chosen_row[1] if chosen_row else None,
            "cv_precision": chosen_row[2] if chosen_row else None,
            "cv_missed_tp": chosen_row[3] if chosen_row else None,
            "cv_recall": chosen_row[4] if chosen_row else None,
        }
        print("\nfitted weights:", json.dumps({k: round(v, 4) for k, v in weights.items()}))
        print(f"auto_close_threshold={chosen} fast_confirm_floor={fast_floor} n={len(rows)}")

        if args.dry_run:
            print("dry run: nothing installed")
            return 0

        async with conn.transaction():
            cur = await conn.fetchval("SELECT COALESCE(MAX(version), 0) FROM aisoc_scorer_model")
            version = int(cur) + 1
            await conn.execute("UPDATE aisoc_scorer_model SET is_active = false WHERE is_active")
            await conn.execute(
                "INSERT INTO aisoc_scorer_model (version, features, weights, auto_close_threshold, "
                "fast_confirm_floor, n_samples, metrics, source, is_active) "
                "VALUES ($1, $2::jsonb, $3::jsonb, $4, $5, $6, $7::jsonb, $8, true)",
                version,
                json.dumps(list(FEATURES)),
                json.dumps(weights),
                float(chosen),
                float(fast_floor),
                len(rows),
                json.dumps(metrics),
                args.source,
            )
        print(f"installed scorer model v{version} as active")
        return 0
    finally:
        await conn.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
