# `apps/web/public/demo/` — screencast assets

This directory is the **canonical home** for the AiSOC product tour recording
and the preview loop cut from it. The README, the documentation portal and the
onboarding hero link to the paths below; treat them as a stable contract.

| Asset | What it is | Size |
|---|---|---|
| `demo.mp4` | The 90-second product tour — 1 min 30 s, 1920×1080, H.264, no audio | ~2.7 MB |
| `hero.gif` | README preview loop, 10 s, 720px wide, cut from the Investigation Rail shot | ~1.4 MB |
| `demo-poster.png` | 1920×1080 still of the operations dashboard, used as a thumbnail | ~0.3 MB |

## What the recording shows, and what is real in it

The console of a live full-pipeline deployment, captured on **2026-12-04**
against `ghcr.io` `latest` images built the same day (console footer
`v24.1.0`): sign-in through the real login form, the alert queue the pipeline
produced, the Investigation Rail opening on a critical alert, a local-model
triage verdict rendered verbatim, the risk-based entity queue the fusion
service scored in-stream, the two cases created through the console's own
case-creation flow, the live CISA KEV catalogue (1,814 indicators at capture
time), and the operations dashboard as the closing frame.

Demo mode was off and nothing was seeded into the database. The five security
events are the labelled `aisoc_sample` set, pushed through
`POST /api/v1/onboarding/sample-data` — the setup wizard's **Load sample
data**, the same documented ingest endpoint a real connector uses — and
everything downstream of them (detection, fusion, entity-risk scoring,
triage) is the running services' own work, at real speed with no cuts.

**The triage verdicts in this recording are real local-model output.** Four
of the five alerts were triaged live by the bundled
`llama3.2:3b-instruct-q4_K_M` through the LiteLLM gateway — measured
1,039–1,201 prompt / 89–119 completion tokens per call, 191–218 s per triage
on the shared, heavily loaded capture host (the same model has measured ~25 s
on an otherwise idle CPU) — persisted to the ledger before recording started.
The fifth alert carries the deterministic fallback, and the rail renders each
verdict verbatim precisely so a reader can tell which path answered. No
hosted provider was configured and none has ever been exercised here.

This recording replaced the v23.5.0 *deployment walkthrough* (terminal
install + console, 2 min 1 s) when the screencast pipeline was repaired for
issue #2172 — the previous recorder walked a retired `/dashboard/*` route
layout and filmed ninety seconds of 404 page. The written form of the
deployment story lives in
[`apps/docs/docs/deployment/walkthrough.mdx`](../../../docs/docs/deployment/walkthrough.mdx),
which stands on its own.

## How it was produced

- **Recorder** — `apps/web/e2e/demo/screencast.spec.ts` (Playwright, Chromium,
  1920×1080, video on), following
  [`docs/demo/SCREENCAST_SHOTLIST.md`](../../../../docs/demo/SCREENCAST_SHOTLIST.md)
  shot for shot, signed in as a capture-only administrator created for the
  session and removed afterwards. The password never appears on screen — the
  form masks it.
- **Transcode** — `ffmpeg`: H.264/AAC `demo.mp4` (crf 22, faststart), and
  `hero.gif` cut from the Investigation Rail shot (window 26 s +10 s,
  palettegen, 720 px, 15 fps).
- **Verification** — frames were extracted from both the webm and the
  rendered gif and inspected before committing; the gif's window was chosen
  from those frames. The previous cut shipped ten seconds of 404 page because
  nobody looked.

## Re-recording

`pnpm aisoc:demo --record` reproduces the whole path against the seeded demo
stack (with the `visuals` compose profile, so the threat-intel shot shows the
live KEV catalogue) and writes all three assets here — anything captured that
way is demo-stack output and this file must say so if it is committed.
`.github/workflows/screencast.yml` records the same spec on manual trigger
and uploads the result as a workflow artifact; it commits nothing. For a
recording like the current one, point the recorder at a real stack:
`AISOC_SCREENCAST_URL` plus the `AISOC_SCREENCAST_EMAIL` /
`AISOC_SCREENCAST_PASSWORD` overrides, then the same ffmpeg steps (the gif
window is `AISOC_HERO_GIF_START` / `AISOC_HERO_GIF_DURATION`).

Keep the budget in mind if you replace them: these files are committed, so
every byte is cloned by everybody. `demo.mp4` under 8 MB and `hero.gif` under
5 MB are the ceilings; the current files are well inside both.
