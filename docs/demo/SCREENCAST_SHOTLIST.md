# 90-second AiSOC demo screencast — shot list

> The canonical script for the public product walkthrough.
>
> If you're recording the screencast, **follow this file frame-by-frame**.
> If you're editing the marketing site to embed the cut, the file path
> the player loads is `apps/web/public/demo/demo.mp4` (master) and
> `apps/web/public/demo/demo-poster.png` (poster). `pnpm aisoc:demo
> --record` writes both to that directory;
> `.github/workflows/screencast.yml` records the same spec and uploads
> the result as a workflow artifact without committing anything.
>
> Total target runtime: **86s ±4s**. The sign-in segment is real typing,
> so a few seconds of wall-clock drift between cuts is normal; anything
> beyond 92s gets re-cut.
>
> Every route below is the console's **current** information
> architecture — `/alerts`, `/cases`, `/threat-intel`, top-level. The
> previous revision of this list walked the retired `/dashboard/*`
> prefix, and the recorder faithfully filmed ninety seconds of 404 page
> (issue #2172, defect 4). If a route in this file ever 404s, the fix is
> to rewrite the shot against the live console, not to patch the path.

## Pre-roll + sign-in (0:00 — 0:06)

* **Visual:** the `/login` card on dark — the honest first frame of the
  product (an unauthenticated session is redirected here from `/`
  anyway). Two quiet seconds, then the recorder types the credentials
  and submits; the password field stays masked. Kept in the cut because
  the front door is part of the product — and an honest recording
  doesn't teleport past authentication.
* **Voice (8 words):** "Sign in. Everything you'll see is live."
* **Cut on:** the console shell replacing the login form.

## Shot 1 · Alert queue (0:06 — 0:18)

* **Visual:** `/alerts?view=alerts` — the two-pane alert workbench. The
  queue lists the alerts the pipeline produced, each row carrying its
  source, severity and triage status.
* **Voice (14 words):** "Alerts land here from your connectors,
  normalised, correlated, and triaged as they arrive."
* **Cut on:** the queue fully rendered, severity chips visible.

## Shot 2 · Investigation Rail (0:18 — 0:32)

* **Visual:** click the first alert row. The Investigation Rail opens on
  the right: the story narrative, related entities, the six-event
  mini-timeline — the queue stays visible on the left. This is the
  stretch `hero.gif` is cut from.
* **Voice (15 words):** "One click opens the investigation: what
  happened, which entities it touched, what came before."
* **Cut on:** the rail's story view fully painted.

## Shot 3 · AI triage verdict (0:32 — 0:46)

* **Visual:** the alert's detail page. The Automated Triage section
  shows the verdict the local model produced — disposition, confidence,
  and the model's own rationale naming the evidence. On a stack with the
  bundled local model this is a real verdict with real token counts; on
  CPU a verdict takes roughly 25 seconds per alert, so the stack is
  given time to triage before recording starts.
* **Voice (13 words):** "The AI triages every alert and writes down why.
  Verbatim. Auditable."
* **Cut on:** the rationale paragraph readable for two seconds.

## Shot 4 · Entity-risk queue (0:46 — 0:56)

* **Visual:** `/alerts` — the default view is the risk-based entity
  queue: alerts rolled up to the entities they touched, each row naming
  the hosts the entity was seen on.
* **Voice (12 words):** "Or work by entity: every alert rolled up to who
  it touched."
* **Cut on:** the entity rows with their seen-on hosts visible.

## Shot 5 · Cases (0:56 — 1:06)

* **Visual:** `/cases` — the caseload, counted by status, each case with
  its linked alert count.
* **Voice (10 words):** "Escalate what matters into cases the whole team
  works from."
* **Cut on:** the case list rendered.

## Shot 6 · Threat intelligence (1:06 — 1:18)

* **Visual:** `/threat-intel` — the live CISA Known Exploited
  Vulnerabilities catalogue, fetched from the public feed by the
  threat-intel service. The page distinguishes the catalogue size from
  the rows it is showing.
* **Voice (13 words):** "Real threat intelligence out of the box — the
  CISA KEV catalogue, kept current."
* **Cut on:** the KEV table populated.

## Outro (1:18 — 1:26)

* **Visual:** `/dashboard` — the operations overview as the closing
  frame: the funnel, pipeline health and efficiency panels summarising
  everything the preceding shots walked through. The poster frame is
  captured here. The console's own footer carries the version and the
  AGPL-3.0 licence; no deployment hostname appears anywhere in the cut —
  a URL would date it and point viewers at one particular instance
  rather than at the project.
* **Voice (9 words):** "Run it yourself: one command, no account
  required."

---

## Recorder pipeline

1. `apps/web/e2e/demo/screencast.spec.ts` executes the shots above with
   wall-clock timing constants. Every "Shot N" heading here maps 1:1 to
   a block in that spec; a change to either updates both **in the same
   PR**.
2. `pnpm aisoc:demo --record` boots the seeded demo stack (with the
   `visuals` compose profile, so the threat-intel shot shows the live
   KEV catalogue), runs the spec, transcodes the webm to
   `demo.mp4` (H.264/AAC) and cuts `hero.gif` — then **renders frames a
   human looks at before anything is committed**. The gif window is
   env-tunable (`AISOC_HERO_GIF_START`, `AISOC_HERO_GIF_DURATION`,
   defaults 26s +10s — Shot 2) because the sign-in segment makes small
   wall-clock drift normal, and a fixed window once shipped ten seconds
   of 404 page as the README hero.
3. `.github/workflows/screencast.yml` runs the same spec on manual
   trigger and uploads the recording as a workflow artifact for review;
   it commits nothing. The committed assets under
   `apps/web/public/demo/` change only through a reviewed PR, with their
   provenance recorded in `apps/web/public/demo/README.md`.

## Why this lives in `docs/demo/` (not the marketing repo)

The script is engineering-owned because every shot maps to a specific
code path (which means a refactor that moves the Investigation Rail
silently breaks Shot 2). Pinning the shot list next to the code keeps
that link visible.
