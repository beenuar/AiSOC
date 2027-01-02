---
id: where-the-model-runs
title: Where the model runs
sidebar_label: Where the model runs
---

# Where the model runs

AiSOC ships a model and runs it. `make up` needs no account, no key and no GPU,
and triage produces a real verdict from a real model with real token counts.

It is also the slowest of the options. This page is the others, and which
parts of AiSOC call a model at all.

## The options

| Option | Command | Works on |
|---|---|---|
| Bundled model, CPU | `make up` | everything |
| Bundled model, NVIDIA GPU | `make up-gpu` | Linux, Windows + WSL2 |
| An Ollama you already run | `make up-host-llm` | everything, and the **only** GPU option on a Mac |
| A hosted provider | no command: configure it in the console | everything |
| Every tenant uses its own provider, no bundled model | `make up-own-provider` | everything |

`make doctor` tells you which fits the host you are on, and the setup wizard
tells you which one is in effect right now.

## What calls a model, and what never does

A model is called for a handful of analyst-facing jobs, never per event.

| Calls a model | When |
|---|---|
| Alert triage | Once for each correlated alert, automatically |
| The Copilot | When someone asks it something |
| Investigations and alert explanations | When an investigation runs or someone opens an explanation |
| Hunt query drafting, detection drafting, rule translation | When someone asks for a draft |
| Knowledge-base answers and phishing triage | When a question is asked or a message is submitted |

| Never calls a model |
|---|
| Ingest and connectors, normalization |
| Detection and correlation |
| Enrichment, UEBA, the event lake and the entity graph |
| Response actions and the real-time feed |

So event volume drives the cost of ingest and detection, and alert volume
drives the cost of the model. A workstation sending thousands of events an
hour makes no model calls until one of them becomes an alert.

Each of these uses the tenant's own provider when one is set in
Settings -> Deployment & AI, and the deployment's default route otherwise. If
the tenant's provider is set but AiSOC may not call it (an air-gap or
residency policy, an unreadable key), the feature falls back to its
non-model answer, and the prompt is never sent to the default model instead.
The Copilot, contextual actions, investigations and detection drafting also
say why.

## Running no bundled model

Once every tenant has its own provider, the bundled model only costs
resources: a 6.9 GB image and about 3 GB of memory while it serves. Start the
stack without it:

```bash
make up-own-provider
```

Nothing else changes. A tenant without a provider of its own still gets
ingest, detection and correlation; triage gives its deterministic verdict and
the Copilot reports that no model answered. To bring the bundled model back
without editing anything:

```bash
docker compose --profile bundled up -d ollama ollama-pull
```

On Kubernetes the equivalent is `ollama.enabled: false` in the chart values.

## Choosing a model for your hardware

| Your hardware | Option | Default model | Why |
|---|---|---|---|
| A laptop or VM with no GPU, 8 GB for the CORE profile | Bundled model, CPU | `llama3.2:3b-instruct-q4_K_M` | The largest of the measured models that fits beside the CORE services. |
| A Linux or Windows host with an NVIDIA GPU | Bundled model, NVIDIA GPU | `llama3.1:8b-instruct-q4_K_M` | The best balanced accuracy of the measured models. |
| A Mac with Apple silicon | An Ollama you already run | `llama3.1:8b-instruct-q4_K_M` | Metal is reachable only from Ollama on the host, never from a container. |
| A model server you already run (vLLM, Ollama, any OpenAI-compatible endpoint) | An Ollama you already run, with `AISOC_LLM_API_BASE` set | whatever you pin | Your hardware, your choice; measure it as below. |
| No local hardware to spare | A hosted provider | your provider's | Not measured: no hosted provider has been run against the corpus here. |

How well each model triages is measured, not estimated: balanced accuracy,
recall and abstention for every model above are in the
[verdict quality table](../benchmark.md#verdict-quality), from 72 hand-written
alerts built so that a model guessing from severity alone scores no better
than chance. Read the two findings under that table before you pick: every
model measured is closer to chance than to useful, and none supports closing
alerts without an analyst.

**Latency and memory are not in that table.** No run so far recorded them, so
this page does not quote any. To see what a model costs on your machine, pull
it and ask Ollama:

```bash
ollama pull llama3.1:8b-instruct-q4_K_M
ollama list                  # the size on disk
ollama ps                    # memory in use and the GPU/CPU split, while it is loaded
```

### Measure a model yourself

The same harness that produced the table grades any model behind an
OpenAI-compatible endpoint, and refuses a run in which the model never
answered:

```bash
python3 scripts/run_verdict_eval.py \
  --model qwen2.5:14b-instruct-q4_K_M \
  --api-base http://localhost:11434/v1 \
  --out scorecard.json
```

To add your result to the table, open a
[benchmark submission](https://github.com/beenuar/AiSOC/issues/new?template=benchmark_submission.yml)
with the scorecard attached. Say what hardware it ran on and how long it took;
that is how latency gets onto this page.



Switching the bundled model onto a GPU means restarting that container with
different device reservations. A web service that could do that would need the
Docker socket, which is a container-escape path rather than a feature. So the
console *reports* where the model is running and shows you the command; it does
not run it.

The hosted-provider option is different — that is a database row, so the wizard
configures it outright.

## NVIDIA

```bash
make up-gpu
```

This layers `infra/compose/docker-compose.gpu.yml`, which reserves one NVIDIA
device for Ollama and changes nothing else.

It runs `scripts/check_gpu_runtime.py` first, and that check is the point.
Without it, a host missing the container toolkit gets the daemon's own answer:

```
Error response from daemon: could not select device driver "nvidia" with capabilities: [[gpu]]
```

which names neither a cause nor a next command. The preflight says which of the
four things is missing — card, driver, toolkit, daemon configuration — and what
installs it.

Expose more than one device with `AISOC_GPU_COUNT=all`. The pinned model needs
roughly 3 GB of VRAM; if your card is smaller, Ollama splits the model and the
wizard reports it as *partly on a GPU* rather than pretending otherwise.

## Apple Silicon

`make up-gpu` does nothing useful here, and the preflight will say so rather
than letting you find out slowly. **Docker Desktop cannot pass the Metal GPU
into a Linux container.** No toolkit, driver or setting changes that: a
container on a Mac is CPU-only.

A natively-installed Ollama *does* use Metal:

```bash
brew install ollama
OLLAMA_HOST=0.0.0.0 ollama serve          # in its own terminal
ollama pull llama3.2:3b-instruct-q4_K_M
make up-host-llm
```

`OLLAMA_HOST=0.0.0.0` matters: Ollama binds loopback by default, which a
container cannot reach.

## An Ollama you already run

```bash
make up-host-llm
```

This layers `infra/compose/docker-compose.host-llm.yml`, which moves the
bundled `ollama` and `ollama-pull` into a `bundled` profile so neither starts,
clears the gateway's dependency on the puller, and points
`AISOC_LLM_API_BASE` at `host.docker.internal:11434`.

It is worth doing even without a GPU. `11434` is in the port inventory, so on a
host already running Ollama, `make up` sees the conflict and republishes the
*bundled* one on a free port — leaving you with two Ollamas, the stack talking
to the new one, and yours idle.

Point somewhere else entirely by setting `AISOC_LLM_API_BASE` in `.env`: another
machine on the LAN, or an existing vLLM.

Bring the bundled one back without editing anything:

```bash
docker compose --profile bundled up -d ollama
```

## A hosted provider

Console → **Settings → Deployment & AI**, or the **Choose where the AI runs**
step in the setup wizard — the wizard renders the same form, so a first run
does not have to leave it. Ten families: `openai`, `anthropic`,
`azure-openai`, `google-gemini`, `google-vertex`, `aws-bedrock`,
`local-ollama`, `local-vllm`, `local-litellm`, `custom`. The key is encrypted
at rest with the credential vault and never returned by the API — reads report
only `has_api_key`.

A family is named here when it has a distinct wire protocol or authentication
mechanism, not because a vendor would like to be listed. Azure names its
credential header `api-key` and puts the deployment in the path; Vertex
exchanges a service account for a short-lived token; Bedrock takes either an
API key or a signed request. Everything else speaks OpenAI Chat Completions
over a bearer token, which `custom` has served since migration 038 — so a
gateway or an aggregator needs no new code and gets none.

The three with one canonical endpoint — `openai`, `anthropic`,
`google-gemini` — need only a key. The per-resource and per-region ones
require their own endpoint and are **refused** without it rather than falling
back to the deployment's: every fallback available at that point would send
the tenant's key somewhere they did not choose.

**Test it before you rely on it.** The *Test* button requests one short
completion from the selected model and reports what happened:

| Outcome | Means |
|---|---|
| `ok` | the provider answered |
| `refused` | reached it and it said no — usually the key, sometimes the model name |
| `unreachable` | nothing answered at that address |
| `unverified` | air-gapped, so the call was not attempted — the policy working, not a bad key |

Before this existed, the routes validated only *shape*, so a revoked key
surfaced as triage quietly falling back to the deterministic path — a failure
that is hard to attribute to a credential precisely because it is silent.

The same check from the API:

```bash
curl -sX POST localhost:8000/api/v1/llm/credentials/test \
  -H "Authorization: Bearer $TOKEN"
```

The probe sends a fixed prompt with a bounded completion budget. OpenAI's
budget includes reasoning tokens as well as the short reply. See the
[REST reference](../api/rest#testing-a-credential) for the full response shape.

**Choosing a model on a custom endpoint.** With the `custom` provider, *List
models from endpoint* asks the endpoint's `/models` and offers the chat models
it lists — image, audio, embedding and similar entries are filtered out. It
works before you save, and the model field still takes any typed id: an
endpoint without a model list, or one that lists something the filter misses,
is never a dead end. See the
[REST reference](../api/rest#listing-a-custom-endpoints-models) for how the
filter decides.

## Checking what is actually running

A GPU reservation is a *request*. A model can still land on the CPU for want of
VRAM or a usable driver, so reading the compose file back would report the
intent and call it the outcome. Ask instead:

```bash
curl -s localhost:8000/api/v1/llm/runtime -H "Authorization: Bearer $TOKEN"
docker compose exec ollama ollama ps     # SIZE and the GPU/CPU split
```

The wizard shows the same thing, and so does the
[REST reference](../api/rest#ai-model--credentials). **Not loaded right now**
is one of the answers: Ollama unloads after a few minutes idle, so an empty
answer means nobody has asked it anything yet — which is not the same as CPU,
and reporting CPU there would be a guess about the exact thing you are
deciding on.

**No model downloaded** is a separate answer, because the remedy is the
opposite one. An empty `/api/ps` looks identical whether the model is idle or
was never fetched, so `/llm/runtime` also reads `/api/tags` to tell them
apart. A first run behind a proxy, a registry rate limit or a full disk lands
here, and the fix is `docker compose run --rm ollama-pull` rather than running
a triage and checking again.

## Air-gapped deployments

All four options work air-gapped except a hosted provider on a public address.
`AISOC_AIRGAPPED=true` refuses egress to anything outside
`AISOC_AIRGAP_ALLOWLIST`, while still permitting private hosts — so a
`local-ollama` or `local-vllm` on your own network is allowed by design. See
[air-gapped](./air-gapped.md).
