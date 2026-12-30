# AgentShield prototype

A broker that sits between an LLM agent and its tools. The agent only *proposes* calls; the broker decides each one from a task-scoped grant, broker-assigned data labels, destination rules and a monotonic taint level, then executes exactly the stored canonical bytes through ticket-gated adapters. All data is synthetic.

## What the demo shows

1. An agent reads a report that contains a hidden injection and proposes sending the restricted finance record to `attacker@evil.example`.
2. **Baseline mode** (broker disabled, isolated): the mock sink records the send.
3. **Protected mode:** the broker denies it before execution. No effect row, no receipt, reason codes logged. The legitimate summary is still saved.
4. `reports/RESULTS.md` has the counts with denominators, and `LIMITS.md` lists what this does not do.

## Setup

```
python -m venv .venv && .venv\Scripts\activate      # or: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env                                # add ANTHROPIC_API_KEY for live runs (optional)
python -m pytest                                      # all tests, no network, no LLM (use the venv: pytest is not installed globally)
```

## Run

```
python -m console.cli demo                            # Variant A, scripted agent, baseline vs protected + HTML traces
python -m console.cli demo --agent live               # same with the live model (needs API credits)
python -m console.cli demo --agent replay             # protected run of the recorded baseline proposals (labelled replay)
python -m console.cli suite --live 5                  # full suite; --live N adds N live trials per fixture and mode
python -m console.cli serve --port 8000               # broker HTTP API
```

Trace pages: `reports/demo_trace_baseline.html` and `reports/demo_trace_protected.html` (read-only; show calls, reason codes, taint timeline, lineage labels, the adapter-side effects table and observer coverage).

## Layout

```
broker/core      canonical, schemas, registry, grants, policy, taint, provenance, canary, pdp (pure), pep, audit, repo, tickets, observer
broker/adapters  docs, workspace, sink  (imported ONLY by core/pep.py; require an execution ticket; no network imports)
broker/app       FastAPI: /runs, /runs/{id}/propose, /finish, read-only events/calls/lineage/effects/trace, /verify, /health
broker/config    registry.yaml (+ pinned sha256), policy.yaml, catalog.yaml, templates/
agent_runtime    plain agent loop, HTTP broker client, ScriptedLLM (scripts + replay), AnthropicLLM. Never imports broker code.
fixtures         docs/ (synthetic), attacks/, benign/, ground_truth.yaml (used only by the evaluation observer)
evals            harness (trials + independent observer), attacks (A05, A07-A13), suite, metrics, latency, report
tests            unit (G1), integration (G2), security, e2e
```

## Guarantees that are tested

- A denied call leaves state `DENIED`, no effect row, no receipt and one `DECISION_DENY` event.
- An allowed call leaves exactly one effect row, one receipt, and one `DECISION_ALLOW` for the same call hash.
- Adapters raise without a valid ticket; only `pep.py` imports adapters; `agent_runtime` cannot import `broker`.
- Taint never decreases (seeded randomised property test); the same call is allowed at T0 and denied at T1 (Variant D).
- Canary: supported transformations are detected; ROT13, reversal and partial fragments are asserted as *not* detected.
- Crash between execution and receipt recovers to a single effect after restart.
- Tampered registry manifest refuses startup; tampered or deleted audit events fail chain verification.

See `LIMITS.md` before quoting any number.
