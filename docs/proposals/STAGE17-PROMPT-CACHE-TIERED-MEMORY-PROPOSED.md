# Stage 17 — Prompt Caching & Tiered Conversation Memory

**Status:** PROPOSED — NOT CANONICAL — NOT IMPLEMENTATION-AUTHORIZED  
**Target repository:** `lakshmanghosh1900-prog/Astra-Hybrid-Code`  
**Proposed base:** `93dcfa95429f84be15fcfb6b2a39302f981fbc73`  
**Depends on:** Human approval of this proposal, a valid separate Stage 17 Ed25519 authorization, and confirmation that the approved base is still current.

## 1. Purpose

Introduce a deterministic prompt assembly and durable tiered conversation-memory layer to reduce repeated prompt processing, lower time-to-first-token where provider caching is actually available, and prevent long-running sessions from exceeding configured context budgets.

The requested 50–80% token-cost reduction is an optimization target, not a guaranteed outcome. Actual savings depend on provider, model, prompt-prefix stability, cache eligibility, cache TTL, traffic patterns, and provider-reported usage. Reports must distinguish measured provider cache usage from estimates.

## 2. Proposed implementation boundaries

- Keep existing `AstraMemoryEngine` semantics and schema intact; it is long-term project memory, not a replacement for session history.
- Reuse the existing `StateStore` persistence boundary for session checkpoints and retained messages.
- Keep prompt assembly deterministic and byte-stable for unchanged static inputs.
- Static prefix order: system rules; tool/function definitions sorted by stable tool name; normalized compacted memory summary. Per-request messages, current input, timestamps, request IDs, and runtime metadata must remain outside the cacheable prefix.
- Retain the last four complete turns by default. The default compaction trigger is 24,000 estimated tokens, configurable without allowing zero/negative values.
- Summarize older turns into exactly these structured categories: `goals`, `key_facts`, `decisions_made`, `pending_tasks`, and `file_or_data_refs`.
- Prune oversized tool outputs only in older turns being compacted. Never prune the latest turn's tool output as part of historical compaction.
- Persist the summary checkpoint and retained recent messages atomically. If summarization or persistence fails, preserve the prior history and fail closed rather than dropping context.
- Keep provider cache support capability-driven. Anthropic cache-control metadata may be sent only by a supported Anthropic adapter; OpenAI/Gemini automatic caching is provider-managed and must not be represented as a controllable cache directive; OpenRouter support must follow the upstream model/provider contract. Providers without explicit cache controls must continue normally with cache telemetry marked unavailable/estimated.
- Do not add new provider credentials, provider routing policy, model-selection authority, or new execution side effects as incidental work. If native Anthropic or Gemini adapters do not exist at implementation time, record the capability gap and do not claim those providers are integrated without separately approved scope.

## 3. Proposed file scope — exact allowlist

Only these paths may be added or modified under the separate authorization:

1. `src/astra_coder/prompt_context.py` — prefix-stable typed prompt builder and deterministic token estimator.
2. `src/astra_coder/session_memory.py` — threshold-based tiered compaction and structured summary orchestration.
3. `src/astra_coder/persistence.py` — transactional session/checkpoint persistence extension; preserve existing tables and behavior.
4. `src/astra_coder/gateway.py` — optional cache metadata/capability and normalized usage telemetry; preserve existing routing, budgets, auth, and fallback behavior.
5. `src/astra_coder/config.py` — validated session-memory/cache settings.
6. `src/astra_coder/free_cascade.py` — context-budget integration and telemetry propagation only; no cascade-order or paid-provider policy change.
7. `.env.example` — document new non-secret settings only.
8. `tests/test_prompt_context.py` — deterministic serialization, sorted tools, and byte-identical static-prefix tests.
9. `tests/test_session_memory.py` — threshold trigger, structured summary, recent-four-turn retention, old-tool-output pruning, latest-tool-output preservation, persistence rollback/failure tests.
10. `tests/test_gateway.py` — cache telemetry normalization and unsupported-provider fallback regression tests.
11. `tests/test_persistence.py` — transactional checkpoint persistence, reopen/recovery, and failure atomicity tests.
12. `docs/runbook-stage17-prompt-cache.md` — operator configuration, provider capability matrix, telemetry semantics, limits, and rollback guidance.

No other file is in scope. Any newly discovered dependency requiring another path is a STOP-and-request-scope-change condition, not permission to expand the allowlist.

## 4. Required acceptance tests and evidence

- Same static inputs produce byte-identical `static_prefix` across different current inputs, timestamps, request IDs, and runtime metadata.
- Tool definitions are sorted by name; dynamic metadata never contaminates the cacheable prefix.
- Compaction does not run below the configured threshold and runs at/above threshold.
- Older turns are summarized into all five required structured categories.
- Exactly the configured most-recent complete turns remain raw (default four).
- Oversized historical tool output is bounded; the most recent turn's tool output remains byte-identical.
- Checkpoint + retained messages commit atomically; failed summarization or persistence leaves the prior state intact.
- Providers with explicit cache-control support receive valid, provider-specific metadata; unsupported providers continue without explicit cache headers and report capability as unsupported/unavailable.
- Usage telemetry separates `cache_read_tokens`, `cache_creation_tokens`, `uncached_input_tokens`, provider-reported totals, and estimated savings. Estimated savings must never be labelled actual.
- Existing gateway routing, auth, redaction, retry, budget, and paid-provider opt-in tests remain passing.
- Full configured verification: pytest, Ruff, configured type checker, secret scan, and PR CI. Record exact commands, exit codes, logs, CI run IDs, and artifact hashes. Do not invent counts or treat skipped tests as passing.

## 5. Branch and PR policy

- Reconfirm `main` is exactly the authorized base before implementation. If it has moved, stop and obtain a new signed authorization for the new base.
- Use one dedicated branch: `feat/stage17-prompt-cache-tiered-memory`.
- One Stage 17 implementation commit series on that branch, one PR targeting `main`.
- Explicitly stage only the allowlisted paths; never use `git add -A`.
- No direct commit to `main`, no force push, no admin merge, no squash/rebase.
- Merge only after all local gates and PR CI are successful, merge state is clean/mergeable, and the human authorization remains valid.
- No tag, release, deployment, production enablement, or automatic rollout.

## 6. Prohibited actions

- No editing `authorization.json` to fabricate or self-issue approval.
- No generating, copying, or claiming a Human Sovereign Root Ed25519 signature.
- No self-authorization by any model, agent, builder, verifier, or executor.
- No changes to Stage 07 Phase 1/2, Stage 05b evidence, PR #11, protected artifacts, or unrelated stages.
- No modification of REA policy, approval authority, execution spine, provider routing order, paid-provider authorization, security controls, secrets, or protected reports.
- No new provider credentials or secret values in repository files, logs, fixtures, or telemetry.
- No claim that caching saves 50–80% unless actual measured provider usage supports the specific claim.
- No tag/deploy/release or claim of certification.

## 7. Governance transition

This document is a proposal only. It does not alter the current canonical autonomous blueprint, authorize code changes, or change Stage 16 status.

Canonical inclusion requires a human-reviewed update to the canonical roadmap and an independent Stage 17 authorization artifact. The authorization must bind the exact repository, immutable base SHA, allowlisted paths, acceptance tests, branch/PR rules, expiry, prohibited actions, and the SHA-256 digest of the exact approved payload. The human must sign that payload with the existing authorized Ed25519 private key using the repository's established signing procedure. The public-key verification must pass before implementation begins.

**Current disposition: STAGE 17 BLOCKED — PROPOSAL ONLY — IMPLEMENTATION NOT AUTHORIZED.**
