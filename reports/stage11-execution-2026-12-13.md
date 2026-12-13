# Stage 11 execution report — 2026-12-13

Verdict: **Stage 11: PASS (LOCAL + POSIX).**

Evidence provenance: completed WSL Ubuntu execution results supplied in the authorized session handoff. This report closes the missing documentation step; no new test execution is claimed.

| Gate | Exit code | Recorded result |
| --- | --- | --- |
| pytest -rs | 0 | 895 passed, 0 skipped |
| ruff check . | 0 | Passed |
| ruff format --check . | 0 | Passed |
| mypy with MYPYPATH=src | 0 | Passed |
| git -c core.autocrlf=true diff --check | 0 | Passed |

Environment: WSL Ubuntu, .venv-linux, /tmp/stage11-ruff and /tmp/stage11-mypy caches. The diff gate uses the authorized CRLF-aware override without changing Git configuration. These are handoff summaries; verbatim raw output is not fabricated.

Implemented in src/astra_coder/context_cost.py: conservative UTF-8 byte token estimates for prompt and completion, configurable Decimal cost rates, cumulative hard token/cost limits, and authenticated accounting in timestamped audit receipts. BudgetExceeded fails closed and requires Human Sovereign Root approval for a new budget.

Memory compaction retains recent history and optionally summarizes older history. The original Architect Plan, Ed25519 signature, authorization data and RBAC boundaries remain in a separate immutable security context, preserved verbatim. Insufficient space for security artifacts fails closed; validation rejects changed security context.

Prefix caching deterministically hashes prompt, model and security scope. Reuse requires current authorization, separates role scopes and rejects expired responses.

Exact Stage 11 test node IDs:

- tests/test_stage11_context_cost.py::test_cost_receipt_and_tamper
- tests/test_stage11_context_cost.py::test_budget_fail_closed[3-1]
- tests/test_stage11_context_cost.py::test_budget_fail_closed[100-0]
- tests/test_stage11_context_cost.py::test_compaction_preserves_security
- tests/test_stage11_context_cost.py::test_cache_rechecks_scope_and_expiry

The full suite includes existing Stage 09 isolation/signature, Stage 08 Git safety and Stage 10 repair-loop regressions.

Assurance boundaries: token estimates are not provider billing measurements. Cost authentication uses a local per-instance HMAC key. The optimizer preserves supplied signatures; Stage 09 performs cryptographic Plan/Code verification. Cache freshness depends on the authorization callback.

Only this report was written for this completion step. No commits or prohibited operations were performed. No external LLM keys or live network calls were used.
