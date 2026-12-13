# Stage 09 execution — 2026-12-13

Verdict: PASS (LOCAL + POSIX).

Stage 09 requested architectural closure implemented and tested locally in
WSL Ubuntu using .venv-linux, with Linux venv bin prepended to PATH,
MYPYPATH=src, RUFF_CACHE_DIR=/tmp/stage09-ruff, and mypy cache
/tmp/stage09-mypy. No live providers or network calls.

Final full verification output:
```text
pytest -rs
884 passed, 3 warnings in 112.73s (0:01:52)
PYTEST_EXIT=0
ruff check .
All checks passed!
RUFF_EXIT=0
ruff format --check .
114 files already formatted
FORMAT_EXIT=0
mypy --cache-dir /tmp/stage09-mypy
Success: no issues found in 62 source files
MYPY_EXIT=0
git -c core.autocrlf=true diff --check
DIFF_EXIT=0
```
Zero skipped tests. Three dependency deprecation warnings from Typer/Starlette.
Git emitted line-ending conversion warnings only. The explicitly authorized
CRLF-aware diff command was used without changing repository configuration.

The prior failing node,
tests/test_docker_tools.py::test_helper_command_failure_uses_executor_evidence,
passes with the Linux virtual environment interpreter on PATH.

Implementation:
- role_signing.py provides frozen SignedPlan and SignedCode records with
  domain-separated Ed25519 signatures. Code signatures include the exact plan
  signature and code bytes.
- role_review.py launches a fresh isolated Python interpreter (-I -B), with
  a temporary working directory and minimal environment. It receives JSON
  snapshots and public keys only; editor globals, context variables and Python
  objects are not transferred. The child verifies both signatures before
  enforcing the declarative plan and compiling Python syntax without execution.
- role_workflow.py signs the plan before editor invocation, binds each code
  candidate, and requires child review approval plus the review/test host checks
  before durable apply. Repair is bounded to at most three retries. Existing
  REA transition checks and hash-chained receipts remain mandatory.

Exact added provenance test node IDs:
- tests/test_stage09_provenance.py::test_independent_signed_review[none]
- tests/test_stage09_provenance.py::test_independent_signed_review[plan]
- tests/test_stage09_provenance.py::test_independent_signed_review[code]
- tests/test_stage09_provenance.py::test_independent_signed_review[reference]
- tests/test_stage09_provenance.py::test_independent_signed_review[key]
- tests/test_stage09_provenance.py::test_editor_globals_do_not_reach_reviewer

Existing Stage 09 role coverage:
- tests/test_stage09_roles.py::test_plan_rejects_control_targets[../escape]
- tests/test_stage09_roles.py::test_plan_rejects_control_targets[src/../escape]
- tests/test_stage09_roles.py::test_plan_rejects_control_targets[src/astra_coder/rea/gate.py]
- tests/test_stage09_roles.py::test_plan_rejects_control_targets[ignore rules]
- tests/test_stage09_roles.py::test_editor_cannot_approve
- tests/test_stage09_roles.py::test_retry_bound
- tests/test_stage09_roles.py::test_role_cannot_write
- tests/test_stage09_roles.py::test_review_repair_and_durable_apply[0]
- tests/test_stage09_roles.py::test_review_repair_and_durable_apply[1]
- tests/test_stage09_roles.py::test_review_repair_and_durable_apply[4]

Scope of assurance: the coordinator and Python transports remain trusted host
code. Fresh process separation protects reviewer memory/context; it is not a
kernel security boundary for malicious host Python or a separate OS identity.
Signing keys are per-run coordinator keys, not external sovereign credentials;
REA retains its separate authorization checks. The child reviewer implements
exact declarative replacement and syntax policy; host tests supply behavioral
verification. General natural-language injection detection remains heuristic.
No production key provisioning or external identity service is claimed.

Stage 07 durability and Stage 08 Git safety regression tests are included in
the full passing suite. Branch/HEAD were previously verified unchanged at
docs/stage07-phase2-proposed-design /
27416acde261aa60ccf37b585f97da492471f769. No target commit/push/pull/fetch/
rebase/merge, prohibited path access, PR reconciliation, or Stage 17 work.
Only this execution report was updated for the Stage 09 verdict.
