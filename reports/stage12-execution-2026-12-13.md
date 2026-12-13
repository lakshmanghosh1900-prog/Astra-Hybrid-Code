# Stage 12 execution — 2026-12-13

Verdict: **Stage 12: PASS (LOCAL + POSIX)** for the local trusted-host
connection-wrapper enforcement model described below.

## Final executed gate output

Executed through `wsl -d Ubuntu -- bash stage12-verify.sh`, with .venv-linux
on PATH, MYPYPATH=src, TMPDIR=/tmp, RUFF_CACHE_DIR=/tmp/stage12-ruff,
and mypy cache /tmp/stage12-mypy. Raw outputs: /tmp/stage12/*.log.

```text
pytest -rs
901 passed, 3 warnings in 108.08s (0:01:48)
PYTEST_EXIT=0
ruff check .
All checks passed!
RUFF_EXIT=0
ruff format --check .
121 files already formatted
FORMAT_EXIT=0
mypy --cache-dir /tmp/stage12-mypy
Success: no issues found in 66 source files
MYPY_EXIT=0
git -c core.autocrlf=true diff --check
DIFF_EXIT=0
```

Zero skips. Three dependency deprecation warnings. Git emitted LF-to-CRLF
advisories for existing tracked files; the authorized CRLF-aware check exited 0.
An initial Ruff invocation failed to write its default checkout cache; all
subsequent checks used the required /tmp cache. The final full run followed
the reconstruction change and passed every gate.

## Implementation

SQLite WAL persistence is implemented in `src/astra_coder/audit_ledger.py`.
Signed events are the durable source of task states, execution receipts, role
assignments/RBAC bindings, and authenticated Stage 11 cost records. Task states
follow Pending → Approved → Running → Completed, with Failed transitions.
BEGIN IMMEDIATE serializes writers; failed operations roll back. Idempotency
keys reject conflicting reuse. FULL synchronous mode requests durable commits.

AuditLedger stores timestamps, event types, actor roles, payload hashes, parent
hashes and Ed25519 signatures. Update/delete triggers reject normal SQL mutation.
Startup and reconstruction verify signatures and the complete surviving chain.
StateReconstructor rebuilds task and agent identities from ordered events.
The signing key must be provisioned separately and retained across restarts.

## Exact Stage 12 test nodes

- tests/test_stage12_ledger.py::test_restart_and_idempotency
- tests/test_stage12_ledger.py::test_rollback_and_access
- tests/test_stage12_ledger.py::test_tamper_startup_and_append_only
- tests/test_stage12_ledger.py::test_cost_binding_and_concurrent_writers
- tests/test_stage12_ledger.py::test_sqlite_authorizer_denies_agent_access
- tests/test_stage12_ledger.py::test_runtime_cost_capture_and_database_failure

These execute real SQLite writes, reopen the database, exercise concurrent
connections, simulate an insert failure, reject unauthorized principals and
task transitions, reject tampered cost data, block update/delete, and detect a
payload hash changed after privileged removal of an enforcement trigger.
The full suite covers Stage 09–11 regression behavior.

## Security and integration boundaries

This local persistence adapter trusts its host and caller-supplied principal.
Role-scoped connections enforce read permissions with SQLite set_authorizer:
architect/editor/reviewer connections cannot query, mutate or drop audit data;
auditor/sovereign read connections cannot mutate it. Privileged internal writes
remain transactional and signed. This is a connection-wrapper boundary, not
an OS database access-control boundary. A user with direct filesystem
or database administration access can remove triggers or delete a database;
signatures detect changed events but cannot independently detect removal of an
entire valid tail without an externally retained checkpoint. The adapter exposes
append operations for authorization, Git, verification and cost-limit events.
The runtime receipt writer now automatically routes events through audit_routing
to a sibling SQLite ledger; replayed receipts use the same idempotency key.
REA_GATE_PASSED, VERIFICATION_SUCCESS/FAILED, REPAIR_ATTEMPT, COST and
COST_LIMIT_HIT are mapped from existing runtime receipts. VerificationEngine
also records results directly, including callers outside the repair workflow.
GitSafety records GIT_MUTATION intent before executing mutating commands.
Database write failures propagate before Git execution, verification approval
or cost counter advancement. Each SQLite append rolls back on failure.
JSON and SQLite are separate stores: SQLite is written first, so a later JSON
write failure may leave a durable receipt for an operation that failed closed.
Git intents indicate requested operations, not proof of successful completion.
The local signing key is persisted beside the ledger with POSIX mode 0600;
production filesystem ACLs and externally anchored checkpoints remain host
deployment responsibilities. The tests use local temporary directories.
SQLite is the selected local backend; no Postgres backend is introduced.

No target-repository commit, push, pull, fetch, rebase or merge was performed.
No prohibited path, PR reconciliation, Stage 17, external LLM keys or live
network calls were used.
