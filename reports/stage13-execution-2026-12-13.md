# Stage 13 Execution Report

**Date:** 2026-12-13  
**Branch:** `docs/stage07-phase2-proposed-design` @ `27416ac`  
**Status:** **PASS (LOCAL + POSIX)**  
**Test result:** **911 passed, 0 skipped, 3 warnings in 100.21s**

## Scope

Stage 13 adds the hybrid enterprise control plane required for authenticated task
intake, status, signed audit verification, cost reporting, and replayable server
events:

- Typer CLI groups: `astra task create`, `astra task status`, `astra audit verify`,
  and `astra cost report`.
- FastAPI `/api/v1` surfaces: task create/status, SSE task events, audit verify,
  and cost report.
- RBAC capabilities enforced before task/REA operations.
- R1/R2/R3 REA gate enforcement for task creation and inspection.
- Ed25519 append-only task transition ledger bridged from durable task state.
- Hash-chain audit verification across both the SQLAlchemy audit log and the
  signed SQLite ledger.
- SSE event replay, terminal completion, and disconnect cancellation evidence.
- Cost aggregation from signed `COST` / `COST_LIMIT_HIT` events with signature
  and secret material excluded from responses.

## Implementation

### New modules

- `src/astra_coder/control_plane.py`
  - `Stage13ControlPlane`, `TaskPlan`, `TaskView`, `AuditReport`, `CostReport`,
    capability checks, REA guard, SSE generator, cost aggregation, and audit
    verification.
  - `build_stage13_control_plane()` composition root.
- `src/astra_coder/audit_bridge.py`
  - `LedgerTransitionBridge` maps `TaskState` transitions to the signed ledger
    `Pending -> Approved -> Running -> Completed` / `Failed` states, filling
    intermediate states idempotently.
- `src/astra_coder/api/` package
  - `api/app.py` preserves the legacy app and adds lazy Stage 13 v1 wiring.
  - `api/v1.py` adds the authenticated `/api/v1` routes.
  - `api/__init__.py` preserves `from astra_coder.api import app, create_app,
    create_service`.
- `tests/stage13_fixtures.py`
  - Deterministic signed REA fixture, trusted key/approver registries, token
    principals, and isolated Stage 13 settings.
- `tests/test_stage13_cli_api.py`
  - 10 end-to-end Stage 13 tests covering CLI help rendering, CLI/API flows,
    RBAC/REA denials, SSE replay and disconnect evidence, Stage 11 cost capture
    aggregation, ledger tamper detection, and idempotent transition bridging.

### Updated modules

- `src/astra_coder/audit_ledger.py`
  - `load_or_create_ledger_key()`, `task_state()`, and signature-free
    `safe_records()`.
- `src/astra_coder/persistence.py`
  - Optional transition listener on `StateStore`, notified after committed
    `save_task()` and `finalize_execution()` transitions.
- `src/astra_coder/service.py`
  - Records the logical queued/Running transition for the external ledger.
- `src/astra_coder/config.py`
  - `ASTRA_AUDIT_LEDGER_PATH` and `ASTRA_COST_AUDIT_PATH`.
- `src/astra_coder/cli.py`
  - Nested `task`, `audit`, and `cost` Typer groups plus the
    `stage13_control_plane()` testable factory.
  - Typer 0.15.1/Click 8.2+ `make_metavar(ctx)` compatibility shim so root and
    nested `--help` render without raising.

## Security and invariants

- Caller-selected roles remain prohibited; principals are resolved only through
  the configured authentication resolver.
- Stage 13 RBAC capabilities:
  - `TASK_CREATE`: operator/admin
  - `TASK_STATUS` / `TASK_STREAM`: viewer/developer/reviewer/operator/admin
  - `AUDIT_VERIFY`: reviewer/operator/admin
  - `COST_REPORT`: reviewer/operator/admin
- Task creation and inspection remain fail-closed behind R1 authorization,
  R2 license, and R3 manifest/hash validation.
- The signed task ledger uses Ed25519 signatures and append-only triggers.
- Audit verification checks both the SQLAlchemy hash chain and the signed
  ledger.
- Cost responses never include signatures, private keys, tokens, or secrets.
- Legacy `/tasks/*` routes and `astra_coder.api` imports remain compatible.
- Stage 07-12 invariants remain green; the complete prior suite passes unchanged.

## Verification gate

Environment:

- Windows host with WSL2 Ubuntu
- Python 3.12.16 at `.venv-linux`
- `MYPYPATH=src`, `TMPDIR=/tmp`, `RUFF_CACHE_DIR=/tmp/stage13-ruff`
- Venv `python` exposed on PATH for helper-command tests via
  `~/.local/bin/python`

Commands and results:

| Command | Result |
| --- | --- |
| `pytest -rs` | **911 passed, 0 skipped, 3 warnings** |
| `ruff check .` | **All checks passed** |
| `ruff format --check .` | **127 files already formatted** |
| `mypy --cache-dir /tmp/stage13-mypy` | **Success: no issues found in 70 source files** |
| `git -c core.autocrlf=true diff --check` | **Exit 0; no whitespace errors** |

Stage 13 tests included in the full run:

- `test_cli_help_renders_root_and_nested_groups`
- `test_cli_task_create_status_audit_and_cost`
- `test_cli_rejects_unauthenticated_and_plan_extra_fields`
- `test_api_v1_create_status_sse_audit_and_cost`
- `test_api_v1_rbac_and_rea_denials`
- `test_stream_replays_events_and_records_disconnect`
- `test_cost_report_aggregates_signed_cost_events_without_signatures`
- `test_cost_report_reads_stage11_capture_ledger`
- `test_audit_verify_detects_ledger_tamper`
- `test_transition_bridge_is_idempotent`

## Final disposition

**PASS (LOCAL + POSIX).** No skips. No partial result. No commits, pushes, pulls,
fetches, rebases, or merges were performed.
