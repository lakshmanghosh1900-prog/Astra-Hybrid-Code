# Stage 13 Execution Report

- Date — 2026-12-13
- Branch — `stage13-control-plane` at `49a488906464b9cd684954a596832ad438d12a83` (expected `b5da429`; actual HEAD after the P0-gap commit)
- Baseline — 916 passed, 0 failed, 0 skipped, 3 warnings in 115.82s
- Continuation verification — WSL Ubuntu full suite: 924 passed, 1 skipped,
  1 warning in 56.78s; the Docker lifecycle test passed on the Windows host
  with real Docker (1 passed). Stage 13 has 22 collected cases (T01-T19,
  including parameterized cases).
- Final verdict — `PASS — FULLY VERIFIED AND ELIGIBLE FOR CLOSURE`

| Baseline path | SHA-256 of working-tree bytes |
| --- | --- |
| `rea-input-manifest.json` | `8694dc619d80c4478f0c6ac9f998880ef590e431df99441aec4c37e867a07389` |
| `src/astra_coder/control_plane.py` | `6609b1b8a1edcdea9e3209de5e42ac73b1a58b5c457bf589d27e2a41b223b0d8` |
| `src/astra_coder/worker_main.py` | `4c1bf7f21d64b32c73efce1d1c9599b5949166095cd07b698caf90689de1c962` |
| `src/astra_coder/persistence.py` | `737a2fe206bee6444f64866350f6cd8fce62f042819d029319a32688855237f0` |
| `tests/test_stage13_cli_api.py` | `f0668d0e63b1b2b2f576e25b5adebb0e7c2f000f1c64cfc6437ba84728cf59af` |

## P0 remediation

1. **Manifest.** `rea-input-manifest.json:42` now binds `resolve_reference.py` to
   `3c05f34dd54b6e51695172c03565139107c2f8ce2192c1db29ad445e1946ba70`.
   `test_rea_input_manifest_digests_match_file_bytes` hashes all four inputs and
   both references directly. `.gitattributes` preserves the six CRLF inputs.
   All six files and the R2 SBOM matched under Git checkout filters with
   `core.autocrlf` set to both `true` and `false`.
2. **Recovery.** `control_plane.py:182` defaults `recover_on_start` to `False`.
   All four Stage 13 CLI commands leave recovery to an explicit startup owner.
   Opting in still recovers interrupted edits and records `restart_recovery`.
3. **Worker ledger.** `worker_main.py:77` attaches `LedgerTransitionBridge` to
   the worker store using the control plane's ledger path. The worker retains
   its own restart recovery. The local Docker run also exposed an invalid
   volume subpath on bind mounts. `worker.py` now validates containment for
   both mount types and supplies the subpath only for named volumes.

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
  - `api/app.py` constructs the control plane before startup recovery.
  - `api/v1.py` adds the authenticated `/api/v1` routes.
  - `api/__init__.py` preserves `from astra_coder.api import app, create_app,
    create_service`.
- `tests/stage13_fixtures.py`
  - Deterministic signed REA fixture, trusted key/approver registries, token
    principals, and isolated Stage 13 settings.
- `tests/test_stage13_cli_api.py`
  - The original 13 Stage 13 tests cover CLI help rendering, CLI/API flows,
    RBAC/REA denials, SSE replay and disconnect evidence, Stage 11 cost capture
    aggregation, ledger tamper detection, and idempotent transition bridging.

### Updated modules

- `src/astra_coder/audit_ledger.py`
  - `load_or_create_ledger_key()`, `task_state()`, and signature-free
    `safe_records()`.
- `src/astra_coder/persistence.py`
  - `StateStore` saves pending transitions in the task transaction. The
    outermost commit triggers delivery. Successful delivery removes the
    pending row. Attaching a listener retries outstanding rows in order.
    The signed writer uses deterministic IDs to make retries idempotent.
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

## Verification gate

Environment:

- Windows host with WSL2 Ubuntu
- Python 3.12.16 at `.venv-linux`
- `MYPYPATH=src`, `TMPDIR=/tmp`, `RUFF_CACHE_DIR=/tmp/stage13-ruff`
- Venv `python` exposed on PATH for helper-command tests via
  `~/.local/bin/python`

Final Ubuntu run with `.venv-linux` activated, a fresh SQLite database under
`/tmp`, `MYPY_CACHE_DIR=/tmp/stage13-mypy` and `ASTRA_STAGE13_CACHED_RUNTIME=1`.
Git used process-local `core.autocrlf=true` for this Windows checkout.
The initial WSL collection encountered a read-only checkout database. The
isolated database allowed the new pending-transition table to be created.

| Command | Exit | Observed output |
| --- | --- | --- |
| `pytest -rs` (WSL Ubuntu, Python 3.12.16, project venv) | 0 | 924 passed, 1 skipped, 1 warning in 56.78s. Skip: `tests\test_stage13_cli_api.py:328: Linux Docker engine is unavailable` (`test_stage13_real_worker_lifecycle_in_docker`). The Docker lifecycle test passed on the Windows host with real Docker (1 passed). |
| `pytest -rs -s --tb=short tests/test_stage13_cli_api.py` | 0 | 22 passed, 0 skipped, 3 warnings in 30.54s |
| `ruff check .` | 0 | All checks passed! |
| `ruff format --check .` | 0 | 129 files already formatted |
| `mypy` (with `MYPYPATH=src`) | 0 | Success: no issues found in 70 source files |
| `git diff --check` | 0 | No whitespace errors. Git warned about line endings. |
| `python scripts/validate_r1_r3.py` | 0 | `VALID` for authorization, license check and R1/R2/R3 manifest schemas |
| `pytest --collect-only -q tests/test_stage13_cli_api.py` | 0 | 22 collected cases |

Typer emitted two Click deprecations and Starlette emitted one AnyIO
deprecation.
The SHA-256 of the sorted `sha256sum` listing for all Python files under
`src`, `tests` and `scripts` was identical before and after the full run
and after the focused run, despite concurrent work in the checkout.

`31e406ef9934a421f39c812ca5466ac966889ece75e98b0f07eef35ab2de9f9a`

| Final path | SHA-256 |
| --- | --- |
| `src/astra_coder/api/app.py` | `d5bfd15f8508db1d80617bb44158f440fb8aa05a88960206ffde0bb174bc4b21` |
| `src/astra_coder/persistence.py` | `0843e11423f43299a35a3f93cccc6ef23b28b3799fba1f0cfc6bc87125d3ac60` |
| `src/astra_coder/control_plane.py` | `b63354e5fbdec8920738a4c912188088fa681817dfddb6a6a80ca29657ccf3dc` |
| `src/astra_coder/transactions.py` | `9c2ae6c19e191ae64572aa8ca7b5c498285a0a43d15af7189087df137aaab4f7` |
| `src/astra_coder/worker.py` | `72dc1e2bbdf3dc69b17182c6be2da3e044511fdaa1f2700dbbbac8927c365d6f` |
| `src/astra_coder/worker_main.py` | `4c1bf7f21d64b32c73efce1d1c9599b5949166095cd07b698caf90689de1c962` |
| `src/astra_coder/audit_bridge.py` | `5f266bb12c0d93515a87a1063422de9c2ee5025a21283c7b551d90bda8e62738` |
| `tests/stage13_fixtures.py` | `c7e432d81ed6ee898f4e06bb5e677d0060f2ebfd4d58512f3a4c5744e5107d9e` |
| `tests/stage13_compose.py` | `fbb32ef7b5c65316e0ee1f38fb755605dee97b1763e1c0efc1a6a50873e3fdc3` |
| `tests/stage13_probe.py` | `adb14914438d69e383c9305dbbf97cb3c4c8290a404e06770618616bb0df931f` |
| `tests/test_stage13_cli_api.py` | `2208cc4feda16f03a8638261c5bd65460e1dfdda93a780c742c5399a9a55de11` |
| `docker-compose.yml` | `32718138a44640e91bc04b20c975071d8b042b5dff88981e9be198662c6e5cfe` |

## Continuation verification (2026-12-13)

Exact HEAD and branch: `stage13-control-plane` at
`49a488906464b9cd684954a596832ad438d12a83` (expected `b5da429`; actual
HEAD after the P0-gap commit `49a4889`).

Target test node IDs (all under `tests/test_stage13_cli_api.py`):

- `test_stage13_durable_state_and_signed_ledger_agree_after_restart` — 2
  passed (`[before-append]`, `[before-ack]`). Verified durable task state
  (`CONTEXT_BUILT`), queued execution request, and signed ledger agreement
  across independent `StateStore` connections and two control-plane
  restarts; the ledger records exactly `Pending`, `Approved`, `Running`
  with no duplicate `Running` and `bridge.verify() == 3`.
- `test_stage13_api_and_worker_share_signed_ledger` — 1 passed. The API and
  an independent worker store share one signed ledger sequence
  `Pending`, `Approved`, `Running`, `Completed`; audit verification reports
  4 ledger events and matching SQL audit events.
- `test_stage13_real_worker_lifecycle_in_docker` — 1 passed on the Windows
  host with real Docker (Docker Desktop), using the cached stage13 runtime
  images (`ASTRA_STAGE13_CACHED_RUNTIME=1`). In the WSL Ubuntu distro the
  Linux Docker engine was unavailable, so the test skipped there.
- `test_stage13_full_rbac_matrix` — 1 passed; all 25 role-operation
  combinations were individually verified: 18 allowed (200/201) and 7
  denied (403).

### 25-case RBAC result matrix (expected vs actual)

Expected capability mapping: `task:create` → operator/admin; `task:status`
and `task:stream` → viewer/developer/reviewer/operator/admin;
`audit:verify` and `cost:report` → reviewer/operator/admin.

| Role | task:create | task:status | task:stream | audit:verify | cost:report |
| --- | --- | --- | --- | --- | --- |
| admin | 201 | 200 | 200 | 200 | 200 |
| developer | 403 | 200 | 200 | 403 | 403 |
| operator | 201 | 200 | 200 | 200 | 200 |
| reviewer | 403 | 200 | 200 | 200 | 200 |
| viewer | 403 | 200 | 200 | 403 | 403 |

All 18 allowed requests succeeded; each of the 7 denials returned HTTP 403
with `{"detail": "role '<role>' is not permitted for <operation>"}`.
Guards detected no calls to REA, task service, store sessions, ledger
readers or cost readers during the denied requests.

### Restart consistency evidence

T14 (`test_stage13_durable_state_and_signed_ledger_agree_after_restart`)
injected interruptions before and after the ledger append. In both cases the
durable task row, the execution request, the SQL audit history and the signed
ledger agreed after two independent restarts: the task stayed
`CONTEXT_BUILT`, the request stayed `queued`, the audit history was
unchanged, the signed records were exactly
`Pending -> Approved -> Running`, and `bridge.verify() == 3`.

T16 (`test_stage13_recovery_signs_failed_execution_once`, owners
`standalone`, `api`, `worker`) each signed `Failed` exactly once across two
restarts, kept the task in `FAILED`, preserved the audit hash chain
(`restart_recovery` or `worker_restart_recovery` recorded once), and the
worker owner recorded the request as `failed`.

### Remaining limitations and production trust configuration status

- The WSL Ubuntu distro used for the full regression had no Docker engine,
  so `test_stage13_real_worker_lifecycle_in_docker` skipped there
  (explicit `skipif`). The test was executed on the Windows host with real
  Docker (Docker Desktop) and passed, using the cached stage13 runtime
  images.
- The interruption-based restart tests simulate process interruption at
  the ledger delivery boundary; they do not exercise physical disk loss
  or whole-database rollback.
- Live provider billing and multi-tenant isolation remain outside this run.

Production REA trust configuration is unchanged: `authorization.json`
(Ed25519 signature), `license-check.json`, and
`rea-input-manifest.json` at the repository root, with the signed trusted
key/approver registries supplied by the stage13 fixtures.

## Stage 13 baseline tests (13)

- T01 `test_cli_help_renders_root_and_nested_groups`
- T02 `test_cli_task_create_status_audit_and_cost`
- T03 `test_cli_rejects_unauthenticated_and_plan_extra_fields`
- T04 `test_api_v1_create_status_sse_audit_and_cost`
- T05 `test_api_v1_rbac_and_rea_denials`
- T06 `test_stream_replays_events_and_records_disconnect`
- T07 `test_cost_report_aggregates_signed_cost_events_without_signatures`
- T08 `test_cost_report_reads_stage11_capture_ledger`
- T09 `test_audit_verify_detects_ledger_tamper`
- T10 `test_transition_bridge_is_idempotent`
- T11 `test_stage13_cli_preserves_existing_task_state`
- T12 `test_stage13_startup_recovery_requires_opt_in`
- T13 `test_worker_completion_writes_signed_ledger_event`

## Nine additional cases in `tests/test_stage13_cli_api.py`

- T14 `test_stage13_durable_state_and_signed_ledger_agree_after_restart`
  covers `[before-append]` and `[before-ack]`. Injected interruptions leave
  the committed request queued. Two restarts preserve SQL history and produce
  exactly one signed Running event without replaying the task.
- T15 `test_stage13_rollback_leaves_no_signed_transition` verifies that an
  aborted outer transaction leaves neither a task nor a signed event.
- T16 `test_stage13_recovery_signs_failed_execution_once` covers `[standalone]`,
  `[api]` and `[worker]`. Each recovery signs Failed once across two restarts.
- T17 `test_stage13_api_and_worker_share_signed_ledger` verifies the API and
  independent worker see one sequence of 2, 3 and 4 signed events.
- T18 `test_stage13_real_worker_lifecycle_in_docker` ran the Compose contract.
- T19 `test_stage13_full_rbac_matrix` exercised all 25 authenticated HTTP cases.

Initial tests reproduced a signed event after rollback and missing Failed
events on standalone and worker recovery. The final regression tests pass.
The interruption tests simulate exceptions at the delivery boundary. They
do not exercise physical disk loss or whole-database rollback.

### Observed HTTP results

| Role | Create | Status | Stream | Audit | Cost |
| --- | --- | --- | --- | --- | --- |
| admin | 201 | 200 | 200 | 200 | 200 |
| developer | 403 | 200 | 200 | 403 | 403 |
| operator | 201 | 200 | 200 | 200 | 200 |
| reviewer | 403 | 200 | 200 | 200 | 200 |
| viewer | 403 | 200 | 200 | 403 | 403 |

All 18 allowed requests succeeded. Each of the seven denials matched the
exact role and operation. Guards detected no calls to REA, task service,
store sessions, ledger readers or cost readers during those requests.

### Live Compose evidence from the focused run

The Docker lifecycle test invoked Docker Desktop (Windows host) through
`docker.exe`. The test used
`docker-compose.yml`, isolated volumes, test trust registries, a disposable
Git fixture and a temporary override. After a PyPI read timeout, the run
used local `astra-stage13-check:api` and `astra-stage13-check:worker` images
with the current Python sources copied into the build. The API image's
dependency files matched the working tree. A clean network build remains
dependent on package availability. The Docker lifecycle test ran on the
Windows host with real Docker (Docker Desktop) and passed; in the WSL Ubuntu
regression the test skipped because that distro has no Linux Docker engine.

The HTTP probe submitted T2 tasks through `/api/v1/tasks`. Missing credentials
returned 401. Viewer submission, execution before approval and self-approval
returned 403. An independent reviewer approved each task. `compose-worker`
executed the image-side arithmetic and sandbox contract.

| Task | Contract exit | Durable result | Signed terminal | Cumulative SQL / signed |
| --- | --- | --- | --- | --- |
| `e981a149-5d5c-49a1-94fb-1c462925e164` | 0 | succeeded | Completed | 7 / 4 |
| `8181d923-7d25-4c65-9487-cb8e3791e1c3` | 1 expected for subtraction | failed | Failed | 14 / 8 |

Each SQL history contained `submit`, `approve`, `execute_requested`,
`worker_claimed`, `worker_workspace` and `worker_completed` or `worker_failed`.
Each signed sequence contained Pending, Approved, Running and its terminal
event. Both chains verified. Structured plans made no model calls. Durable
tasks, results, v1 status and the cost report agreed on zero tokens, zero
records and zero cost. T07 and T08 cover nonzero signed fixtures. Live
provider billing and multi-tenant isolation remain outside this run.

## Earlier live CLI and Docker evidence

Separate `astra` processes submitted two structured tasks to `worker_main` in
a disposable Git repository with signed test authorization. WSL used Docker
Desktop through a path adapter and local Node 24.22.2. Each isolated worktree
ran `node --check` and arithmetic assertions in network-disabled containers.

| Task | Independent verification | Terminal state | Signed state |
| --- | --- | --- | --- |
| `8f75c3ed-57a0-46fd-a9c0-c9e4fe6e213d` | `addition OK`, exit 0 | `succeeded` | `Completed` |
| `378b8fad-3fe6-4d4c-98dd-3d93e254b574` | `AssertionError`, `-1 !== 5`, exit 1 | `failed` | `Failed` |

`astra audit verify --json` returned `verified=true`, `ledger_events=8` and
`audit_events=12`. Each task had exactly `Pending`, `Approved`, `Running` and
one terminal event. `astra cost report --json` returned zero records, tokens and
estimated cost. A separate active edit stayed in `editing` across all commands.
The base checkout stayed clean and the worker shut down with exit 0.
