# Stage 16 execution report

December 14, 2026 · Lakshman Ghosh · `stage13-control-plane` at `2ac0b8c` with pre-existing working tree changes · Candidate `1.0.0`

**Release blocked.** The regression, security and deployment requirements remain open. The previous 933-test result applies to Stage 15 only.

## Security evidence

| Requested check | Exit | Evidence |
| --- | --- | --- |
| Semgrep | None | Not run |
| Gitleaks | None | Not run |
| Dependency audit | None | Not run |

There is no current evidence establishing secret absence, dependency freshness or critical CVE status.

## Containers and deployment

| Command | Exit | Observed output |
| --- | --- | --- |
| `docker build -t astra-coder-api:latest .` | 0 initially, 1 on rebuild | Initial manifest list `sha256:79cd08c892aca0aade77370136ba5849bd2e0c848d9f1751c737140e2fbc93d1`. Git support and CLI changes followed. Rebuild returned HTTP 500 at `/_ping`. The initial tag is stale. |
| `docker build -t astra-coder-dashboard:latest ./dashboard` | 1 | BuildKit failed writing `metadata_v2.db` with `read-only file system`. The final dashboard changes have no image. |
| `docker build --target runtime -t astracoder-sandbox:local .` | 1 | Docker returned HTTP 500 at `/_ping`. The dependent worker build did not run. |
| `docker-compose --profile worker config --quiet` | 0 | Compose accepted the configuration. |

The Windows system drive reached zero free bytes. Removing three generated project caches recovered about 244 MB. Docker continued to return HTTP 500 and Ubuntu failed to start with `Wsl/Service/CreateInstance/E_FAIL`. The last observed available space was 138,592,256 bytes.

No Stage 16 stack started. No container health, runtime UID, dashboard submission, CLI approval, worker completion, audit chain or cost result was observed in a live deployment. There was no new stack to tear down.

## Verification

The Windows Python 3.12 virtual environment used in-memory SQLite and isolated pytest temporary directories. The full run used `tmp_path_retention_policy=none`. The retry used default retention and a fresh shared `TEMP` and `TMP` directory for subprocesses.

| Command | Exit | Observed output |
| --- | --- | --- |
| `python -m pytest -rs` | 1 | 9 failed, 922 passed, 2 skipped, 1 warning in 178.43s. Both skips required symlinks. Earlier collection attempts exited 2 on Docker timeout. |
| `python -m pytest --lf --lfnf=none -rf --tb=short` | 1 | First retry had 8 failures and 1 pass. Shared temp root retry had 4 failures and 4 passes in 35.83s. |
| `python -m pytest -rs --basetemp=<unique-directory> tests/test_api_cli.py tests/test_stage11_context_cost.py tests/test_stage12_ledger.py` | 0 | 23 passed, 1 warning in 9.12s |
| `ruff check .` | 0 | All checks passed! |
| `ruff format --check .` | 0 | 135 files already formatted |
| `python -m mypy` | 0 | Success, no issues found in 70 source files. Windows blocked the direct executable. |
| `git diff --check` | 0 | Line-ending warnings only |
| `npm.cmd run build` | 0 | Production manifests validated, 11 material entries verified, zero prior values reused |
| `npm.cmd run test` | 0 | 30 Vitest tests and 12 Node tests passed after updating the container ownership assertion |
| `npx.cmd tsc --noEmit` | 0 | No diagnostics |

The dashboard commands ran in `dashboard` with `ASTRA_NEXT_TMPFS=1` on the final run. Windows filesystem behavior does not establish that the Linux tmpfs mount works.

The remaining cases were `test_helper_command_failure_uses_executor_evidence` (native `ctypes` import denied), both `test_review_repair_and_durable_apply` cases (unsupported platform durability), and `test_stage13_real_worker_lifecycle_in_docker` (Docker info timed out after 30 seconds). The execution boundary and durability checks remain enforced.

Closure requires sufficient disk space, working WSL and Docker, verified security evidence, fresh builds of the final sources, a successful deployment lifecycle with teardown, and a clean rerun of all gates.
