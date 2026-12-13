# Stage 10 execution — 2026-12-13

Verdict: PASS (LOCAL + POSIX).

Implemented ClosedLoopVerification in src/astra_coder/verification_loop.py
over the existing VerificationEngine and bounded subprocess runner. Each
candidate is materialized with trusted test fixtures in a disposable directory;
the checkout is never used as the command working directory or patch target.
Gate output includes stdout, stderr, exit codes, extracted findings, command,
duration and hashes. Fixture changes cause failure even if commands return 0.

Repair receives the original frozen Plan, failed code and authenticated
AttemptEvidence containing exact captured gate output. Evidence HMAC binds
operation, attempt, code digest, output and verdict; tampering fails closed.
There are at most three repair calls and four verification attempts. Exhaustion
raises RepairExhausted naming Human Sovereign Root escalation. Repair returns
code data under the restricted role context; it cannot approve a verdict.

Reviewer verification and Editor repair each require REA authorization. Every
completed verification and repair is appended to the existing hash-chained
audit log, with timestamp, operation/attempt identifier and gate exit codes
in evidence_reference. Audit failure prevents success.

Final verification: Ubuntu WSL .venv-linux, venv bin on PATH, MYPYPATH=src,
RUFF_CACHE_DIR=/tmp/stage10-ruff, mypy cache /tmp/stage10-mypy.
```text
pytest -rs
890 passed, 3 warnings in 106.53s (0:01:46)
PYTEST_EXIT=0
ruff check .
All checks passed!
RUFF_EXIT=0
ruff format --check .
116 files already formatted
FORMAT_EXIT=0
mypy --cache-dir /tmp/stage10-mypy
Success: no issues found in 63 source files
MYPY_EXIT=0
git -c core.autocrlf=true diff --check
DIFF_EXIT=0
```
Zero skips. Dependency deprecation warnings only. CRLF-aware diff verification
uses the previously authorized command-level setting; no Git config mutation.
An initial fixture quoting syntax error was fixed before this full rerun.

Exact Stage 10 test node IDs:
- tests/test_stage10_verification_loop.py::test_real_verification_pass
- tests/test_stage10_verification_loop.py::test_real_failure_drives_repair
- tests/test_stage10_verification_loop.py::test_three_repairs_escalate
- tests/test_stage10_verification_loop.py::test_tampered_output_rejected
- tests/test_stage10_verification_loop.py::test_test_modification_denied
- tests/test_stage10_verification_loop.py::test_rea_denial_prevents_execution

The full suite includes Stage 09 Ed25519/process separation, Stage 08 Git
safety and Stage 07 durability regression tests.

Assurance boundary: command specifications, fixtures and Python host adapters
are trusted. Disposable working directories isolate ordinary side effects;
they do not sandbox hostile native code or prevent absolute-path access.
Test-file mutation is detected after execution, not enforced by filesystem
ACLs. Production hostile-code execution requires the existing sandbox host.
Stage 10 returns verified code to the caller rather than mutating the checkout;
Stage 09 remains responsible for independent review and durable application.
Evidence authentication uses a per-instance local HMAC key and does not claim
external notarization. Tests use local mock REA decisions plus existing gate
regressions; no live authorization services or provider calls.

Only this report updated for the Stage 10 verdict. No target commit, push,
pull, fetch, rebase or merge; no prohibited path access, PR reconciliation,
Stage 17 activity, external LLM keys or live network calls.
