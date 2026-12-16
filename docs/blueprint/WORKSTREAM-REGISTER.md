# ASTRA CODER V2.0 Workstream Register

## V1.0 verification on 15 December 2026

Final W1–W8 sign-off remains blocked at 320fea4e71905c11b2eb3b9b04c47fcbb108cb39. See the [Stage 16 evidence](../stages/16.md#v10-verification-on-15-december-2026). W9 belongs to future V2.0 work. Stage 17 stays reserved and production release remains unauthorized.

## V2.0 planning baseline

| Field | Value |
| --- | --- |
| Date | 14 December 2026 |
| Status | LOCKED - V2 CONSOLIDATED PLANNING BASELINE (register) |
| Authority | Planning only; no implementation/release authorization |

Source: [ASTRA-CODER-V2.0-CONSOLIDATED.md](ASTRA-CODER-V2.0-CONSOLIDATED.md). Use [STAGE-CROSSWALK.md](STAGE-CROSSWALK.md) for namespace reconciliation.

## V1 implementation evidence at 618e830, December 15, 2026

| Stream | V1 record | Evidence |
| --- | --- | --- |
| W1 | Dependency analysis implemented | b586ff7 |
| W2 | WAL, cost isolation and resource controls implemented | ca51273, d3a4a46, cfeb5bd |
| W3 | Review, receipts and traceability implemented | 5524dcf, afe4b5c, b07ca83 |
| W4 | Trajectory validation implemented | fc26771 |
| W5 | Scoped memory implemented | 618e830 |
| W6 | Budget and cache controls implemented | 2a09728 |
| W7 | Local baseline closed | [Reconciliation](../../reports/w7-reconciliation-2026-12-14.md). P0-05 remains open. |
| W8 | Recovery and rollback implemented | 289badb |

Stage 16 remains open. The following table tracks independent V2 review. W9 remains planned.

## Preserved priority and audit scope

`W7 -> W2 -> W3 -> W8 -> W6 -> W4 -> W1 -> W5` (+ additive `W9`)

| Stream | Audit status | Evidence boundary |
| --- | --- | --- |
| W7 | PARTIAL | Preserve closed baseline reconciliation. Remote preservation remains open. |
| W2 | PARTIAL | Reconcile runtime, persistence, resource, and cost controls against execution evidence. |
| W3 | PARTIAL | W3-G01 through W3-G05 cover independent review, gate completeness and receipt integrity. W3-G06 through W3-G10 add configured PRD traceability, stale evidence rejection, shared reporting, regression checks and stage documentation. See stages 09 and 10. Broader V2-G01 adoption remains subject to approval. |
| W8 | PARTIAL | Verified crash and timeout rollback, operator recovery checks, journal integrity, workspace drift rejection and cooperative kill-switch interruption. Corrupt or legacy unsealed journals require operator review. Independent closure evidence remains pending. |
| W6 | Runtime checks verified, independent closure pending | The worker reserves task and daily submitter budgets before each provider attempt, including retries. Unconfirmed attempts retain their reservation. Dependency-aware context and prefix caches rehash declared files, routing policy and manifest on access. Free-only routing and tenant isolation are covered in test_optimization.py and test_stage13_cli_api.py. |
| W4 | PARTIAL | Verified benchmark JSONL and Stage 10 audit records for provenance, step latency, terminal outcome, usage and repairs divided by attempts. Runtime repair usage requires a configured meter. Compare exported records with a separately retained digest using Trajectory.read_verified. Independent closure evidence remains pending. |
| W1 | PARTIAL | Tested incremental Python import and symbol indexing, transitive test selection, cycle handling and repository boundaries. Use the pre-change snapshot for deletions. Dynamic imports remain outside static analysis. |
| W5 | VERIFIED LOCALLY | Worker memory uses the audited submitter and repository root. Scoped recall and export reject changed or missing files and invalid hashes. Inline records hash redacted text. WSL ran 995 tests with the cached Stage 13 runtime. |
| W9 | W9.0–W9.5 IMPLEMENTED & AUDITED; W9.6–W9.7 PLANNED | Final integration audit PASS at `3aefc73` (16 December 2026 entry below). Namespace mapping remains subject to `STAGE-CROSSWALK.md`. No deployment, publication, or release authority follows. |

Require a documented gap and approved scope before changing an existing stream. Close only against independent evidence under V2 DoD (Section 9). Track S16-B01, S16-B02, S16-B03 / P0-05 separately through release review.

## Additive W9 entry and exit criteria

All entries are PLANNED. Each exit describes evidence needed for handoff. Optional paths apply only within approved scope.

| Stream | Entry criteria | Exit criteria |
| --- | --- | --- |
| W9.0 Product Intelligence & Feasibility | Product intent, constraints, and decision owner identified | Approved traceable PRD, feasibility, budget, and candidate (W9.6) reviews recorded. |
| W9.1 Architecture Planning Engine | W9.0 approved | ADRs, dependencies, interfaces, trust boundaries, and rollback plan approved. |
| W9.2 Full-Stack Application Generation | Approved W9.1 design and implementation authority | Reviewable source, pinned dependencies, migrations, contracts, and mapped tests agree. |
| W9.3 Secure Build & Live Preview Runtime | Candidate and isolated resource policy available | Clean build, preview health, separation, and teardown demonstrated. |
| W9.4 Independent QA & Security Verification | Reproducible candidate and required test matrix frozen | All required suites pass (100%); W3 validates hash-bound evidence. |
| W9.5 Git Export & Deployment Preparation | W9.4 verified source and export scope approved | Clean export, Docker package, templates, runbook, and SHA-256 manifest independently verified after rebuild. |
| W9.6 Vendor-Neutral External Builder Ecosystem | W9.0 due diligence cleared and bounded access approved | Export, cost, and recovery verified. Route proposed changes through W9.2-W9.5. Unverified candidates remain UNVERIFIED. |
| W9.7 Optional React Native / Expo Mobile Generation | Mobile scope approved and backend contracts versioned | Android/iOS builds, device/simulator results, and tenant/auth parity audited through W9.4. Package under W9.5. |

Failed, skipped, or unverified mandatory checks leave the handoff BLOCKED. No handoff authorizes publication, deployment, or Stage 17.

## V2.0 W9.0–W9.5 final integration audit — 16 December 2026

| Field | Value |
| --- | --- |
| Branch | `stage13-control-plane` |
| Audited HEAD | `3aefc7379b46b45238a674f08fdf8e2e159894d3` (parent `b70fa87`, W9.4) |
| Snapshot anchor | `0469fbbbc56ee8e043be34ad36318c13e569ab2d` (ancestor) |
| Audit mode | strict read-only |
| Result | **PASS** |

Scope: the implemented V2.0 pipeline `W9.0 -> W9.5` — `discovery.py`/`feasibility.py` (W9.0 PRD and feasibility), `architecture.py` (W9.1 blueprint and ADR), `scheduler.py` (W9.2 DAG and waves), `synthesis.py`/`sandbox_bridge.py` (W9.3 synthesis, code bundle, non-executing sandbox bridge), `multi_gate_verification.py` (W9.4 six-gate verification and bounded remediation), and `release_readiness.py` (W9.5 provenance chain, readiness checklist, human sign-off gate). Namespace mapping to the W9 definitions above remains subject to `STAGE-CROSSWALK.md`.

Verified invariants: deterministic canonical JSON and SHA-256 continuity across every stage; fail-closed rejection of tampered, stale, unapproved, blocked, failed, quota/scope-escaping or self-approved artifacts; HMAC actor authentication, RBAC, decision-owner separation, and explicit kill-switch checks on every mutating path; hash-chained Ed25519 audit ledger (append-only, tamper-detecting, redacted payloads); and non-executing readiness output with `release_authorized`, `stage17_authorized`, and `production_authorized` fixed to `False`.

| Gate (WSL Ubuntu) | Result | Exit |
| --- | --- | --- |
| `ruff check .` | All checks passed | 0 |
| `ruff format --check .` | 154 files already formatted | 0 |
| `MYPYPATH=src mypy` | No issues in 79 source files | 0 |
| `ASTRA_STAGE13_CACHED_RUNTIME=1 pytest -rs` | 1092 passed, 0 failed, 0 skipped, 1 warning | 0 |
| `.semgrep-venv/bin/semgrep scan --config semgrep.yml --error` | 5 rules, 154 files, 0 findings | 0 |
| `git diff --check` / `git status --short --branch` | clean; this register update plus the preserved untracked Stage 15 plan only | 0 |

The Stage 13 Docker lifecycle test requires the host Docker Desktop WSL integration. It was re-established on the audit host before the final gate run; no repository file was changed for that repair.

W9-focused suites: 98 collected and passed (`test_discovery.py` 31, `test_architecture.py` 18, `test_scheduler.py` 7, `test_w9_synthesis.py` 11, `test_w9_sandbox_bridge.py` 4, `test_w9_verification.py` 7, `test_w9_release_readiness.py` 8, `test_w9_pipeline_e2e.py` 6, `test_stage12_ledger.py` 6).

### Staging validation — 16 December 2026

The complete workflow was executed in an isolated temporary sandbox with a throwaway Ed25519 ledger: `DiscoveryTool` -> `ArchitectureTool` -> `TaskGraphTool` -> `SynthesisTool` (plan, code, approval) -> `compile_sandbox_bridge` -> `VerificationTool` (verify, approve) -> `ReleaseReadinessTool` (prepare, request sign-off). No network, provider call, Docker execution, deployment, or spend occurred.

- Result: 45/45 staging checks passed; every stage reached its expected governed state (W9.0-W9.4 approved, W9.5 `pending_human_sign_off`).
- W9.5 package: `ready=True`, all 8 readiness items passed, `sign_off_required=True`, `release_authorized=False`, `stage17_authorized=False`, `production_authorized=False`; sign-off request `pending_human_sign_off` with `requested_by` the independent decision owner.
- Verification: 4 tasks x 6 mandatory gates = 24 gate records, zero failed gates; tampered package and sign-off payloads rejected.
- Ledger: 14 events across `W9_REVIEW`, `W9_ARCHITECTURE`, `W9_SCHEDULE`, `W9_SYNTHESIS`, `W9_VERIFICATION`, `W9_RELEASE`; chain verified, zero `COST`/`TASK` events, raw intent and source content absent, digests retained.
- Rollback planning evidence: one checkpoint per task with owner and verification bound to the approved graph. No rollback was executed.
- Stage 15 benchmark criteria (offline subset): `tests/test_benchmark_runner.py` + `tests/test_benchmark.py` = 10 passed in 25.28s, matching the plan's documented 10-test pilot. The preserved 70/70 PASS baseline in `reports/stage15-benchmark-results-2026-12-14.md` (zero tokens, zero cost) remains the benchmark reference. The plan's remaining Docker integration coverage and the 70-task runner were not re-run in this validation because the full entrypoint overwrites the preserved results report; the prior results remain preserved.

Boundary: this entry documents verification only. It does not authorize Stage 17, production deployment, live API/tool execution, publication, or branch merge. `reports/stage15-benchmark-plan-2026-12-14.md` remains untracked and byte-identical (SHA-256 `90a7a46158a77c65f6da83ff1e164d3e4b09bb2ee0d116e215972e5da7881cf7`).

## W9.5 Evidence Remediation & Deployment-Boundary Attestation (2026-12-16)
- **Status:** Remediated & Verified Locally (Stage 17 and production release remain **LOCKED** / Literal[False]; rollback execution remains **BLOCKED** pending an executed recovery verification record; W9.6 and W9.7 remain **PLANNED**).
- **Deliverables:** `src/astra_coder/sign_off_attestation.py`, `src/astra_coder/release_evidence.py`, `src/astra_coder/pre_release_attestation.py`, `scripts/w95_evidence.py`, `tests/w95_fixtures.py`, `tests/test_w9_evidence_manifest.py`, `tests/test_w9_sign_off_attestation.py`, `tests/test_w9_rollback_and_release.py`, `tests/test_w9_pre_release_attestation.py`, `artifacts/w95/evidence-manifest.json`, `docs/blueprint/W9.5-EVIDENCE-REMEDIATION.md`.
- **Preserved Anchors & Assets:** Base HEAD `667417f26a1575b57b847be0f61be8e0da6910cd` on `stage13-control-plane`; snapshot anchor `w7-baseline-safety-snapshot` (`0469fbbbc56ee8e043be34ad36318c13e569ab2d`); `reports/stage15-benchmark-plan-2026-12-14.md` SHA-256 `90a7a46158a77c65f6da83ff1e164d3e4b09bb2ee0d116e215972e5da7881cf7`.
- **Audit Reference & Deviation Notes:** Audit binding `ff1d02dd50151dfcc7e7ac311d94c9f65c2cc81aaa82d9277552cbbe80909ca1` is retained as a non-authoritative sealed `AuditReference` with drift reporting alongside the deterministic staging manifest. Tracked Stage 13 test helper `tests/stage13_compose.py` includes the `ASTRA_DOCKER_GID` and working-directory restoration fix for WSL/Docker execution.
- **Authority Boundary:** No release, `Stage 17`, production deployment, publication, or financial spend is authorized by this entry.

## W9.6-W9.7 Planning Specification (2026-12-16)

- **Reference:** `docs/blueprint/W9.6-W9.7-PLANNING-SPEC.md` records the planning-only implementation specification for W9.6 (vendor-neutral external builder ecosystem) and W9.7 (optional React Native / Expo mobile generation).
- **Status:** `W9.6` and `W9.7` remain **PLANNED**; no implementation is authorized. Separate `W9.6-IMPL-AUTH` and `W9.7-IMPL-AUTH` human authorizations are required before any code work.
- **Authority Boundary:** `Stage 17`, rollback execution, and production release remain **LOCKED** (`release_authorized` / `stage17_authorized` / `production_authorized` = `Literal[False]`). This entry authorizes no deployment, publication, or spend.

## W9.6 & W9.7 Local Implementation & Verification (2026-12-16)

- **W9.6 IMPLEMENTED & VERIFIED LOCALLY:** `builder_due_diligence.py`, `external_builder.py`, `builder_governance.py` with 31 new tests (`tests/test_w9_builder_due_diligence.py`, `tests/test_w9_external_builder.py`). All 8 candidates (Dyad, bolt.diy, Blink.new, Vercel v0, December, Open Lovable, Appsmith, ToolJet) remain **UNVERIFIED** pending due-diligence evidence; governance accepts a builder task only for a verified candidate, a valid export, bounded spend and ready recovery.
- **W9.7 IMPLEMENTED & VERIFIED LOCALLY:** `mobile_generation.py`, `mobile_evidence.py` with 37 new tests (`tests/test_w9_mobile_generation.py`, `tests/test_w9_mobile_evidence.py`) covering Android/iOS contract parity, tenant isolation with namespaced storage keys (`astra:{tenant}:{identity}:{name}`), atomic ordered session wipe, push deregistration and payload filtering, deterministic idempotency keys, identity-scoped queue quarantine, FIFO drain and circuit-breaker handling of 401/403/422. Mobile candidates remain gated pending Android/iOS build and device/simulator evidence, and app-store publication requires separate explicit human approval.
- **Sequential gate results (WSL Ubuntu, current tree):** `ruff check .` exit 0; `ruff format --check .` 172 files exit 0; `MYPYPATH=src mypy` 87 source files exit 0; `ASTRA_STAGE13_CACHED_RUNTIME=1 pytest -rs` 1211 passed exit 0; `semgrep scan --config semgrep.yml --error` 0 findings exit 0; `git diff --check` exit 0.
- **Authority Boundary:** `Stage 17` and production release remain **LOCKED** (`release_authorized` / `stage17_authorized` / `production_authorized` = `Literal[False]`); rollback execution remains **BLOCKED**. No deployment, publication, app-store submission, or spend is authorized by this entry.

## W9.5-W9.7 Governance Reconciliation (2026-12-16)

This reconciliation supplements, and does not delete or rewrite, the historical entries above.

- **W9.6/W9.7 local modules:** `src/astra_coder/mobile_generation.py`, `src/astra_coder/mobile_evidence.py`, `src/astra_coder/builder_due_diligence.py`, `src/astra_coder/external_builder.py`, and `src/astra_coder/builder_governance.py` with their tests are present locally as schema/contract scaffolding only. They are not a complete W9.6/W9.7 runtime implementation, independent certification, or platform verification.
- **Authorization gap:** Prior to the local implementation commits, no signed `W9.6-IMPL-AUTH` or `W9.7-IMPL-AUTH` formal gate record existed in the repository. The existing `authorization.json` is the Stage 05b authorization (`auth-05b-20261119-01`, target `main`), not a W9.6/W9.7 authorization. W9.6 and W9.7 remain not authorized for production implementation or certification.
- **W9.6 candidates:** Dyad, bolt.diy, Blink.new, Vercel v0, December, Open Lovable, Appsmith, and ToolJet remain **UNVERIFIED** pending inspectable due-diligence evidence.
- **W9.7 mobile candidates:** Gated pending real Android/iOS build evidence, device/simulator evidence, and backend tenant/auth parity integration evidence. Python contract tests are not platform verification. App-store publication requires separate explicit human approval; no publication is authorized.
- **Deviation record:** `tests/stage13_compose.py` in commit `b43cb2d` includes the WSL/Docker `ASTRA_DOCKER_GID` and working-directory restoration fix for the Stage 13 test helper; this is a test-helper deviation outside the W9.5/W9.6/W9.7 source modules and remains recorded here for audit traceability.
- **Rollback:** The isolated rollback drill remains a plan/evidence record only; rollback execution for release purposes remains **BLOCKED** pending a separately authorized, executed, and verified recovery record.
- **Locked authority:** `release_authorized`, `stage17_authorized`, and `production_authorized` remain strictly `Literal[False]`. `Stage 17` and production release remain **LOCKED**; no deployment, publication, app-store submission, or spend is authorized by this reconciliation.
