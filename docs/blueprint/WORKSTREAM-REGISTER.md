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
| W9 | PROPOSED / PLANNED | No generation or release authority follows from planning. |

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
