# ASTRA CODER V2.0 Consolidated Blueprint

| Field | Value |
| --- | --- |
| Owner | Lakshman Ghosh |
| Date | 14 December 2026 |
| Version | 2.0 |
| Status | LOCKED - V2 CONSOLIDATED PLANNING BASELINE |
| Implementation Authorization | NOT GRANTED BY THIS DOCUMENT |
| Production Release Authorization | NOT GRANTED |

## 1. Vision & Strategic Objective

Core lifecycle:

`One Idea -> One Prompt -> Autonomous Specification & Architecture -> Hybrid Enterprise Build -> Continuing Verification Loop -> Independent Audit -> Human Approval -> Controlled Release`

ASTRA turns a product idea into a reviewable application whose requirements, source, tests, and release decisions can be traced back to the original request. The local control plane retains authority over execution even when a remote specialist proposes changes.

Supported application classes (10):
1. Business websites
2. Blogs and content management systems
3. Appointment booking SaaS
4. E-commerce applications
5. Subscription SaaS
6. Multi-tenant CRM
7. Admin dashboards
8. Customer support portals
9. AI knowledge applications
10. Mobile companions

Section 8 defines a separate acceptance workload for each class (V2-A01 to V2-A10).

## 2. Mandatory Hybrid Enterprise Build & Continuing Verification Standard

Every build follows the hybrid enterprise architecture and governance rules in Section 6. The controller must perform the following cycle autonomously within approved scope.

1. **Freeze approved baseline before generation.** Freeze approved requirements, input hashes, environment, budget, and applicable checks. Record reasons for any inapplicable conditional checks.
2. **Execute real verification.** Run real positive, negative, malformed-input, security, integration, and regression tests. Exercise tenant isolation and financial guardrails wherever applicable. Capture commands, versions, fixtures, exit codes, sanitized output, and counts by execution mode.
3. **Fail closed and rerun.** Mark missing evidence, failures, and skipped mandatory tests as **BLOCKED**. Preserve failed runs. Diagnose, fix within authorization, and rerun the entire required suite before committing. Continue until 100% passes. If permission, resources, or safe recovery are unavailable, retain the block and request a decision. No premature `PASS` or `COMPLETED`.
4. **Bind and independently verify evidence.** Bind evidence to the exact candidate using SHA-256. W3 independently checks the patch, results, and provenance. Invalidate affected evidence on change.

Governed autonomy invariants:
- **Builder != Verifier != Authority**. Builders propose changes. Independent verifiers evaluate evidence. The Principal controls release.
- **Fail-closed by default.** Unknown permissions or scope are denied.
- **Zero secret leakage.** No secrets in code, logs, previews, or exports. Keep credentials in the vault, restrict egress.
- **Protected boundaries.** Honor protected repositories/paths and human-approval boundaries even during retries and rollback.

## 3. Preservation & Compatibility Policy

Preserve the [V1.0 contracts](../BLUEPRINT.md), the locked 8-layer core, and W7 snapshot `w7-baseline-safety-snapshot` at `0469fbbbc56ee8e043be34ad36318c13e569ab2d`. Preserve B001-B070 at 70/70 and the Principal-declared regression baseline of **939 passed, 0 failed, 0 skipped**. The [W7 reconciliation](../../reports/w7-reconciliation-2026-12-14.md) separately records 933 passes at `f3dfff22`; neither count certifies a new build.

Extension rules (additive only):
- Extend only documented gaps. Map each addition to existing interfaces, compatibility tests, and a rollback path.
- Preserve original IDs, historical evidence, and contract text. Resolve conflicts against the locked core before proceeding.
- Use qualified V2 namespaces and the [stage crosswalk](STAGE-CROSSWALK.md) to distinguish CORE, AUTO, P8-P12, V2-G, and V2-A references.

## 4. Existing Workstreams W1-W8 & Current Audit Status

Priority remains `W7 -> W2 -> W3 -> W8 -> W6 -> W4 -> W1 -> W5`. W9 is additive (`+ additive W9`). The [workstream register](WORKSTREAM-REGISTER.md) controls entry and exit.

| Stream | Audit status | Evidence boundary |
| --- | --- | --- |
| W7 | PARTIAL | Preserve closed baseline reconciliation. Remote preservation remains open. |
| W2 | PARTIAL | Reconcile runtime, persistence, resource, and cost controls against execution evidence. |
| W3 | PARTIAL | Verify auditor independence and artifact integrity across the full workflow. |
| W8 | PARTIAL | Demonstrate transactional rollback and consistent recovery. |
| W6 | PARTIAL | Retain existing scope pending evidence review. |
| W4 | PARTIAL | Require a documented gap before extending existing contracts. |
| W1 | PARTIAL | Validate repository dependency graph completeness. |
| W5 | PARTIAL | Verify project isolation in memory and context retrieval. |
| W9 | PROPOSED / PLANNED | No generation or release authority follows from planning. |

The [Stage 16 record](../../reports/stage16-execution-2026-12-14.md) leaves Semgrep, Gitleaks, and dependency audit evidence outstanding. Retain S16-B01, S16-B02, and S16-B03 as open security blockers and P0-05 as a separate remote preservation gate. Release remains **BLOCKED** until all have independent closure evidence and remaining release requirements pass.

## 5. V2.0 Workstream W9 - Idea-to-Production Full-Stack Engine

### W9.0 Product Intelligence & Feasibility
Convert natural-language intake into a versioned product requirements document (PRD). Identify users, roles, tenant boundaries, journeys, data sensitivity, integrations, accessibility, performance targets, hosting constraints, exclusions, and budget. Assign each requirement an ID, acceptance criterion, and test. Record assumptions, conflicting constraints, and unresolved questions for Principal review.

Estimate build and operating costs, provider availability, legal and technical constraints, portability, and recovery options. Perform the W9.6 review for each proposed specialist. Block infeasible or ambiguous scope and offer bounded alternatives. Advance only an approved PRD with a feasible plan and explicit spending limits.

### W9.1 Architecture Planning Engine
Derive architecture decision records (ADRs), component and dependency graphs, trust boundaries, data flows, UI routes, API schemas, role permissions, and storage models from the approved PRD. Specify version pins, migration order, failure handling, observability, deployment topology, and rollback ownership. Map each component to requirements and verification gates.

Reject unresolved dependencies, unauthorized packages, incompatible licenses, and missing access controls. Require approved ADRs and a reproducible build and test plan before generation.

### W9.2 Full-Stack Application Generation

| Surface | Required output | Acceptance evidence |
| --- | --- | --- |
| Frontend | Responsive accessible routes, navigation, reusable components, validated forms, and loading/empty/denied/error states | Browser journeys cover keyboard navigation, viewport changes, and recovery from API failures. |
| Backend | Typed service boundaries, request validation, business rules, structured errors, audit events, and health endpoints | Contract tests verify valid requests, malformed inputs, and atomic failure behavior. |
| PostgreSQL with Prisma or Drizzle | Document the ORM choice. Generate schemas, ownership keys, constraints, indexes, synthetic seeds, and ordered reversible migrations. | Apply, roll back, and reapply on isolated data. Verify integrity, transaction boundaries, and concurrent updates. |
| Authentication, RBAC and multi-tenancy | Bind sessions to verified identity and tenant membership. Enforce permissions server-side on reads, writes, jobs, caches, and files. | Verify allowed access and denial across roles and tenants without disclosure or mutation. |
| Payments and webhooks | Separate sandbox and live configuration. Define amount, currency, billing state, signature validation, idempotency, and reconciliation. | Test duplicate, invalid, delayed, and failed events, refunds, and budget exhaustion without unintended charges. |
| External APIs | Use scoped adapters, explicit egress limits, timeouts, bounded retries, and auditable error handling. | Verify contracts, provider outages, quota limits, and recovery with approved fixtures or sandbox access. |

Deliver reviewable source, lockfiles, configuration templates, and tests together. Reconcile UI, server, and database contracts before handing the candidate to the runtime.

### W9.3 Secure Build & Live Preview Runtime
Create a disposable project-scoped worker from pinned inputs. Limit CPU, memory, PIDs, time, disk, and network access. Deny unapproved egress, host credentials, and production data. Build with clean dependencies and isolated fixture storage. Stream redacted telemetry to the workspace.

Expose the preview through a short-lived access-controlled local route isolated from the control plane. Verify health, browser rendering, and project separation. On failure, cancellation, or expiry, revoke access, stop workers, and remove temporary resources. Record teardown and recovery evidence before reuse.

### W9.4 Independent QA & Security Verification
Run automated unit, integration, API, database migration and rollback, browser E2E, tenant-isolation, authentication/RBAC, financial-guardrail, dependency vulnerability, secret-leakage, and regression suites in the Section 2 loop. Include static analysis and sandbox isolation evidence. Record actual output for every required gate and rerun after repairs.

W3 verifies every artifact against reproducible, hash-bound evidence. Builders cannot certify their outputs. Failed, skipped, or unverifiable mandatory checks block release even when the preview works.

### W9.5 Git Export & Deployment Preparation
Prepare a clean source export excluding credentials, caches, and local state. Specify local Git initialization in an authorized export directory, branch and commit plans, pinned Docker-compatible packaging, and a secret-free `.env.example`. Include a runbook for configuration, migrations, health and SSL checks, monitoring, backup, restore, and rollback. Bind source, inputs, test outputs, and package hashes to a SHA-256 release manifest. Verify a clean rebuild and recovery rehearsal.

External builders and automated agents may never push directly to or merge protected branches. Preserve PR #11, `C:\astramind-dev`, `AstraMindX-OS`, `ASTRA-CODER-stage05b`, and reserved Stage 17. External repository mutations and production deployments require explicit human approval.

### W9.6 Vendor-Neutral External Builder Ecosystem
Dyad, bolt.diy, Blink.new, Vercel v0, December, Open Lovable, Appsmith, and ToolJet are optional specialist candidates. Each remains **UNVERIFIED** until W9.0 records license compatibility, API contract stability, credential isolation, cost and credit ceilings, source-code ownership, privacy and egress bounds, export portability, and failure recovery.

Adapters receive a bounded task and approved inputs. Return inspectable source, dependency declarations, usage, and provenance for local review. Reject unverifiable exports or excess spend. On failure, revoke access, reconcile charges, and resume from the last trusted local state. No provider controls policy, approvals, or certification.

### W9.7 Optional React Native / Expo Mobile Generation
Generate Android and iOS clients against the same backend API, authentication, RBAC, and tenant contracts. Scope secure storage, cached records, push-notification registrations, and offline queues to the active identity and tenant. Clear stale state on logout or tenant change. Retry safely without duplicate writes.

Require automated builds and device or simulator evidence for both platforms. Test contract parity, denied access, credential boundaries, offline recovery, and notification routing. Missing mobile evidence blocks a mobile candidate. App-store publication requires separate explicit human approval.

## 6. Hybrid Enterprise Architecture - V2 Logical Layers & P8-P12 Extensions

The deterministic local-first control plane coordinates isolated execution, durable state and audit storage, and vendor-neutral specialist models across eight logical layers.

| Layer | Responsibilities |
| --- | --- |
| 1. User Experience | Natural-language intake, project workspace, task and stage tracking, live build and test telemetry, isolated preview, and human approval inbox. |
| 2. Orchestration | Intent routing, specification and architecture planning, verification loop control, specialist dispatch, state management, and recovery coordination. |
| 3. Intelligence | Local and cloud reasoning and coding models, routing policy, W1 repository dependency graph, and W5 project-isolated memory and context retrieval. |
| 4. Engineering | Frontend, backend, SQL and migration, API and webhook, mobile, test, and deployment package generators. |
| 5. Execution | Sandboxed workers, isolated builds/tests/previews, browser automation, and CPU/memory/PID/network/egress limits. |
| 6. Verification | W3 independent audit, policy/REA/license checks, secret and dependency scanning, provenance validation, and release gates. |
| 7. Governance | RBAC and permission authority, human approvals, tamper-resistant audit and cost ledgers, secret vault, kill switch, and W8 transactional rollback. |
| 8. External Integrations | Controlled GitHub, hosting, SSL, managed database, payment, OAuth, OpenTelemetry, and optional W9.6 builder adapters. |

| Extension | Additive responsibility | Scope |
| --- | --- | --- |
| P8 | Product Discovery & Requirements Engine converts intake to a PRD and resolves ambiguity and feasibility. | W9.0 |
| P9 | Full-Stack Application Generation Engine plans and synthesizes frontend, backend, database, auth, SaaS, and integrations. | W9.1-W9.2 |
| P10 | Live Preview & Independent QA Runtime isolates ephemeral previews and coordinates browser and security checks. | W9.3-W9.4 |
| P11 | Packaging, Hosting & SSL Readiness Manager prepares containers, environment templates, health and SSL checks, and manifests. | W9.5 |
| P12 | External Builder & Commercial Governance enforces neutral adapter contracts, license/privacy/provider credit and budget controls. | W9.6 |

## 7. V2 Acceptance Gates V2-G01 to V2-G12

Every generated application and V2 capability requires reproducible recorded evidence for every applicable gate. Any failed, skipped, or unverified mandatory gate results in **BLOCKED**, never PASS.

| Gate ID | Gate name | Mandatory verification requirement |
| --- | --- | --- |
| V2-G01 | Requirements & PRD Traceability | Map every user requirement to an approved PRD item and verifiable acceptance criterion. |
| V2-G02 | Architecture & Dependency Integrity | Verify approved ADRs, a valid component dependency graph, and zero unauthorized or unvetted dependencies. |
| V2-G03 | Reproducible Build | Clean deterministic builds exit 0 with pinned lockfiles, passing lint and type checks, and reproducible artifact hashes. |
| V2-G04 | Database & Tenant Isolation | Apply and reverse migrations cleanly. Negative tests demonstrate no cross-tenant leakage. |
| V2-G05 | Authentication & RBAC Enforcement | Unauthenticated, unauthorized, and privilege-escalation attempts return 401 or 403 with zero state mutation. |
| V2-G06 | API, Webhook & Integration Verification | Pass positive and negative contracts, webhook signature, idempotency, and sandbox/live separation checks. |
| V2-G07 | Security, Secret & Dependency Clearance | Verify zero secrets leaked in code or logs, passing SAST and dependency scans, and effective container and sandbox isolation. |
| V2-G08 | Browser E2E & User Workflow Tests | Automate complete journeys, responsive UI states, and error paths in a browser. |
| V2-G09 | Recovery, Rollback & Fault Tolerance | Recover interrupted builds, failed migrations, and provider failures to consistent state without corruption. |
| V2-G10 | Cost, Token & Budget Reconciliation | Reconcile measured tokens, API and provider usage to configured budgets with zero unapproved financial effects. |
| V2-G11 | SHA-256 Provenance & Audit Trail | Verify the complete tamper-evident audit chain and SHA-256 manifest binding source, inputs, test outputs, and build artifacts. |
| V2-G12 | Human Approval & Controlled Release | Record explicit Principal sign-off before external repository push, live integration activation, or production deployment. |

## 8. Ten-Application Benchmark Program V2-A01 to V2-A10

Evaluate these applications independently of the bounded coding suite B001-B070.

| ID | Application | Required workflow |
| --- | --- | --- |
| V2-A01 | Business Website | Verify responsive multi-page marketing, SEO metadata, contact submission, and accessibility compliance. |
| V2-A02 | Blog / CMS | Author content, enforce publishing roles, manage media, and verify slug and search indexing. |
| V2-A03 | Appointment Booking SaaS | Schedule availability across time zones, prevent conflicts, and verify notification adapters. |
| V2-A04 | E-Commerce Application | Exercise catalog, cart and checkout state, inventory locking, and sandbox payment and refund webhooks. |
| V2-A05 | Subscription SaaS | Verify plan tiers, metered usage limits, billing lifecycle webhooks, and tenant account management. |
| V2-A06 | Multi-Tenant CRM | Scope contacts and deal pipelines to organizations and verify strict isolation and audit history. |
| V2-A07 | Admin Dashboard | Protect metrics and user/role administration with RBAC and filter audit and cost views. |
| V2-A08 | Customer Support Portal | Exercise ticket lifecycle, SLA and status transitions, role visibility, and attachments. |
| V2-A09 | AI Knowledge Application | Verify ingestion, scoped retrieval, grounded citations, token caps, and prompt-injection refusal. |
| V2-A10 | Mobile Companion Application | Synchronize React Native / Expo with backend auth and tenant controls across offline operation and retries. |

### Mandatory benchmark test matrix

Record all six dimensions per application. Separate offline fixture runs, real provider runs, and production-like container runs. Label unavailable modes explicitly. A fixture cannot establish real provider behavior.

| Dimension | Evidence per benchmark |
| --- | --- |
| Positive functional | Expected journey and observed outputs and state changes. |
| Negative and malformed input | Invalid requests rejected safely with consistent state. |
| Authentication and RBAC | Allowed and denied operations by identity and role, including anonymous access. |
| Tenant isolation | Where multi-tenancy applies, verify separation across tenants for reads and writes. |
| Financial and budget guardrails | Where billing or usage applies, verify limits, retry accounting, and absence of unauthorized charges. |
| Regression and recovery | Replay prior cases and demonstrate rollback or recovery after interruption. |

## 9. Release Maturity Model & Definition of Done

Advance in order with evidence for each transition. No stage skipping is allowed.

1. **SPECIFIED** - approved requirements and acceptance criteria.
2. **ARCHITECTURE APPROVED** - signed decisions and vetted dependency graph.
3. **GENERATED** - traceable source and configuration candidate.
4. **BUILD VERIFIED** - deterministic clean build evidence.
5. **FUNCTIONALLY VERIFIED** - passing applicable workflows and integrations.
6. **SECURITY VERIFIED** - independently checked security and isolation evidence.
7. **RELEASE CANDIDATE** - audited manifest, recovery evidence, and reconciled costs.
8. **HUMAN APPROVED** - Principal authorization bound to candidate and action.
9. **PRODUCTION RELEASED** - authorized deployment recorded with health verification.

### Definition of Done

A stage, workstream, or capability may be marked **COMPLETED** only when all five conditions hold.

1. **Approved specification.** Requirements, interfaces, and acceptance criteria are documented and approved.
2. **Verified implementation.** A clean, minimal implementation satisfies the hybrid architecture and protected boundaries.
3. **100% execution pass.** Record positive, negative, applicable tenant and financial guardrails, security, regression, and integration results with 0 failed and 0 unapproved skips. Repair every failure and rerun the full suite. Mandatory skips always block.
4. **Independent verification.** W3 verifies test outputs, patch integrity, and SHA-256 provenance without self-certification.
5. **Human approval and release governance.** Record explicit Principal authorization before protected repository commits or pushes, external side effects, or production release. Standing prohibitions remain in force.

## 10. Final Governance Declaration

Preserve V1.0, the eight-layer core, W7 snapshot, 70/70 benchmark, and declared 939/939 baseline. Extend W1-W8 only against demonstrated gaps in the priority order in Section 4. W9, V2-G01 through V2-G12, and V2-A01 through V2-A10 remain **PROPOSED / PLANNED**.

S16-B01, S16-B02, S16-B03, and P0-05 remain release gates. Stage 17 remains reserved. PR #11, `C:\astramind-dev`, `AstraMindX-OS`, and `ASTRA-CODER-stage05b` remain protected.

**LOCKED - V2 CONSOLIDATED PLANNING BASELINE**. This document grants no source-code edit, commit, push, or production-release authorization.
