# ASTRA CODER 1.0.0

December 14, 2026 · Unreleased · Stage 16 verification is blocked.

## Stage history

| Stage | Scope |
| --- | --- |
| 01 | Project scaffolding and continuous integration |
| 02 | Core task runtime and state transitions |
| 03 | Policy enforcement and approval requirements |
| 04 | Hybrid model gateway and provider routing |
| 05 | Repository intelligence and authorization evidence |
| 06 | Tool interfaces and execution boundaries |
| 07 | Sandbox isolation and execution controls |
| 08 | Git worktree isolation and rollback safeguards |
| 09 | Agent roles and independent review |
| 10 | Verification gates and repair loop |
| 11 | Context management, budget enforcement and cost tracking |
| 12 | Persistent task state and signed audit ledger |
| 13 | CLI, API, worker lifecycle and audit reporting |
| 14 | Dashboard task workflow, events, audit and cost views |
| 15 | Offline benchmark and regression checks |
| 16 | Release preparation, container changes and deployment verification in progress |

## Deployment changes

The API and dashboard images declare non-root users and HTTP health checks. The dashboard builds on startup to rotate generated material. Compose mounts temporary storage at `/app/.next`. The API uses the application dependency set. Worker verification requires a separate sandbox image as described in `README.md`. Only the trusted worker receives the Docker socket. The default deployment uses SQLite.

CLI task operations now use the same control plane as the API to record signed transitions. Production health, cross-service task execution and the security checks remain unverified for this candidate. Do not deploy this build as a verified release.

## Evidence

[Stage 15](reports/stage15-execution-2026-12-14.md) recorded 933 passing WSL tests and 70 successful benchmark tasks. Five of the 60 coding tasks included regression checks. The other 10 tasks tested refusals. The deterministic planner used predefined expressions. General-purpose autonomous LLM coding remains unmeasured.

See the [Stage 16 execution report](reports/stage16-execution-2026-12-14.md) for current results and outstanding gates.
