# ASTRA CODER stage crosswalk

Use qualified IDs in the [workstream register](WORKSTREAM-REGISTER.md) and [V2 blueprint](ASTRA-CODER-V2.0-CONSOLIDATED.md). Historical names and evidence remain in place. A shared number implies no transfer of status.

## CORE-00 through CORE-16

| Core record | Original scope |
| --- | --- |
| [CORE-00](../stages/00.md) | Audit |
| [CORE-01](../stages/01.md) | Scaffold & CI |
| [CORE-02](../stages/02.md) | Core Runtime |
| [CORE-03](../stages/03.md) | Policy Engine |
| [CORE-04](../stages/04.md) | Hybrid Model Gateway |
| [CORE-05](../stages/05.md) | Repository Intelligence |
| [CORE-06](../stages/06.md) | Tool Mesh |
| [CORE-07](../stages/07.md) | Secure Sandbox |
| [CORE-08](../stages/08.md) | Git Safety |
| [CORE-09](../stages/09.md) | Agent Roles |
| [CORE-10](../stages/10.md) | Verification Engine |
| [CORE-11](../stages/11.md) | Context & Cost Optimization |
| [CORE-12](../stages/12.md) | Persistence & Audit |
| [CORE-13](../stages/13.md) | CLI + FastAPI/SSE |
| [CORE-14](../stages/14.md) | Dashboard |
| [CORE-15](../stages/15.md) | Benchmark Harness |
| [CORE-16](../stages/16.md) | Hardening & Release |

Preserve [CORE-04b evidence](../stages/04b.md) and its [closure record](../stages/04b-final-closure.md) alongside CORE-04.

## AUTO-05b through AUTO-16

The [autonomous blueprint](FINAL-BLUEPRINT-AUTONOMOUS.md) defines this separate sequence. Keep the [05b–14 blueprint](FINAL-BLUEPRINT-05b-14.md) intact.

| Autonomous ID | Scope | Related core evidence |
| --- | --- | --- |
| AUTO-05b | REA implementation | CORE-05 |
| AUTO-06 | Integration audit | CORE-06 through CORE-14 |
| AUTO-07 | Orchestrator wiring | CORE-02 and CORE-09 |
| AUTO-08 | Shutdown drain and audit outbox | CORE-02 and CORE-12 |
| AUTO-09 | Docker and sandbox hardening | CORE-07 |
| AUTO-10 | Security, policy and secrets | CORE-03 and CORE-16 |
| AUTO-11 | Dashboard reverification | CORE-14 |
| AUTO-12 | Documentation reconciliation | CORE-05 through CORE-14 |
| AUTO-13 | Regression and evidence freeze | CORE-10 and CORE-12 |
| AUTO-14 | Pre-certification audit | CORE-16 |
| AUTO-15 | Benchmark harness | CORE-15, B001–B070 |
| AUTO-16 | Certification | CORE-16 release review |

## Reserved and additive namespaces

**Stage 17 is reserved.** No V2 identifier opens it. Neither certification nor release follows from this crosswalk.

| Namespace | Meaning | Blueprint reference |
| --- | --- | --- |
| P8 | Discovery and feasibility | W9.0 |
| P9 | Architecture and generation | W9.1–W9.2 |
| P10 | Preview and independent QA | W9.3–W9.4 |
| P11 | Packaging, hosting and SSL readiness | W9.5 |
| P12 | Builder and commercial governance | W9.6 |
| W9.7 | Optional mobile path using shared verification and packaging | Section 5 |
| V2-G01 through V2-G12 | Twelve acceptance gates | Section 7 |
| V2-A01 through V2-A10 | Ten application benchmarks separate from B001–B070 | Section 8 |
