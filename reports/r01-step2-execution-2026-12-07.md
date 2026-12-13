# R-01 Step-2 execution evidence ? 2026-12-07

SECURITY HOLD ACTIVE. PARTIAL / BLOCKED; no completion or clearance asserted.

Baseline branch: docs/stage07-phase2-proposed-design @ 27416acde261aa60ccf37b585f97da492471f769.

Changes: clean builds remove only dashboard/.next and prohibit inherited action keys; postbuild checks compare prior and fresh values in memory without logging them. Container image recipe now ships source/dependencies and builds at startup, avoiding image-build generated Next material. Runtime source/compiler footprint and startup cost increase. No deployment inventory or remote invalidation performed.

| Check | Result | Evidence |
|---|---|---|
| Protected SHA256 reports/worker-smoke.json | PASS | 3045C669207D0ADDCDF117EA37B6CBF82E595C67FA6AAAD018B3B6645326D5D8 |
| Protected SHA256 authorization.json | PASS | 0E6E6B0296D6120511BF89E3CC0B7261134969DF754471921E6B55FBD7F22EED |
| Inherited key rejected before build | PASS |  |
| Clean rebuild and rotation | PASS |  |
| Syntax clean-build.mjs | PASS |  |
| Syntax runtime-start.mjs | PASS |  |
| Dashboard regressions | PASS | See r01-step2-tests.log |
| Dashboard lint | PASS |  |
| Built standalone HTTP root | PASS |  |
| Private artifact HTTP denial /.next/prerender-manifest.json | PASS | HTTP 404 |
| Private artifact HTTP denial /.next/server/server-reference-manifest.json | PASS | HTTP 404 |
| Private artifact HTTP denial /.env | PASS | HTTP 404 |
| Container daemon availability | BLOCKED | Docker daemon unavailable/access denied; container build/start checks NOT executed |

Counts: 12 PASS; 1 BLOCKED. Container execution, repeated container-start rotation, image inspection and external deployment replacement remain unverified. Initial regression sandbox launch failed; authorized retry passed (recorded log).

Regression runner output:
```
 Test Files  3 passed (3)
      Tests  7 passed (7)
```

Six original preview detections and related local server-reference values rotated by clean rebuild; this does not revoke copies in existing deployments. Independent reviewer identity/disposition PENDING; explicit human HOLD clearance PENDING. No commits or remote Git mutations. Preserved untracked audit record was not opened or modified.

Final working status before writing this report:
```
 M dashboard/.dockerignore
 M dashboard/Dockerfile
 M dashboard/README.md
 M dashboard/package.json
?? dashboard/scripts/
?? reports/P0-READONLY-AUDIT-2026-12-01.md
```
