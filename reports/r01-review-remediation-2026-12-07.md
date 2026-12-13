# R-01 sole-writer container startup remediation ? 2026-12-07

Status: AUTHORIZED LOCAL IMPLEMENTATION AND EXECUTION VERIFICATION PASSED.
SECURITY HOLD ACTIVE. No deployment exposure clearance is asserted.
A separately accountable Independent Reviewer must sign off and Lakshman Ghosh
must explicitly record written HOLD clearance.

## Authorization, scope and stable source

Principal: Lakshman Ghosh. This execution follows the signed sole-writer R-01
container startup authorization, including the clarified four-required/optional-cache
inventory. Canonical main baseline supplied: 93dcfa95429f84be15fcfb6b2a39302f981fbc73.
Local HEAD before and after: 27416acde261aa60ccf37b585f97da492471f769.

Reconciled existing manifest/test files without creating a preview-cache workaround.
The four production manifests are individually mandatory. An absent
.next/cache/.previewinfo is accepted; a present cache must parse, contain correctly
formatted material, agree with the production manifest and pass no-prior-value reuse.
Native verification lives in scripts/build-guards.verification.mjs; npm test now
runs Vitest and that native suite. Added explicit cache divergence/absence and
required-production-manifest guard cases, and documented the clarified lifecycle.
Dockerfile retains RUN chown -R node:node /app before USER node and EOF hygiene.
Process and local .env* inherited-key guards remain enabled before build cleanup.

Fingerprints for 34 source/configuration files were captured after reconciliation
and matched after all host and Docker execution. No source edits occurred during
verification. Existing R-02 code and the three preserved reports were left unchanged.

## Final verification gate

50/50 recorded checks PASS; 0 failed, 0 deferred.
Dashboard regression tests: 7 passed. Native security/lifecycle guard tests:
12 passed, 0 failed, 0 skipped. These are scoped dashboard checks, not a new full
Python regression run; no Python source was changed in this remediation.

Host: clean build; test suites; lint; inherited process-key and local .env* startup
rejection; actual runtime-start rebuild; root/static HTTP; all private paths denied;
public artifact leakage scan; process cleanup.

Docker: daemon available; complete image build; non-root identity and writable /app;
no generated .next in the image; inherited-key startup rejection; actual first
startup and HTTP/private-path checks; graceful stop without forced kill; second
startup/rebuild and repeated HTTP/private-path checks; generated-material rotation;
manifest lifecycle guard on both starts; public static leakage scan; container cleanup.

The image was built as astra-r01-sole:20261207 and remains a local review artifact.
The temporary smoke container was removed. Bindings used localhost ports 3198
(host) and 3199 (Docker); no production deployment or live provider call was made.
Raw manifest values were never printed. Restart comparison transported only a
combined fingerprint held in process memory and not logged; per-field zero reuse
was independently enforced by clean-build on each restart. Financial/tenant logic
was not modified; existing dashboard auth/proxy regressions ran in the 7-test suite.
No financial integration or new tenant isolation claims are made.

## Resolution of preceding blocked attempts

The preceding strict-five-file container build failed because Next intentionally
omits its preview cache in Docker. The user's sole-writer authorization explicitly
permits that absence while preserving strict validation whenever it is present.
That failure is resolved by the stable clarified inventory, with no fabricated
cache record and no unfinished helper. Previous source-drift results are superseded
by this source-fingerprinted execution. Host/Docker permission restrictions were
handled through the authorized execution route. No required gate was waived.

## Complete recorded command and execution output

### 1. Docker daemon ? PASS

Observed process exit: 0.

```text
29.8.2
```

### 2. Host clean build ? PASS

Observed process exit: 0.

```text
> astra-coder-dashboard@0.1.0 build
> node scripts/clean-build.mjs

   ▲ Next.js 15.5.28

   Creating an optimized production build ...
 ✓ Compiled successfully in 5.7s
   Linting and checking validity of types ...
   Collecting page data ...
   Generating static pages (0/7) ...
   Generating static pages (1/7) 
   Generating static pages (3/7) 
   Generating static pages (5/7) 
 ✓ Generating static pages (7/7)
   Finalizing page optimization ...
   Collecting build traces ...

Route (app)                                 Size  First Load JS
┌ ○ /                                    5.05 kB         108 kB
├ ○ /_not-found                            995 B         104 kB
├ ƒ /api/auth/login                        133 B         103 kB
├ ƒ /api/auth/logout                       133 B         103 kB
├ ƒ /api/auth/session                      133 B         103 kB
└ ƒ /api/proxy/[...path]                   133 B         103 kB
+ First Load JS shared by all             103 kB
  ├ chunks/255-b1e2483a7e02feee.js       46.6 kB
  ├ chunks/4bd1b696-c023c6e3521b1417.js  54.2 kB
  └ other shared chunks (total)          1.97 kB


○  (Static)   prerendered as static content
ƒ  (Dynamic)  server-rendered on demand

PASS: four required production manifests and optional preview cache validated; 11 material entries verified; zero prior values reused
```

### 3. Dashboard regression and guard suite ? PASS

Observed process exit: 0.

```text
> astra-coder-dashboard@0.1.0 test
> vitest run && node --test scripts/build-guards.verification.mjs


 RUN  v4.1.12 C:/Users/User/Desktop/ASTRA CODER/dashboard


 Test Files  3 passed (3)
      Tests  7 passed (7)
   Start at  21:03:28
   Duration  2.24s (transform 470ms, setup 1.33s, import 473ms, tests 98ms, environment 3.47s)

✔ complete fresh inventory and cross-category stale reuse rejection (29.4613ms)
✔ manifest absence policy, parsing and field formats: cache/.previewinfo (20.7616ms)
✔ manifest absence policy, parsing and field formats: prerender-manifest.json (17.2213ms)
✔ manifest absence policy, parsing and field formats: standalone/.next/prerender-manifest.json (22.2661ms)
✔ manifest absence policy, parsing and field formats: server/server-reference-manifest.json (22.5159ms)
✔ manifest absence policy, parsing and field formats: standalone/.next/server/server-reference-manifest.json (23.4758ms)
✔ divergent standalone material is rejected (15.3893ms)
✔ inherited process and local env assignment guards (35.3037ms)
✔ Docker ownership, isolated build context and EOF hygiene (1.2991ms)
✔ present stale preview cache rejected even when absent in fresh production build (12.2002ms)
✔ optional cache absence passes but present divergent cache fails (12.2132ms)
✔ missing required production inventory cannot be replaced by optional cache (8.6358ms)
ℹ tests 12
ℹ suites 0
ℹ pass 12
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 329.5672
```

### 4. Dashboard lint ? PASS

Observed process exit: 0.

```text
> astra-coder-dashboard@0.1.0 lint
> next lint

✔ No ESLint warnings or errors
`next lint` is deprecated and will be removed in Next.js 16.
For new projects, use create-next-app to choose your preferred linter.
For existing projects, migrate to the ESLint CLI:
npx @next/codemod@canary next-lint-to-eslint-cli .
```

### 5. Host startup rejects inherited process key ? PASS

Observed process exit: 1. Nonzero exits for inherited-key denial are expected negative-test success.

```text
file:///C:/Users/User/Desktop/ASTRA%20CODER/dashboard/scripts/build-guards.mjs:37
 if (Object.hasOwn(env, 'NEXT_SERVER_ACTIONS_ENCRYPTION_KEY')) throw new Error('Inherited server-action key prohibited');
                                                                     ^

Error: Inherited server-action key prohibited
    at rejectInherited (file:///C:/Users/User/Desktop/ASTRA%20CODER/dashboard/scripts/build-guards.mjs:37:70)
    at file:///C:/Users/User/Desktop/ASTRA%20CODER/dashboard/scripts/clean-build.mjs:6:7
    at ModuleJob.run (node:internal/modules/esm/module_job:569:25)
    at async node:internal/modules/esm/loader:650:26
    at async asyncRunEntryPointWithESMLoader (node:internal/modules/run_main:105:5)

Node.js v26.13.1
```

### 6. Host startup rejects local env key ? PASS

Observed process exit: 1. Nonzero exits for inherited-key denial are expected negative-test success.

```text
file:///C:/Users/User/Desktop/ASTRA%20CODER/dashboard/scripts/build-guards.mjs:41
  if (/^\s*(?:export\s+)?NEXT_SERVER_ACTIONS_ENCRYPTION_KEY(?:\s*=|\s*:\s)/m.test(content)) throw new Error('Inherited server-action key in local environment file prohibited');
                                                                                                  ^

Error: Inherited server-action key in local environment file prohibited
    at rejectInherited (file:///C:/Users/User/Desktop/ASTRA%20CODER/dashboard/scripts/build-guards.mjs:41:99)
    at async file:///C:/Users/User/Desktop/ASTRA%20CODER/dashboard/scripts/clean-build.mjs:6:1

Node.js v26.13.1
```

### 7. Host runtime lifecycle HTTP root ? PASS

```text

```

### 8. Host runtime lifecycle static HTTP delivery ? PASS

```text

```

### 9. Host runtime lifecycle deny /.next/cache/.previewinfo ? PASS

```text
HTTP 404
```

### 10. Host runtime lifecycle deny /.next/prerender-manifest.json ? PASS

```text
HTTP 404
```

### 11. Host runtime lifecycle deny /.next/standalone/.next/prerender-manifest.json ? PASS

```text
HTTP 404
```

### 12. Host runtime lifecycle deny /.next/server/server-reference-manifest.json ? PASS

```text
HTTP 404
```

### 13. Host runtime lifecycle deny /.next/standalone/.next/server/server-reference-manifest.json ? PASS

```text
HTTP 404
```

### 14. Host runtime lifecycle deny /.env ? PASS

```text
HTTP 404
```

### 15. Host smoke process cleanup ? PASS

```text

```

### 16. Host runtime clean-build guard ? PASS

```text

```

### 17. Host public artifact leakage scan ? PASS

Observed process exit: 0.

```text
PASS: 21 static artifacts; zero private-material matches
```

### 18. Docker full image build ? PASS

Observed process exit: 0.

```text
DEPRECATED: The legacy builder is deprecated and will be removed in a future release.
            Install the buildx component to build images with BuildKit:
            https://docs.docker.com/go/buildx/

Sending build context to Docker daemon  418.3kB

Step 1/14 : FROM node:24.22.2-bookworm-slim@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9 AS dependencies
 ---> 01d566e8d94d
Step 2/14 : WORKDIR /app
 ---> Using cache
 ---> 7709fa536bec
Step 3/14 : ENV NEXT_TELEMETRY_DISABLED=1
 ---> Running in 12bb0d35d1a3
 ---> Removed intermediate container 12bb0d35d1a3
 ---> 53c0c509188e
Step 4/14 : COPY package.json package-lock.json ./
 ---> 6ff6a98e34b3
Step 5/14 : RUN npm ci --fetch-retries=5 --fetch-timeout=120000
 ---> Running in bf5e2afc8409
[91mnpm warn deprecated whatwg-encoding@3.1.1: Use @exodus/bytes instead for a more spec-conformant and faster implementation
[0m[91mnpm warn deprecated rimraf@3.0.2: Rimraf versions prior to v4 are no longer supported
[0m[91mnpm warn deprecated inflight@1.0.6: This module is not supported, and leaks memory. Do not use it. Check out lru-cache if you want a good and tested way to coalesce async requests by a key value, which is much more comprehensive and powerful.
[0m[91mnpm warn deprecated @humanwhocodes/config-array@0.13.0: Use @eslint/config-array instead
[0m[91mnpm warn deprecated @humanwhocodes/object-schema@2.0.3: Use @eslint/object-schema instead
[0m[91mnpm warn deprecated eslint@8.57.1: This version is no longer supported. Please see https://eslint.org/version-support for other options.
[0m[91mnpm warn deprecated glob@7.2.3: Old versions of glob are not supported, and contain widely publicized security vulnerabilities, which have been fixed in the current version. Please update. Support for old versions may be purchased (at exorbitant rates) by contacting i@izs.me
[0m
added 494 packages, and audited 495 packages in 54s

167 packages are looking for funding
  run `npm fund` for details

9 vulnerabilities (1 low, 6 moderate, 1 high, 1 critical)

To address issues that do not require attention, run:
  npm audit fix

To address all issues (including breaking changes), run:
  npm audit fix --force

Run `npm audit` for details.
[91mnpm warn install-scripts 2 packages have install scripts not yet covered by allowScripts:
npm warn install-scripts   esbuild@0.25.12 (postinstall: node install.js)
npm warn install-scripts   unrs-resolver@1.12.2 (postinstall: node postinstall.js)
npm warn install-scripts
npm warn install-scripts Run `npm install-scripts ls` to review, or `npm install-scripts approve <pkg>` to allow.
[0m[91mnpm notice
npm notice New major version of npm available! 11.19.1 -> 12.2.3
npm notice Changelog: https://github.com/npm/cli/releases/tag/v12.2.3
npm notice To update run: npm install -g npm@12.2.3
npm notice
[0m ---> Removed intermediate container bf5e2afc8409
 ---> 96b97c4a582b
Step 6/14 : FROM node:24.22.2-bookworm-slim@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9 AS runtime
 ---> 01d566e8d94d
Step 7/14 : WORKDIR /app
 ---> Using cache
 ---> 7709fa536bec
Step 8/14 : ENV NODE_ENV=production     NEXT_TELEMETRY_DISABLED=1     PORT=3000     HOSTNAME=0.0.0.0
 ---> Using cache
 ---> d3570c4533a4
Step 9/14 : COPY --from=dependencies --chown=node:node /app/node_modules ./node_modules
 ---> Using cache
 ---> 74067f0fc73f
Step 10/14 : COPY --chown=node:node . .
 ---> c7617f292db8
Step 11/14 : RUN chown -R node:node /app
 ---> Running in bf3a701bede0
 ---> Removed intermediate container bf3a701bede0
 ---> 41ee61e984f6
Step 12/14 : USER node
 ---> Running in 15e5e3ed4b25
 ---> Removed intermediate container 15e5e3ed4b25
 ---> 91238932f482
Step 13/14 : EXPOSE 3000
 ---> Running in 069232b03c7f
 ---> Removed intermediate container 069232b03c7f
 ---> 7d1c9d5c420a
Step 14/14 : CMD ["node", "scripts/runtime-start.mjs"]
 ---> Running in 74f3b7825c82
 ---> Removed intermediate container 74f3b7825c82
 ---> 157a15a91e34
Successfully built 157a15a91e34
Successfully tagged astra-r01-sole:20261207
```

### 19. Image non-root ownership and no baked build material ? PASS

Observed process exit: 0.

```text
non-root /app writable and no generated Next image tree
```

### 20. Container inherited-key negative guard ? PASS

Observed process exit: 1. Nonzero exits for inherited-key denial are expected negative-test success.

```text
Expected refusal; no key values logged
```

### 21. Container smoke creation ? PASS

```text

```

### 22. Container first startup HTTP root ? PASS

```text

```

### 23. Container first startup static HTTP delivery ? PASS

```text

```

### 24. Container first startup deny /.next/cache/.previewinfo ? PASS

```text
HTTP 404
```

### 25. Container first startup deny /.next/prerender-manifest.json ? PASS

```text
HTTP 404
```

### 26. Container first startup deny /.next/standalone/.next/prerender-manifest.json ? PASS

```text
HTTP 404
```

### 27. Container first startup deny /.next/server/server-reference-manifest.json ? PASS

```text
HTTP 404
```

### 28. Container first startup deny /.next/standalone/.next/server/server-reference-manifest.json ? PASS

```text
HTTP 404
```

### 29. Container first startup deny /.env ? PASS

```text
HTTP 404
```

### 30. Container graceful stop ? PASS

```text

```

### 31. Container stopped without forced kill ? PASS

```text
Exit code 0
```

### 32. Container restart command ? PASS

```text

```

### 33. Container second startup HTTP root ? PASS

```text

```

### 34. Container second startup static HTTP delivery ? PASS

```text

```

### 35. Container second startup deny /.next/cache/.previewinfo ? PASS

```text
HTTP 404
```

### 36. Container second startup deny /.next/prerender-manifest.json ? PASS

```text
HTTP 404
```

### 37. Container second startup deny /.next/standalone/.next/prerender-manifest.json ? PASS

```text
HTTP 404
```

### 38. Container second startup deny /.next/server/server-reference-manifest.json ? PASS

```text
HTTP 404
```

### 39. Container second startup deny /.next/standalone/.next/server/server-reference-manifest.json ? PASS

```text
HTTP 404
```

### 40. Container second startup deny /.env ? PASS

```text
HTTP 404
```

### 41. Container restart material rotation ? PASS

```text

```

### 42. Both container startups enforce manifest rotation ? PASS

```text
▲ Next.js 15.5.28

   Creating an optimized production build ...
 ✓ Compiled successfully in 7.9s
   Linting and checking validity of types ...
   Collecting page data ...
   Generating static pages (0/7) ...
   Generating static pages (1/7) 
   Generating static pages (3/7) 
   Generating static pages (5/7) 
 ✓ Generating static pages (7/7)
   Finalizing page optimization ...
   Collecting build traces ...

Route (app)                                 Size  First Load JS
┌ ○ /                                    5.05 kB         108 kB
├ ○ /_not-found                            991 B         104 kB
├ ƒ /api/auth/login                        133 B         103 kB
├ ƒ /api/auth/logout                       133 B         103 kB
├ ƒ /api/auth/session                      133 B         103 kB
└ ƒ /api/proxy/[...path]                   133 B         103 kB
+ First Load JS shared by all             103 kB
  ├ chunks/255-b1e2483a7e02feee.js       46.6 kB
  ├ chunks/4bd1b696-c023c6e3521b1417.js  54.2 kB
  └ other shared chunks (total)           1.9 kB


○  (Static)   prerendered as static content
ƒ  (Dynamic)  server-rendered on demand

PASS: four required production manifests and optional preview cache validated; 8 material entries verified; zero prior values reused
   ▲ Next.js 15.5.28
   - Local:        http://localhost:3000
   - Network:      http://0.0.0.0:3000

 ✓ Starting...
 ✓ Ready in 196ms
   ▲ Next.js 15.5.28

   Creating an optimized production build ...
 ✓ Compiled successfully in 5.5s
   Linting and checking validity of types ...
   Collecting page data ...
   Generating static pages (0/7) ...
   Generating static pages (1/7) 
   Generating static pages (3/7) 
   Generating static pages (5/7) 
 ✓ Generating static pages (7/7)
   Finalizing page optimization ...
   Collecting build traces ...

Route (app)                                 Size  First Load JS
┌ ○ /                                    5.05 kB         108 kB
├ ○ /_not-found                            991 B         104 kB
├ ƒ /api/auth/login                        133 B         103 kB
├ ƒ /api/auth/logout                       133 B         103 kB
├ ƒ /api/auth/session                      133 B         103 kB
└ ƒ /api/proxy/[...path]                   133 B         103 kB
+ First Load JS shared by all             103 kB
  ├ chunks/255-b1e2483a7e02feee.js       46.6 kB
  ├ chunks/4bd1b696-c023c6e3521b1417.js  54.2 kB
  └ other shared chunks (total)           1.9 kB


○  (Static)   prerendered as static content
ƒ  (Dynamic)  server-rendered on demand

PASS: four required production manifests and optional preview cache validated; 8 material entries verified; zero prior values reused
   ▲ Next.js 15.5.28
   - Local:        http://localhost:3000
   - Network:      http://0.0.0.0:3000

 ✓ Starting...
 ✓ Ready in 192ms
```

### 43. Container public artifact leakage scan ? PASS

```text
No private material in public static artifacts
```

### 44. Temporary smoke container cleanup ? PASS

```text

```

### 45. Whole-worktree git diff --check ? PASS

Observed process exit: 0.

```text
warning: in the working copy of 'dashboard/Dockerfile', LF will be replaced by CRLF the next time Git touches it
```

### 46. Stable source fingerprints ? PASS

```text

```

## Additional untracked-script whitespace verification

- PASS: dashboard\scripts\build-guards.mjs whitespace. git --no-index reports file differences with exit 1; no whitespace diagnostics; direct trailing-whitespace/EOF check passed
- PASS: dashboard\scripts\build-guards.verification.mjs whitespace. git --no-index reports file differences with exit 1; no whitespace diagnostics; direct trailing-whitespace/EOF check passed
- PASS: dashboard\scripts\clean-build.mjs whitespace. git --no-index reports file differences with exit 1; no whitespace diagnostics; direct trailing-whitespace/EOF check passed
- PASS: dashboard\scripts\runtime-start.mjs whitespace. git --no-index reports file differences with exit 1; no whitespace diagnostics; direct trailing-whitespace/EOF check passed

The --no-index command returns 1 for a file difference even without whitespace errors; direct trailing-whitespace and EOF checks additionally passed for each script.

## Captured source fingerprints (non-secret source files only)

- `dashboard\.dockerignore`: `7f48fedc11ca2b940b9d6f11e8aa45ae1873b3d761b8d9b2b1b42f277acf7151`
- `dashboard\Dockerfile`: `57068053c771f188faa582acde1618c20eea2db196c6a6b58040f2745ce3327a`
- `dashboard\README.md`: `f907e2aad808e73d7330c7afcbdf9bd2978f5b064683c15c624c9126ddac7b24`
- `dashboard\app\api\auth\login\route.ts`: `165624f1bb5476b9dd132858197ab10a8ad4cf5815ea681dfb5887e56976c532`
- `dashboard\app\api\auth\logout\route.ts`: `62f28f82c0d90bd1298b104077632e8e216d5874807b4d23c8bfaa8f12f3f33f`
- `dashboard\app\api\auth\session\route.ts`: `e92eabab844a01f39501a671565c8e520db852737a6ee811dd4b5ebcd5d703f0`
- `dashboard\app\api\proxy\[...path]\route.ts`: `a635b9dd68e2226644af48df7d4dbe1b3e0b16b8bb2772e30b0dda80fb3d0c64`
- `dashboard\app\layout.tsx`: `64a0cf0e4f82e34fbfe13123a3332c09adf6d339f8ad3e47e8a3978846d60bf0`
- `dashboard\app\page.tsx`: `915f47977cd8230bd3508194154e4816959bc02c30e7c1332ac64dc3891da822`
- `dashboard\components\ApprovalInbox.tsx`: `833f18da6ef1441faa66253c627da464c6016b2671d6ae444e8c79d27b729934`
- `dashboard\components\AuthGate.tsx`: `f842f2d5fd36656911c19b119fe527719dbf1b8917275b4c8f051effea3326e2`
- `dashboard\components\CostDashboard.tsx`: `d7c306eb2b1916c12c36cb79448cb70a19b72866c26ef1a77f5b0ec89a7b6f45`
- `dashboard\components\Dashboard.tsx`: `813500d2b5119e6ce0bcea1e91227bdfbb722507f144caeef8bce4790efde814`
- `dashboard\components\DiffViewer.tsx`: `8de0c802bb28e8f3b003c38d21cca55359601c7c3ff446c70746d6a9b724888e`
- `dashboard\components\EventStream.tsx`: `982004c6d3207f2de10c06dfcfa4bd412bf9e03b307ea6808df70fede1d277ed`
- `dashboard\components\StatusBadge.tsx`: `eb0ae67e76b957d73827c8a0e74c41294e93dc26356ea201fcf71db6df36af96`
- `dashboard\components\TaskList.tsx`: `731b099eee025d80df9f191e8b4e9b9db27759c5a1c6e79b2e5663d2d66e528a`
- `dashboard\lib\api.ts`: `e09fa85464df930f7b916ccccd84fdfcad51768bd6121b4fb74b161d36fcbb6d`
- `dashboard\lib\events.ts`: `cc0ea89f3e048311529a3cb30ac06a679d3ea0fc5e21c5f6fbfd92d8b95842ce`
- `dashboard\lib\server\auth.ts`: `0722397be0a9b7f34061b237a42dd16a1fc2b3284f013afb37a68ac6e7aea8a4`
- `dashboard\next.config.mjs`: `9f4da41e92a91f3a6fe5a6a1a2d536f011e8d8f397b9c70f7bf3fa0e8e44fa77`
- `dashboard\package-lock.json`: `738f54e6736ee30de28bd4583e5c583f38fb9983173ff85cb0a10132ae9a21b0`
- `dashboard\package.json`: `ad54a4ea986532ea693d5940e11031a4dd2fac5573f728eec4357f16da9c3e78`
- `dashboard\scripts\build-guards.mjs`: `b6830b8cb6802990bb6e96855b38ebf5710a68f605ccd92e10b41da1a7de7c33`
- `dashboard\scripts\build-guards.verification.mjs`: `5cbc595c8e70498d96aee3b0a7b1efe8b301dd1d4d8ffea3ed95c16a640074a0`
- `dashboard\scripts\clean-build.mjs`: `d07ab10b12850cf8f9b0ac81c95afe83d14080207debc93e093fce17b12d4b69`
- `dashboard\scripts\runtime-start.mjs`: `80dc5717fc3bbb00422a2222a72d0e41ab06d45bc4a1892d6616691e485db870`
- `dashboard\tailwind.config.ts`: `873c628bb474a8836dc35711c3c8af067e422567028686e003b95fb6e2d564fe`
- `dashboard\tests\api.test.ts`: `70f8f07e8c99c76feadd776722407564286103cb718d79c7c433917c515e7574`
- `dashboard\tests\auth.test.ts`: `4148cee8763ccd3f6f03aa7b936eaa213e80522d5b7eb15540cb7df52a6f4bd1`
- `dashboard\tests\components.test.tsx`: `e592e52056ac30522b6f627c16641ea91d5ee42700cf931a0063f10129032eaf`
- `dashboard\tests\setup.tsx`: `9b328c4843431fa76d8de00008fc159e95f99a840211085ff3b8f25e53d14409`
- `dashboard\tsconfig.json`: `a18489ed25929cace44cbf5b2ca3cc554c85e93cb005f31a71ac33061998359f`
- `dashboard\vitest.config.ts`: `c57d54a273c517729488e5f21826eb4b9b9a2e26321465f1ef746bf1d3c9dc74`

## Start/end protected and preserved SHA-256 checks

- MATCH: `reports/worker-smoke.json`: `3045C669207D0ADDCDF117EA37B6CBF82E595C67FA6AAAD018B3B6645326D5D8`
- MATCH: `authorization.json`: `0E6E6B0296D6120511BF89E3CC0B7261134969DF754471921E6B55FBD7F22EED`
- MATCH: `reports/P0-READONLY-AUDIT-2026-12-01.md`: `05819564F5D792760B3F2A3D673B2D89ED3113335E3EA5615E30AC74FA5420A6`
- MATCH: `reports/r01-step2-execution-2026-12-07.md`: `59C5A71531FDD9D3303FB4A3032FD412952E42C5603DE16AF3D04B2094B58A2F`
- MATCH: `reports/r02-execution-2026-12-07.md`: `9977B34C88466B507D96D2257109FD6A9F76D759777C45FE95BC820CE4B0C77A`

## Working status at final verification

```text
 M dashboard/.dockerignore
 M dashboard/Dockerfile
 M dashboard/README.md
 M dashboard/package.json
 M src/astra_coder/cli.py
 M src/astra_coder/persistence.py
 M tests/test_execution_store.py
?? dashboard/scripts/
?? reports/P0-READONLY-AUDIT-2026-12-01.md
?? reports/r01-review-remediation-2026-12-07.md
?? reports/r01-step2-execution-2026-12-07.md
?? reports/r01-step2-remediation-2026-12-07.md
?? reports/r01-step2-smoke.mjs
?? reports/r02-execution-2026-12-07.md
?? tests/test_cli_recovery.py
```

No Git commit, push, pull, fetch, rebase or merge performed against the target repository. No R-03 or Stage 17 work. SECURITY HOLD remains ACTIVE until separate independent review and explicit Human Sovereign Root clearance. Historical artifact/deployment exposure still requires that review; local verification does not revoke unknown remote copies.
