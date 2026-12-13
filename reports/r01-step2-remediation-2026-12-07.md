# R-01 Step-2 remediation — 2026-12-07

SECURITY HOLD ACTIVE. Remediation is NOT complete: container runtime verification failed and requires further correction and independent review / Human Sovereign Root clearance.

Implemented explicit node:node ownership of /app before USER node; strict five-file manifest inventory with required nonempty fields; all-value rotation rejection; inherited process and local .env* assignment rejection. Added automated Node guard verification.

Host results: guard verification 2/2 PASS; dashboard regression 7/7 PASS; lint PASS; clean rebuild PASS (five manifests, eleven entries); standalone HTTP root 200 and four private paths 404 PASS. See linked logs below.

Container: image build succeeded; non-root /app writable verification PASS. Runtime clean build FAILED closed because cache/.previewinfo was absent. Container HTTP smoke therefore NOT PASSED. This is an actual runtime failure, not a Docker daemon availability blocker. Do not approve deployment or completion.

Initial npm PowerShell shim was blocked by execution policy; npm.cmd used. Initial sandbox esbuild launch failed; authorized external retry succeeded. Node verification filename was changed to avoid Vitest discovering a node:test suite; regression retry passed.

Protected hashes verified before and after, unchanged:
- reports/worker-smoke.json: 3045C669207D0ADDCDF117EA37B6CBF82E595C67FA6AAAD018B3B6645326D5D8
- authorization.json: 0E6E6B0296D6120511BF89E3CC0B7261134969DF754471921E6B55FBD7F22EED

No commit, push, pull, fetch, rebase or merge performed. Existing unrelated changes preserved. Preserved audit record not opened or modified. Prohibited repository/worktree not accessed.

## Recorded outputs

### guards

? complete fresh inventory and cross-category stale reuse rejection (33.3013ms)
? manifest required, parseable, complete and correctly formatted: cache/.previewinfo (24.9082ms)
? manifest required, parseable, complete and correctly formatted: prerender-manifest.json (22.6184ms)
? manifest required, parseable, complete and correctly formatted: standalone/.next/prerender-manifest.json (24.195ms)
? manifest required, parseable, complete and correctly formatted: server/server-reference-manifest.json (20.8597ms)
? manifest required, parseable, complete and correctly formatted: standalone/.next/server/server-reference-manifest.json (19.7714ms)
? divergent standalone material is rejected (12.6344ms)
? inherited process and local env assignment guards (44.1181ms)
? Docker ownership, isolated build context and EOF hygiene (1.69ms)
? tests 9
? suites 0
? pass 9
? fail 0
? cancelled 0
? skipped 0
? todo 0
? duration_ms 321.4783


### build


> astra-coder-dashboard@0.1.0 build
> node scripts/clean-build.mjs

   ? Next.js 15.5.28

   Creating an optimized production build ...
 ? Compiled successfully in 4.8s
   Linting and checking validity of types ...
   Collecting page data ...
   Generating static pages (0/7) ...
   Generating static pages (1/7) 
   Generating static pages (3/7) 
   Generating static pages (5/7) 
 ? Generating static pages (7/7)
   Finalizing page optimization ...
   Collecting build traces ...

Route (app)                                 Size  First Load JS
+ ? /                                    5.05 kB         108 kB
+ ? /_not-found                            995 B         104 kB
+ ƒ /api/auth/login                        133 B         103 kB
+ ƒ /api/auth/logout                       133 B         103 kB
+ ƒ /api/auth/session                      133 B         103 kB
+ ƒ /api/proxy/[...path]                   133 B         103 kB
+ First Load JS shared by all             103 kB
  + chunks/255-b1e2483a7e02feee.js       46.6 kB
  + chunks/4bd1b696-c023c6e3521b1417.js  54.2 kB
  + other shared chunks (total)          1.97 kB


?  (Static)   prerendered as static content
ƒ  (Dynamic)  server-rendered on demand

PASS: all five manifests validated; 11 material entries verified; zero prior values reused


### tests


> astra-coder-dashboard@0.1.0 test
> vitest run


 RUN  v4.1.12 C:/Users/User/Desktop/ASTRA CODER/dashboard


 Test Files  3 passed (3)
      Tests  7 passed (7)
   Start at  20:37:31
   Duration  1.88s (transform 263ms, setup 810ms, import 329ms, tests 87ms, environment 3.07s)



### lint


> astra-coder-dashboard@0.1.0 lint
> next lint

npm.cmd : `next lint` is deprecated and will be removed in Next.js 16.
At line:2 char:65
+ ... -tests.log; npm.cmd --prefix dashboard run lint *> reports/r01-step2- ...
+                 ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : NotSpecified: (`next lint` is ... in Next.js 16.:String) [], RemoteException
    + FullyQualifiedErrorId : NativeCommandError
 
For new projects, use create-next-app to choose your preferred linter.
For existing projects, migrate to the ESLint CLI:
npx @next/codemod@canary next-lint-to-eslint-cli .

? No ESLint warnings or errors


### http

PASS root HTTP 200
PASS private denial /.next/prerender-manifest.json 404
PASS private denial /.next/server/server-reference-manifest.json 404
PASS private denial /.env 404
PASS private denial /cache/.previewinfo 404


### docker

Client:
 Version:    29.8.2
 Context:    desktop-linux
 Debug Mode: false
 Plugins:
  agent: Docker AI Agent Runner (Docker Inc.)
    Version:  v1.153.0
    Path:     C:\Users\User\.docker\cli-plugins\docker-agent.exe
  ai: Docker AI Agent - Ask Gordon (Docker Inc.)
    Version:  v1.31.0
    Path:     C:\Users\User\.docker\cli-plugins\docker-ai.exe
  buildx: Docker Buildx (Docker Inc.)
    Version:  v0.38.1
    Path:     C:\Users\User\.docker\cli-plugins\docker-buildx.exe
  compose: Docker Compose (Docker Inc.)
    Version:  v5.6.0
    Path:     C:\Users\User\.docker\cli-plugins\docker-compose.exe
  debug: Get a shell into any image or container (Docker Inc.)
    Version:  0.0.47
    Path:     C:\Users\User\.docker\cli-plugins\docker-debug.exe
  desktop: Docker Desktop commands (Docker Inc.)
    Version:  4.99.0
    Path:     C:\Users\User\.docker\cli-plugins\docker-desktop.exe
  dhi: CLI for managing Docker Hardened Images (Docker Inc.)
    Version:  v0.0.7
    Path:     C:\Users\User\.docker\cli-plugins\docker-dhi.exe
  extension: Manages Docker extensions (Docker Inc.)
    Version:  v0.2.31
    Path:     C:\Users\User\.docker\cli-plugins\docker-extension.exe
  init: Creates Docker-related starter files for your project (Docker Inc.)
    Version:  v1.4.1
    Path:     C:\Users\User\.docker\cli-plugins\docker-init.exe
  mcp: Docker MCP Plugin (Docker Inc.)
    Version:  v0.44.3
    Path:     C:\Users\User\.docker\cli-plugins\docker-mcp.exe
  model: Docker Model Runner (Docker Inc.)
    Version:  v1.2.6
    Path:     C:\Users\User\.docker\cli-plugins\docker-model.exe
  offload: Docker Offload (Docker Inc.)
    Version:  v0.6.73
    Path:     C:\Users\User\.docker\cli-plugins\docker-offload.exe
  pass: Docker Pass Secrets Manager Plugin (beta) (Docker Inc.)
    Version:  v0.2.5
    Path:     C:\Users\User\.docker\cli-plugins\docker-pass.exe
  sandbox: "docker sandbox" is deprecated, use Docker Sandboxes instead (Docker Inc.)
    Version:  v0.13.0
    Path:     C:\Users\User\.docker\cli-plugins\docker-sandbox.exe
  scout: Docker Scout (Docker Inc.)
    Version:  v1.28.0
    Path:     C:\Users\User\.docker\cli-plugins\docker-scout.exe

Server:
 Containers: 0
  Running: 0
  Paused: 0
  Stopped: 0
 Images: 0
 Server Version: 29.8.2
 Storage Driver: overlayfs
  driver-type: io.containerd.snapshotter.v1
 Logging Driver: local
 Cgroup Driver: cgroupfs
 Cgroup Version: 2
 Plugins:
  Volume: local
  Network: bridge host ipvlan macvlan null overlay
  Log: awslogs fluentd gcplogs gelf journald json-file local splunk syslog
 CDI spec directories:
  /etc/cdi
  /var/run/cdi
 Discovered Devices:
  cdi: docker.com/gpu=webgpu
 Swarm: inactive
 Runtimes: io.containerd.runc.v2 nvidia runc
 Default Runtime: runc
 Init Binary: docker-init
 containerd version: ee2735368117d2eb259779949d5e75cdafec9761
 runc version: v1.5.1-0-g8f2685a4
 init version: de40ad0
 Security Options:
  seccomp
   Profile: builtin
  cgroupns
 Kernel Version: 6.18.58.1-microsoft-standard-WSL2
 Operating System: Docker Desktop
 OSType: linux
 Architecture: x86_64
 CPUs: 6
 Total Memory: 7.713GiB
 Name: docker-desktop
 ID: 1134c2e2-9427-4873-81cf-d6abb9e87b2e
 Docker Root Dir: /var/lib/docker
 Debug Mode: false
 HTTP Proxy: http.docker.internal:3128
 HTTPS Proxy: http.docker.internal:3128
 No Proxy: hubproxy.docker.internal
 Labels:
  com.docker.desktop.address=npipe://\\.\pipe\docker_cli
 Experimental: false
 Insecure Registries:
  hubproxy.docker.internal:5555
  127.0.0.0/8
  ::1/128
 Live Restore Enabled: false
 Firewall Backend: iptables



### container

docker : #0 building with "desktop-linux" instance using docker driver
At line:2 char:1
+ docker build -t astra-r01-step2 dashboard *> reports/r01-step2-contai ...
+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : NotSpecified: (#0 building wit...g docker driver:String) [], RemoteException
    + FullyQualifiedErrorId : NativeCommandError
 

#1 [internal] load build definition from Dockerfile
#1 transferring dockerfile: 731B 0.0s done
#1 DONE 0.1s

#2 [internal] load metadata for 
docker.io/library/node:24.22.2-bookworm-slim@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9
#2 ...

#3 [auth] library/node:pull token for registry-1.docker.io
#3 DONE 0.0s

#2 [internal] load metadata for 
docker.io/library/node:24.22.2-bookworm-slim@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9
#2 DONE 2.8s

#4 [internal] load .dockerignore
#4 transferring context: 271B done
#4 DONE 0.0s

#5 [internal] load build context
#5 transferring context: 376.16kB 0.1s done
#5 DONE 0.2s

#6 [dependencies 1/4] FROM 
docker.io/library/node:24.22.2-bookworm-slim@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9
#6 resolve 
docker.io/library/node:24.22.2-bookworm-slim@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9 
0.0s done
#6 sha256:f3db01672604e7946d0e84f5d03bcff2478a5aaff2852a87241a2a3fd9ddd13f 0B / 449B 0.2s
#6 sha256:f3db01672604e7946d0e84f5d03bcff2478a5aaff2852a87241a2a3fd9ddd13f 449B / 449B 0.3s done
#6 sha256:ed61b9f2bb56ed1684866e971964fa114c1fcab4b4c671795f9eb91183282bb8 0B / 1.71MB 0.2s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 0B / 51.08MB 0.2s
#6 sha256:67dd44e03538482c8d0ffbd8e50ba292c566a215d908905b94069c2cc0583590 0B / 3.31kB 0.2s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 0B / 28.25MB 0.3s
#6 sha256:ed61b9f2bb56ed1684866e971964fa114c1fcab4b4c671795f9eb91183282bb8 1.71MB / 1.71MB 0.7s done
#6 sha256:67dd44e03538482c8d0ffbd8e50ba292c566a215d908905b94069c2cc0583590 3.31kB / 3.31kB 0.8s done
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 2.10MB / 28.25MB 1.1s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 3.15MB / 51.08MB 1.4s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 4.19MB / 28.25MB 2.0s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 6.29MB / 51.08MB 2.4s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 6.29MB / 28.25MB 2.9s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 9.44MB / 51.08MB 3.8s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 8.39MB / 28.25MB 3.6s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 10.49MB / 28.25MB 4.4s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 12.58MB / 51.08MB 5.1s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 12.58MB / 28.25MB 5.3s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 15.73MB / 51.08MB 6.3s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 14.68MB / 28.25MB 6.2s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 16.78MB / 28.25MB 7.1s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 18.87MB / 51.08MB 7.8s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 18.87MB / 28.25MB 7.7s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 20.97MB / 28.25MB 8.4s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 22.02MB / 51.08MB 9.2s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 23.07MB / 28.25MB 9.3s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 25.17MB / 51.08MB 10.4s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 25.17MB / 28.25MB 10.2s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 27.26MB / 28.25MB 11.3s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 28.31MB / 51.08MB 11.6s
#6 sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 28.25MB / 28.25MB 11.6s done
#6 extracting sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 31.46MB / 51.08MB 12.3s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 34.60MB / 51.08MB 13.1s
#6 extracting sha256:dd051e1b8c92ff101fa3071ab97ea4924885942f15644e01c3dc095764e863e3 1.2s done
#6 extracting sha256:67dd44e03538482c8d0ffbd8e50ba292c566a215d908905b94069c2cc0583590 0.0s done
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 37.75MB / 51.08MB 13.7s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 40.89MB / 51.08MB 14.3s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 44.04MB / 51.08MB 15.0s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 48.23MB / 51.08MB 15.8s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 51.08MB / 51.08MB 16.4s
#6 sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 51.08MB / 51.08MB 16.5s done
#6 extracting sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38
#6 extracting sha256:0485e61ce4657409e991d0f4164383df7d64c2b6b074b45324c8dae73935ba38 1.5s done
#6 DONE 18.2s

#6 [dependencies 1/4] FROM 
docker.io/library/node:24.22.2-bookworm-slim@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9
#6 extracting sha256:ed61b9f2bb56ed1684866e971964fa114c1fcab4b4c671795f9eb91183282bb8 0.1s done
#6 extracting sha256:f3db01672604e7946d0e84f5d03bcff2478a5aaff2852a87241a2a3fd9ddd13f 0.0s done
#6 DONE 18.3s

#7 [dependencies 2/4] WORKDIR /app
#7 DONE 1.1s

#8 [dependencies 3/4] COPY package.json package-lock.json ./
#8 DONE 0.0s

#9 [dependencies 4/4] RUN npm ci --fetch-retries=5 --fetch-timeout=120000
#9 2.106 npm warn deprecated whatwg-encoding@3.1.1: Use @exodus/bytes instead for a more spec-conformant and faster 
implementation
#9 2.791 npm warn deprecated rimraf@3.0.2: Rimraf versions prior to v4 are no longer supported
#9 4.280 npm warn deprecated inflight@1.0.6: This module is not supported, and leaks memory. Do not use it. Check out 
lru-cache if you want a good and tested way to coalesce async requests by a key value, which is much more 
comprehensive and powerful.
#9 8.406 npm warn deprecated @humanwhocodes/object-schema@2.0.3: Use @eslint/object-schema instead
#9 8.522 npm warn deprecated @humanwhocodes/config-array@0.13.0: Use @eslint/config-array instead
#9 9.533 npm warn deprecated eslint@8.57.1: This version is no longer supported. Please see 
https://eslint.org/version-support for other options.
#9 11.06 npm warn deprecated glob@7.2.3: Old versions of glob are not supported, and contain widely publicized 
security vulnerabilities, which have been fixed in the current version. Please update. Support for old versions may be 
purchased (at exorbitant rates) by contacting i@izs.me
#9 32.12 
#9 32.12 added 494 packages, and audited 495 packages in 32s
#9 32.12 
#9 32.12 167 packages are looking for funding
#9 32.12   run `npm fund` for details
#9 32.17 
#9 32.17 9 vulnerabilities (1 low, 6 moderate, 1 high, 1 critical)
#9 32.17 
#9 32.17 To address issues that do not require attention, run:
#9 32.17   npm audit fix
#9 32.17 
#9 32.17 To address all issues (including breaking changes), run:
#9 32.17   npm audit fix --force
#9 32.17 
#9 32.17 Run `npm audit` for details.
#9 32.17 npm warn install-scripts 2 packages have install scripts not yet covered by allowScripts:
#9 32.17 npm warn install-scripts   esbuild@0.25.12 (postinstall: node install.js)
#9 32.17 npm warn install-scripts   unrs-resolver@1.12.2 (postinstall: node postinstall.js)
#9 32.17 npm warn install-scripts
#9 32.17 npm warn install-scripts Run `npm install-scripts ls` to review, or `npm install-scripts approve <pkg>` to 
allow.
#9 32.17 npm notice
#9 32.17 npm notice New major version of npm available! 11.19.1 -> 12.2.3
#9 32.17 npm notice Changelog: https://github.com/npm/cli/releases/tag/v12.2.3
#9 32.17 npm notice To update run: npm install -g npm@12.2.3
#9 32.17 npm notice
#9 DONE 48.5s

#10 [runtime 3/5] COPY --from=dependencies --chown=node:node /app/node_modules ./node_modules
#10 DONE 22.7s

#11 [runtime 4/5] COPY --chown=node:node . .
#11 DONE 0.3s

#12 [runtime 5/5] RUN chown -R node:node /app
#12 DONE 60.4s

#13 exporting to image
#13 exporting layers
#13 exporting layers 20.6s done
#13 exporting manifest sha256:3b2b2d060df62753f1cce9363084c606468578274c3e75be49ecb5a80423cae8 0.0s done
#13 exporting config sha256:398a27c054069eb21e9eb27925c91514231ee56174f083cccaabc1c737a8b9fb 0.0s done
#13 exporting attestation manifest sha256:195d52f45fc9350797d8d1cf3795bbfbe6399b2d221643079d16bad8d68aeb35 0.0s done
#13 exporting manifest list sha256:8890fff02425de6c7a6e8d00bd58c7ed46fa147666108910365d08acfa2bd6af 0.0s done
#13 naming to docker.io/library/astra-r01-step2:latest
#13 naming to docker.io/library/astra-r01-step2:latest done
#13 unpacking to docker.io/library/astra-r01-step2:latest
#13 unpacking to docker.io/library/astra-r01-step2:latest 22.5s done
#13 DONE 43.2s

View build details: docker-desktop://dashboard/build/desktop-linux/desktop-linux/l6fsjsv3gsvtbycg4catjbp5l


### container-run

PASS non-root app writable


### container-start

   ? Next.js 15.5.28

   Creating an optimized production build ...
 ? Compiled successfully in 8.5s
   Linting and checking validity of types ...
   Collecting page data ...
   Generating static pages (0/7) ...
   Generating static pages (1/7) 
   Generating static pages (3/7) 
   Generating static pages (5/7) 
 ? Generating static pages (7/7)
   Finalizing page optimization ...
   Collecting build traces ...

Route (app)                                 Size  First Load JS
+ ? /                                    5.05 kB         108 kB
+ ? /_not-found                            991 B         104 kB
+ ƒ /api/auth/login                        133 B         103 kB
+ ƒ /api/auth/logout                       133 B         103 kB
+ ƒ /api/auth/session                      133 B         103 kB
+ ƒ /api/proxy/[...path]                   133 B         103 kB
+ First Load JS shared by all             103 kB
  + chunks/255-b1e2483a7e02feee.js       46.6 kB
  + chunks/4bd1b696-c023c6e3521b1417.js  54.2 kB
  + other shared chunks (total)           1.9 kB


?  (Static)   prerendered as static content
ƒ  (Dynamic)  server-rendered on demand

docker : file:///app/scripts/build-guards.mjs:8
At line:2 char:1
+ docker logs astra-r01-step2-check *> reports/r01-step2-container-star ...
+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : NotSpecified: (file:///app/scripts/build-guards.mjs:8:String) [], RemoteException
    + FullyQualifiedErrorId : NativeCommandError
 
  catch (error) { if (!required && error.code === 'ENOENT') continue; throw new Error(`Missing or invalid manifest: 
${name}`); }
                                                                            ^

Error: Missing or invalid manifest: cache/.previewinfo
    at material (file:///app/scripts/build-guards.mjs:8:77)
    at async file:///app/scripts/clean-build.mjs:11:15

Node.js v24.22.2

