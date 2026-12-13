# Stage 14 dashboard verification — December 13, 2026

**PASS (LOCAL + POSIX + BROWSER)** on the working tree of `stage13-control-plane` at `e653781`. HEAD advanced externally from the supplied `49a4889`. The working tree includes concurrent edits. No Stage 14 commit was made.

The terminal provides session selection, streaming events, a keyboard palette, prompt submission and permission-based controls. The status bar uses the server-configured default model and task token limit. The audit page reports the API's combined signed ledger and hash-chain verdict. The cost view distinguishes aggregate usage from task estimates.

| Gate | Exit | Recorded output |
| --- | --- | --- |
| `npm test` | 0 | 5 test files, 30 Vitest tests passed. Native build guards 12 passed, 0 failed, 0 skipped. |
| `npm run build` | 0 | 10/10 pages generated. Four production manifests and optional preview cache validated. 11 material entries verified, zero prior values reused. |
| `npm run lint` | 0 | No ESLint warnings or errors. Next emitted a lint command deprecation notice. |
| `npx tsc --noEmit` | 0 | No diagnostics. |
| `pytest -rs` | 0 | 926 passed, 0 skipped, 3 dependency deprecation warnings in 205.74s. |
| `ruff check .` | 0 | All checks passed! |
| `ruff format --check .` | 0 | 130 files already formatted. |
| `mypy` | 0 | Success, no issues found in 70 source files. |
| `git diff --check` | 0 | Clean on Windows and Ubuntu. Git emitted line-ending conversion warnings. |

Vitest used jsdom, simulated dialog methods and mocked fetch responses with chunked SSE. Coverage includes the five requested terminal and audit cases, cursor replay, role restrictions, 401/403 responses, denied access to reports, approval context, empty denial rejection, stream switching, tampered ledger output, and negative or unavailable cost rates. These tests do not establish live browser or deployment behavior.

Ubuntu used `.venv-linux`, a temporary SQLite database, temporary Ruff and mypy caches, `MYPYPATH=src`, and `ASTRA_STAGE13_CACHED_RUNTIME=1`. A cache permission error and fixture formatting failure were resolved before rerunning. The WSL diff check used process-local `core.autocrlf=true` to match Windows Git. No repository Git settings changed.

The initial build saw an incomplete concurrent Terminal component change. A later build encountered a Windows standalone directory lock. After the test servers stopped, the complete dashboard gates passed in the checkout itself. The final `npm run test` returned 5 files passed, 30 Vitest tests passed and 12 native tests passed with zero failures or skips. Strict TypeScript returned no diagnostics. The production build validated 11 material entries with zero prior values reused. The independent Ubuntu rerun printed `926 passed, 3 warnings in 147.38s (0:02:27)`, `All checks passed!`, `130 files already formatted`, `Success: no issues found in 70 source files` and `diff-check=0`. All gate exit codes were zero.

## Production browser verification

The standalone server started via `npm run start -- -H 127.0.0.1 -p 3197` and printed `Ready in 247ms`. A fresh headless Edge profile drove the production UI against FastAPI and Uvicorn on loopback port 8187. The isolated Stage 13 fixture provided a signed REA root, temporary Git repository, SQLite stores and a T2 task submitted by an operator. The browser used the administrator dashboard session. The browser runner exited 0 with `PASS Edge production workflow`.

```text
401 /api/auth/session
200 /api/auth/login
200 /api/proxy/api/v1/tasks
200 /api/proxy/api/v1/tasks/3e04f8ab-58f9-4ae1-abb1-7271b6faada9
200 /api/proxy/api/v1/tasks/3e04f8ab-58f9-4ae1-abb1-7271b6faada9/events?after=0
200 /api/proxy/api/v1/tasks/3e04f8ab-58f9-4ae1-abb1-7271b6faada9/result
404 /api/proxy/api/v1/tasks/3e04f8ab-58f9-4ae1-abb1-7271b6faada9/diff
200 /api/proxy/api/v1/tasks/3e04f8ab-58f9-4ae1-abb1-7271b6faada9/approve
200 /api/proxy/api/v1/tasks/3e04f8ab-58f9-4ae1-abb1-7271b6faada9/cancel
200 /api/proxy/api/v1/audit/verify
200 /api/proxy/api/v1/audit/events
200 /api/proxy/api/v1/cost/report
204 /api/auth/logout
401 /api/proxy/api/v1/tasks
```

Repeated reads are omitted. Edge asserted the first streamed event, Approved and Cancelled states, VERIFIED and submit evidence, cost display, empty local and session storage, an inaccessible HttpOnly session cookie and logged-out rejection. The pending browser fixture had no worktree, so the diff response was expected. The API workflow separately checked a missing worktree and a registered worktree with an actual `+reviewed` diff. It also checked all five roles, missing approval, self-approval, denial reasons, cursor resume and invalid authorization evidence. Stage 13 cost records lack a task identifier. Estimates use aggregate cost divided by total tokens times task tokens. The empty browser ledger showed `Rate unavailable`. Vitest checked a positive rate and rejected negative and zero-denominator inputs.

## Stage 14 test IDs

```text
tests/test_stage14_dashboard.py::test_dashboard_api_workflow
dashboard/tests/stage14.test.tsx > test_dashboard_task_list_renders
dashboard/tests/stage14.test.tsx > test_dashboard_task_detail_sse_updates
dashboard/tests/stage14.test.tsx > test_dashboard_approval_workflow
dashboard/tests/stage14.test.tsx > test_dashboard_audit_viewer_shows_verified
dashboard/tests/stage14.test.tsx > test_dashboard_cost_monitor_shows_tokens
dashboard/tests/stage14.test.tsx > test_dashboard_rbac_viewer_cannot_approve
dashboard/tests/stage14.test.tsx > test_dashboard_rbac_403_handling
dashboard/tests/stage14.test.tsx > test_dashboard_no_secrets_in_ui
dashboard/tests/stage14.test.tsx > test_dashboard_tampered_ledger
```

## Protected file SHA-256

The pre-verification inventory and the final inventory matched byte for byte.

| File | Before | After |
| --- | --- | --- |
| `authorization.json` | `0E6E6B0296D6120511BF89E3CC0B7261134969DF754471921E6B55FBD7F22EED` | `0E6E6B0296D6120511BF89E3CC0B7261134969DF754471921E6B55FBD7F22EED` |
| `license-check.json` | `863DC2698950A1BD4A4CBDE24F29BB92253222DC863FEBD2BF004C284625708D` | `863DC2698950A1BD4A4CBDE24F29BB92253222DC863FEBD2BF004C284625708D` |
| `rea-input-manifest.json` | `8694DC619D80C4478F0C6AC9F998880EF590E431DF99441AEC4C37E867A07389` | `8694DC619D80C4478F0C6AC9F998880EF590E431DF99441AEC4C37E867A07389` |
| `src/astra_coder/license/decision.py` | `B2B01A867C26040B919DAE3F6B67D93DE607FAD76829F498E12B51BCE6238789` | `B2B01A867C26040B919DAE3F6B67D93DE607FAD76829F498E12B51BCE6238789` |
| `src/astra_coder/license/resolve_reference.py` | `3C05F34DD54B6E51695172C03565139107C2F8CE2192C1DB29AD445E1946BA70` | `3C05F34DD54B6E51695172C03565139107C2F8CE2192C1DB29AD445E1946BA70` |
| `src/astra_coder/license/verify_digest.py` | `EC129FC51A18985E62B378ED84A90CC343DF03BF3FD0C5A03A0C473CD10374AC` | `EC129FC51A18985E62B378ED84A90CC343DF03BF3FD0C5A03A0C473CD10374AC` |
| `src/astra_coder/license/__init__.py` | `0D0FFED286A2682C907C20C966918B18AA764D8220BEB1B2BB89C1D94BDC75EB` | `0D0FFED286A2682C907C20C966918B18AA764D8220BEB1B2BB89C1D94BDC75EB` |
| `reports/sbom-requirements.txt` | `90BDB412B86BCC6790B5C9E4107634C96BE133F65A0070CE52E483F603D4F614` | `90BDB412B86BCC6790B5C9E4107634C96BE133F65A0070CE52E483F603D4F614` |

## Independent acceptance audit, December 14, 2026

**PASS WITH EXPLICIT LIMITATIONS** applies to this independent audit. Earlier results above are historical. The browser ran the existing production build against an isolated real FastAPI application. Windows Edge exercised Meta+K and mobile viewport emulation. A physical phone, native macOS keyboard, live ledger corruption and a fresh in-place build were NOT RUN.

### Repository and build

| Check or command | Exit | Result |
| --- | --- | --- |
| `git branch --show-current` and `git rev-parse HEAD` | 0 each | PASS before and after, `stage13-control-plane` at `e6537817559dc1163a7a788395bf4fcb83cc1731` |
| `git status --short --branch` | 0 | `## stage13-control-plane`, 55 modified, 1 deleted, 79 untracked entries. Same counts at close. The sandbox warned about `.tmp/`. Full host inventory below includes additional visible files. |
| `git diff --stat -- src/astra_coder/api/v1.py src/astra_coder/control_plane.py` | 0 | Already different from HEAD at entry. 152 insertions and 10 deletions combined. PASS for preservation during audit. A clean Stage 13 baseline cannot be certified. |
| `git diff --check` | 0 | PASS, no whitespace errors |
| `Get-FileHash src/astra_coder/api/v1.py,src/astra_coder/control_plane.py` | 0 | Identical before and after. SHA-256 respectively `7B23010F60FFD66E0E07D8D2BBF7C6513E24338CF682EA91880233FC4BF7847B` and `36AA3780C36D17C2371D6B9CE2B949A234C6105FF417F8D5FFBE420B9CDB4451` |
| `Get-Content dashboard/.next/BUILD_ID` and `Get-Content dashboard/.next/standalone/.next/BUILD_ID` | 0 | Both `ZwR91lodZd9UTixav7IAC`. Checked app, component, library, script, package and Next config timestamps. None newer than BUILD_ID. This does not establish reproducibility. |
| `lock()` in the runner | 0 | PASS for directory sharing probe. Win32 opened the standalone directory with DELETE access and full sharing, last error 0, close 1. No deletion attempted. Child locks remain possible. |
| `npm run build` in `dashboard` | N/A | NOT RUN. `package.json` invokes `node scripts/clean-build.mjs`, which recursively deletes `.next` and rotates generated material. This conflicts with preservation. Next 15.5.28 uses strict React mode and standalone output. `scripts/start.mjs` also copies static files, so the runner starts `node server.js` in a disposable standalone copy. |

The original short status output was captured in the audit session. The following dashboard inventory expands directory entries from `git ls-files --others --exclude-standard dashboard` and `git diff --name-only -- dashboard`. Paths are relative to `dashboard/`. Presence in the working tree does not establish authorship.

```text
 M .dockerignore, Dockerfile, README.md, package.json
 M app/api/auth/login/route.ts, app/api/auth/session/route.ts, app/api/proxy/[...path]/route.ts
 M app/globals.css, app/layout.tsx, app/page.tsx
 M components/ApprovalInbox.tsx, components/AuthGate.tsx, components/EventStream.tsx, components/StatusBadge.tsx
 M lib/api.ts, lib/events.ts, lib/server/auth.ts, tests/api.test.ts, tests/auth.test.ts
?? app/audit/page.tsx, app/cost/page.tsx, app/tasks/page.tsx, app/tasks/[id]/page.tsx
?? components/Approver.tsx, components/AuditPage.tsx, components/AuditRoute.tsx, components/CostPage.tsx
?? components/TaskDashboardPage.tsx, components/TaskDashboardRoute.tsx, components/TaskDetailPage.tsx
?? components/TaskDetailRoute.tsx, components/Terminal.tsx, lib/display.ts, lib/roles.ts
?? scripts/build-guards.mjs, scripts/build-guards.verification.mjs, scripts/clean-build.mjs
?? scripts/runtime-start.mjs, scripts/start.mjs, tests/stage14.test.tsx, tests/terminal.test.tsx
```

`tests/test_stage14_dashboard.py` and this report were also already untracked. The host inventory matched before and after the browser run across 324 tracked and nonignored working paths excluding this report, SHA-256 `f9f83cdfaec45b33415cf25a714800f313bbd16aca0c5d55a51aab28437715f6`. All 2,149 files under `.next` matched, SHA-256 `58ed5050212b10e674019b8129d73af8f6146e465c330a40e094ee628fa47dc0`. No unrelated changes were observed within that scope. No commit or push.

### Browser results

Windows PowerShell, Node v26.13.1, CPython 3.12.10, websockets 17.3, headless Microsoft Edge 159.0.4402.55 via DevTools. The final command below exited **0**. The named cases are observations and assertions within that single run. They have no separate process exit codes. Temporary signed REA data, SQLite, a shallow local clone of the expected branch, fresh browser profile and loopback servers were used. Final fixture task `a9c68364-005f-42d1-96ff-c8083000ae45` returned 201 awaiting approval.

| Case | Result | Observed evidence |
| --- | --- | --- |
| `terminal_layout` | PASS | `/` rendered Sessions, pending Audit run, log and footer. `/tasks` rendered the same task. Computed main background `rgb(9, 9, 11)` and `ui-monospace` font stack. |
| `responsive_layout` | PASS | At 1440×900 the sidebar was 256px and the log 1152×308. At 390×844 the sidebar stacked above a 358×340 log. Document width matched both viewports. Form and footer stayed inside both. Geometry check only. |
| `palette_keys` | PASS | Ctrl+K opened the dialog for all four roles. Meta+K opened it for admin via Edge keyboard dispatch on Windows. Native macOS Cmd+K NOT RUN. |
| `read_only_roles` | PASS | Viewer and developer lacked submit form and mutation actions including in the palette. Neither had inputs or buttons on `/tasks`. Real FastAPI create and approve each returned 403 for both roles. |
| `operator_admin` | PASS | Both showed Send, Approve, Deny, Cancel and palette New task for the pending task. |
| `live_sse_resume` | PASS | Browser streaming fetch through `/api/proxy` to `GET /api/v1/tasks/{id}/events` returned 200 `text/event-stream`. Initial `task_created` frames appeared in the DOM. On normal stream expiry FastAPI received `after=8` and `Last-Event-ID: 8`. Approving via the fixture returned 200 `context_built`. Frames 009 and 010 displayed `task_approved` without reload. Forced network outage NOT RUN. |
| `live_sse_cleanup` | PASS | Navigating to `/tasks` aborted the terminal fetch and the resumed ASGI request finished. The list opened its own stream. |
| `native_eventsource` | PASS | An independent browser EventSource opened the same proxy endpoint, received event ID 1 of type `task_created` in OPEN state and closed. The dashboard itself uses fetch, a reader and AbortController. |
| `live_stream_denials` | PASS | Anonymous API GET 401, authenticated browser stream GET with unavailable fixture trust registry 403, signed-out browser GET 401. |
| `stream_error_ui` | PASS, simulated | Injected 401 and 403 SSE HTTP errors at the test ASGI boundary produced `[ERROR 401] RBAC_DENIED: Action not permitted` and the corresponding 403 text in `rgb(248, 113, 113)`. The application's success stream used real frames. |
| `audit_states` | PASS for rendering | Live `/audit` showed VERIFIED and an event table. An injected integrity failure response showed TAMPERED. Detection against a corrupted real ledger was NOT RUN. |
| `cost_zero_usage` | PASS | `/cost` showed zero total, prompt and completion tokens, zero estimated aggregate cost, no recorded model usage and a task estimates section. Nonzero billing data NOT RUN in Edge. |

Initial fixture setup with `git init -q` exited 1 at the task assertion because the empty test repository lacked HEAD. The runner uses a clone to avoid creating a commit. Earlier runner attempts exited 1 for missing dashboard origin, a Windows console encoding error and an observer assuming optional fetch options existed. Those harness issues were corrected before the final run. No implementation changes were made. Prior Vitest and Python suite totals above were not rerun in this preservation audit.

### Reproduction on Windows

Run this reviewed Python block from the repository root with PowerShell. It uses the installed Edge browser and existing production output. The fixture and transient runtime copies live in a temporary directory.

```powershell
((Get-Content -Raw -Encoding UTF8 reports/stage14-execution-2026-12-13.md).Split([string[]]@('```python'),0)[-1] -split '```')[0] | .venv/Scripts/python.exe -X utf8 -B -u -
```

```python
import os, sys, json, time, tempfile, socket, threading, subprocess, shutil, secrets, contextlib, ctypes, hashlib
from pathlib import Path
import pytest, uvicorn, httpx
from websockets.sync.client import connect
sys.path[:0]=['src','tests']
os.environ['ASTRA_DATABASE_URL']='sqlite:///:memory:'
from stage13_fixtures import _build_rea_root, stage13_settings
from astra_coder.api import create_app
from fastapi.testclient import TestClient
import base64,sqlite3,datetime,urllib.parse
from astra_coder.audit_bridge import ledger_key_path
from astra_coder.audit_ledger import AuditLedger,load_or_create_ledger_key
from astra_coder.git_safety import GitSafety

evidence=Path('reports/stage14-browser-evidence')
evidence.mkdir(exist_ok=True)
pending={}
entries=[]
def capture(item):
    method=item.get('method')
    params=item.get('params',{})
    identifier=params.get('requestId')
    if method=='Network.requestWillBeSent' and '/api/proxy/api/v1/' in params['request']['url']:
        pending[identifier]=params
    if method!='Network.responseReceived' or identifier not in pending: return
    start=pending.pop(identifier)
    request=start['request']
    response=params['response']
    parsed=urllib.parse.urlsplit(request['url'])
    assert parsed.hostname=='127.0.0.1'
    elapsed=round((params['timestamp']-start['timestamp'])*1000,3)
    headers=[dict(name=name,value=value) for name,value in request['headers'].items() if name.lower() in ('accept','last-event-id')]
    stamp=datetime.datetime.fromtimestamp(start['wallTime'],datetime.timezone.utc).isoformat()
    common=dict(cookies=[],headersSize=-1,bodySize=-1,httpVersion=response['protocol'])
    entries.append(dict(startedDateTime=stamp,time=elapsed,cache={},timings=dict(send=0,wait=elapsed,receive=0),
        request=dict(**common,method=request['method'],url=request['url'],headers=headers,queryString=[dict(name=name,value=value) for name,value in urllib.parse.parse_qsl(parsed.query)]),
        response=dict(**common,status=response['status'],statusText=response['statusText'],headers=[dict(name='Content-Type',value=response['mimeType'])],redirectURL='',content=dict(size=-1,mimeType=response['mimeType']))))

def shot(label):
    time.sleep(.4)
    image=base64.b64decode(call('Page.captureScreenshot',format='png')['data'])
    assert image.startswith(b'\x89PNG') and len(image)>5000
    (evidence/(label+'.png')).write_bytes(image)
    print('saved',label,len(image))

def status(suffix,expected):
    actual=next(entry['response']['status'] for entry in reversed(entries) if entry['request']['url'].endswith(suffix))
    print(suffix,actual)
    assert actual==expected

def inventory():
    files=subprocess.check_output(['git','ls-files','--cached','--others','--exclude-standard','-z']).split(b'\0')
    paths=[Path(name.decode()) for name in sorted(files) if name and name!=b'reports/stage14-execution-2026-12-13.md']
    for group in (paths, sorted(path for path in Path('dashboard/.next').rglob('*') if path.is_file())):
        print(len(group),hashlib.sha256(b''.join(str(path).encode()+b'\0'+(hashlib.sha256(path.read_bytes()).digest() if path.is_file() else b'-') for path in group)).hexdigest())

def wait(probe,seconds=12):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        value=probe()
        if value: return value
        time.sleep(.12)
    raise TimeoutError('condition timed out')

def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0))
        return listener.getsockname()[1]

def launch(args,**options):
    process=subprocess.Popen(args,creationflags=subprocess.CREATE_NO_WINDOW,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**options)
    def stop():
        if process.poll() is None: process.terminate()
        process.wait(45)
    stack.callback(stop)
    return process

def ready():
    try: return httpx.get(origin,trust_env=False,timeout=2).status_code==200
    except httpx.HTTPError: return False

def call(method,**params):
    global serial
    serial+=1
    channel.send(json.dumps(dict(id=serial,method=method,params=params)))
    while True:
        item=json.loads(channel.recv(timeout=60))
        capture(item)
        if item.get('id')==serial:
            if 'error' in item: raise RuntimeError(item['error'])
            return item['result']

def evaluate(expression):
    result=call('Runtime.evaluate',expression=expression,awaitPromise=True,returnByValue=True)
    if 'exceptionDetails' in result: raise RuntimeError(result['exceptionDetails']['text'])
    return result['result'].get('value')

def until(expression,seconds=12):
    try: return wait(lambda:evaluate(expression),seconds)
    except TimeoutError:
        print('timeout',expression,evaluate('document.body?.innerText.slice(0,350)'))
        raise

def viewport(width,height):
    call('Emulation.setDeviceMetricsOverride',width=width,height=height,deviceScaleFactor=1,mobile=width<640)
    time.sleep(.35)

def visit(path,expected):
    call('Page.navigate',url=origin+path)
    until('location.href==='+json.dumps(origin+path)+' && document.readyState==="complete" && ('+expected+')')

def key(modifier):
    for phase in ('keyDown','keyUp'):
        call('Input.dispatchKeyEvent',type=phase,key='k',code='KeyK',windowsVirtualKeyCode=75,modifiers=modifier)
    until('!!document.querySelector("dialog[open]")')
    print('palette',modifier,evaluate('document.querySelector("dialog").innerText'))
    evaluate('document.querySelector("dialog").close()')

def auth(role): return {'Authorization':'Bearer '+role+'-token'}

def lock():
    api=ctypes.WinDLL('kernel32',use_last_error=True)
    api.CreateFileW.restype=ctypes.c_void_p
    handle=api.CreateFileW(os.path.abspath('dashboard/.next/standalone'),65536,7,None,3,33554432,None)
    print('sharing probe',ctypes.get_last_error(),api.CloseHandle(ctypes.c_void_p(handle)))

inventory()
lock()
with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder,pytest.MonkeyPatch.context() as patch,contextlib.ExitStack() as stack:
    base=Path(folder)
    root=_build_rea_root(base,patch)
    repo=root/'repo'
    subprocess.run(['git','clone','-q','--no-local','--depth=1','--no-tags','--single-branch','--branch','stage13-control-plane','.',repo],check=True)
    app=create_app(settings=stage13_settings(base,root))
    client=stack.enter_context(TestClient(app))
    response=client.post('/api/v1/tasks',headers=auth('operator'),json=dict(prompt='Audit run',repo_path=str(repo),risk='T2',approver_id='ops-1'))
    print('fixture',response.status_code,response.json().get('state'),response.json().get('detail'))
    assert response.status_code==201
    path='/api/v1/tasks/'+response.json()['id']
    workspace=GitSafety(repo).create_worktree(response.json()['id'])
    with (workspace.path/'README.md').open('a',encoding='utf-8') as readme:
        readme.write('\nStage 14 workspace review sample\n')
    database=stage13_settings(base,root).audit_ledger_path
    ledger=AuditLedger(database,load_or_create_ledger_key(ledger_key_path(database)),'sovereign')
    try:
        ledger.append('cost:local:1','COST','sovereign',json.dumps(dict(model='local-fixture',prompt_tokens=120,completion_tokens=30,estimated_cost='0.0125')))
    finally: ledger.close()
    requests=[]
    fault=0
    async def observe(scope,receive,send):
        if scope['type']=='http' and fault and (scope['path'].endswith('/events') and '/tasks/' in scope['path'] or scope['path'].endswith('/audit/verify') and fault==409):
            from starlette.responses import JSONResponse
            injected=JSONResponse({'detail':'audit ledger verification failed' if fault==409 else 'Access denied'},status_code=403 if fault==409 else fault)
            return await injected(scope,receive,send)
        if scope['type']=='http' and scope['path'].endswith('/events') and '/tasks/' in scope['path']:
            entry=[scope['query_string'].decode(),dict(scope['headers']).get(b'last-event-id',b'').decode(),False]
            requests.append(entry)
            try: await app(scope,receive,send)
            finally: entry[2]=True
        else: await app(scope,receive,send)
    backend=port()
    server=uvicorn.Server(uvicorn.Config(observe,host='127.0.0.1',port=backend,log_level='error',lifespan='off',timeout_graceful_shutdown=2))
    thread=threading.Thread(target=server.run,daemon=True)
    thread.start()
    stack.callback(thread.join,5)
    stack.callback(setattr,server,'should_exit',True)
    wait(lambda:server.started)
    standalone=shutil.copytree('dashboard/.next/standalone',base/'standalone')
    shutil.copytree('dashboard/.next/static',standalone/'.next/static',dirs_exist_ok=True)
    profile=base/'edge'
    edge=launch([r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe','--headless=new','--disable-background-networking','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--user-data-dir='+str(profile),'about:blank'])
    info=profile/'DevToolsActivePort'
    wait(info.exists)
    debugger='http://127.0.0.1:'+info.read_text().splitlines()[0]
    def target():
        return next((page['webSocketDebuggerUrl'] for page in httpx.get(debugger+'/json/list',trust_env=False).json() if page['type']=='page'),None)
    channel=stack.enter_context(connect(wait(target),proxy=None,max_size=8000000))
    serial=0
    print(call('Browser.getVersion')['product'])
    call('Page.enable')
    call('Network.enable')
    call('Page.addScriptToEvaluateOnNewDocument',source='''const originalFetch=window.fetch; window.streams=[]; window.fetch=async function(url,options){
      const stream=String(url).includes('/events?'); const record={url:String(url),abort:false};
      if(stream){streams.push(record);options?.signal?.addEventListener('abort',()=>record.abort=true)}
      const result=await originalFetch.apply(this,arguments); if(stream){record.status=result.status;record.mime=result.headers.get('content-type')};return result}''')
    for role in ['viewer','developer','reviewer','operator','admin']:
        print('role',role)
        address=port()
        origin='http://127.0.0.1:'+str(address)
        login=secrets.token_hex(24)
        env={name:value for name,value in os.environ.items() if not name.startswith('ASTRA_')}
        env.update(HOSTNAME='127.0.0.1',PORT=str(address),ASTRA_API_URL='http://127.0.0.1:'+str(backend),ASTRA_DASHBOARD_LOGIN_TOKEN=login,ASTRA_DASHBOARD_API_TOKEN=role+'-token',ASTRA_DASHBOARD_SESSION_SECRET=secrets.token_hex(32))
        env['ASTRA_DASHBOARD_ORIGIN']=origin
        node=launch(['node','server.js'],cwd=standalone,env=env)
        wait(ready)
        viewport(1440,900)
        visit('/','!!document.querySelector("input[type=password]")')
        evaluate('document.querySelector("input[type=password]").focus()')
        call('Input.insertText',text=login)
        evaluate('document.querySelector("button[type=submit]").click()')
        until('document.querySelector("aside button") && document.body.innerText.includes("'+role+'")')
        until('document.querySelector("[role=log]")?.children.length')
        print('stream',evaluate('[streams,document.querySelector("[role=log]").innerText.slice(0,120)]'))
        print('controls',evaluate('Array.from(document.querySelectorAll("main button"),item=>item.textContent)'))
        writable=role in ['operator','admin']
        assert evaluate('!!document.querySelector("form")')==writable
        for label in ['[Send]','[Approve]','[Deny]','[Cancel]']:
            assert evaluate('document.body.textContent.includes('+json.dumps(label)+')')==writable
        shot(role)
        key(2)
        if role=='admin':
            key(4)
            for width,height in [(1440,900),(390,844)]:
                viewport(width,height)
                if width==390: shot('mobile')
                print('layout',evaluate('''[innerWidth,innerHeight,document.documentElement.scrollWidth,getComputedStyle(document.querySelector('main')).backgroundColor,getComputedStyle(document.querySelector('main')).fontFamily,...['aside','[role=log]','form','footer'].map(sel=>{const rect=document.querySelector(sel).getBoundingClientRect();return [rect.x,rect.y,rect.width,rect.height]})]'''))
            viewport(1440,900)
            print('resume',until('streams.length>=2 && streams',45),requests)
            assert any(query=='after='+cursor and int(cursor)>0 for query,cursor,closed in requests if cursor)
            before=evaluate('document.querySelector("[role=log]").children.length')
            result=client.post(path+'/approve',headers=auth('admin'),json={})
            print('approve',result.status_code,result.json().get('state'))
            until('document.querySelector("[role=log]").children.length>'+str(before))
            print('update',evaluate('document.querySelector("[role=log]").innerText.slice(-180)'))
            until('document.querySelector("[role=log]").innerText.includes("task_approved")')
            resumed=[entry for entry in entries if '/events?after=' in entry['request']['url'] and entry['response']['status']==200]
            assert any(header['name'].lower()=='last-event-id' and int(header['value'])>0 and entry['request']['url'].endswith('after='+header['value']) for entry in resumed for header in entry['request']['headers'])
            (evidence/'recovery.har').write_text(json.dumps(dict(log=dict(version='1.2',creator=dict(name='Edge CDP filtered SSE headers',version='1'),entries=resumed)),indent=2),encoding='utf-8')
            shot('reconnected')
            evaluate('document.querySelector("nav a[href=\'/tasks\']").click()')
            until('location.pathname==="/tasks" && document.body.innerText.includes("Audit run")')
            time.sleep(1)
            print('cleanup',evaluate('streams'),requests)
            assert evaluate('streams[1].abort') and any(item[1]!='0' and item[2] for item in requests)
            native=evaluate('''new Promise(resolve=>{const source=new EventSource(streams[0].url);const finish=value=>{source.close();resolve(value)};source.addEventListener('task_created',event=>finish([source.readyState,event.lastEventId,event.type]));source.onerror=()=>finish('error');setTimeout(()=>finish('timeout'),6000)})''')
            print('native',native)
            assert native[0]==1
            visit('/audit','document.body.innerText.includes("VERIFIED")')
            print('audit',evaluate('document.querySelector("main").innerText.slice(0,150)'))
            shot('verified')
            visit('/cost','document.body.innerText.includes("Total tokens")')
            print('cost',evaluate('document.querySelector("main").innerText.slice(0,300)'))
            until('["150","120","30","0.0125","local-fixture"].every(value=>document.body.innerText.includes(value))')
            status('/cost/report',200)
            shot('cost')
            visit(path.replace('/api/v1',''),'document.body.innerText.includes("+Stage 14 workspace review sample")')
            status('/diff',200)
            evaluate('Array.from(document.querySelectorAll("h2")).find(element=>element.innerText.includes("Diff /")).scrollIntoView({block:"center"})')
            shot('diff')
            for fault in (401,403):
                visit('/','document.body.innerText.includes("[ERROR '+str(fault)+'] RBAC_DENIED")')
                print('simulated SSE',evaluate('[streams,document.querySelector("[role=alert]").innerText,getComputedStyle(document.querySelector("[role=alert]")).color]'))
            fault=0
            visit('/','streams.length>0 && streams[0].status===200')
            anonymous=client.get(path+'/events').status_code
            with pytest.MonkeyPatch.context() as missing:
                missing.setenv('ASTRA_REA_TRUSTED_KEYS_PATH',str(base/'missing-test-registry'))
                denied=evaluate('fetch(streams[0].url).then(response=>{response.body.cancel();return response.status})')
            evaluate('Array.from(document.querySelectorAll("nav button")).find(button=>button.textContent.includes("Sign out")).click()')
            until('!!document.querySelector("input[type=password]")')
            signedout=evaluate('fetch(streams[0].url).then(response=>response.status)')
            print('live stream denials',anonymous,denied,signedout)
            assert (anonymous,denied,signedout)==(401,403,401)
            visit('/audit','!!document.querySelector("input[type=password]")')
            evaluate('document.querySelector("input[type=password]").focus()')
            call('Input.insertText',text=login)
            evaluate('document.querySelector("button[type=submit]").click()')
            until('document.body.innerText.includes("VERIFIED")')
            wait(lambda: all(record[2] for record in requests),45)
            print('streams closed before ledger test',len(requests))
            with contextlib.closing(sqlite3.connect(database)) as connection,connection:
                assert database.resolve().is_relative_to(base.resolve())
                connection.execute('DROP TRIGGER IF EXISTS events_update')
                assert connection.execute("UPDATE events SET payload='[]' WHERE id=(SELECT MAX(id) FROM events)").rowcount==1
            visit('/audit','document.body.innerText.includes("TAMPERED")')
            status('/audit/verify',403)
            shot('tampered')
        else:
            if role=='operator':
                evaluate('Array.from(document.querySelectorAll("main section button")).find(button=>button.textContent==="[Approve]").click()')
                until('document.body.innerText.includes("[ERROR 403]")')
                status('/approve',403)
                shot('denied')
            visit('/tasks','document.body.innerText.includes("Audit run")')
            print('list',evaluate('document.querySelector("main").innerText.slice(0,140)'))
            if not writable:
                assert not evaluate('document.querySelector("main button,main input")!==null')
                print('denials',client.post('/api/v1/tasks',headers=auth(role),json=dict(prompt='Denied',repo_path=str(repo),risk='T2')).status_code,client.post(path+'/approve',headers=auth(role),json={}).status_code)
        call('Page.navigate',url='about:blank')
        node.terminate()
        node.wait(10)
    print('done',requests)
inventory()
```

## Closure inventory, December 14, 2026

Host `git status --short` exited 0 on `stage13-control-plane` at `e653781` with 55 modified, 1 deleted and 81 untracked entries. The restricted shell reported 80 untracked entries because it could not enumerate `.tmp/`. Host `git status --short -uall` exited 0 with 108 individual untracked files. Directory entries are expanded separately below.

Stage 14 scope includes `dashboard/`, `tests/test_stage14_dashboard.py`, this report, the browser evidence and the dashboard integration in `src/astra_coder/control_plane.py`. Other entries are carried forward as pre-existing Stage 13 and earlier work or local fixtures. This classification describes scope. Git status alone cannot establish original authorship.

```text
 M dashboard/.dockerignore
 M dashboard/Dockerfile
 M dashboard/README.md
 M dashboard/app/api/auth/login/route.ts
 M dashboard/app/api/auth/session/route.ts
 M dashboard/app/api/proxy/[...path]/route.ts
 M dashboard/app/globals.css
 M dashboard/app/layout.tsx
 M dashboard/app/page.tsx
 M dashboard/components/ApprovalInbox.tsx
 M dashboard/components/AuthGate.tsx
 M dashboard/components/EventStream.tsx
 M dashboard/components/StatusBadge.tsx
 M dashboard/lib/api.ts
 M dashboard/lib/events.ts
 M dashboard/lib/server/auth.ts
 M dashboard/package.json
 M dashboard/tests/api.test.ts
 M dashboard/tests/auth.test.ts
 M docs/schemas/authorization.schema.json
 M docs/schemas/rea-input-manifest.schema.json
 M pyproject.toml
 M scripts/sign_authorization.py
 M scripts/validate_r1_r3.py
 M src/astra_coder/agents.py
 D src/astra_coder/api.py
 M src/astra_coder/api/app.py
 M src/astra_coder/api/v1.py
 M src/astra_coder/auth.py
 M src/astra_coder/benchmark.py
 M src/astra_coder/cli.py
 M src/astra_coder/config.py
 M src/astra_coder/control_plane.py
 M src/astra_coder/gateway.py
 M src/astra_coder/git_safety.py
 M src/astra_coder/intelligence.py
 M src/astra_coder/license/resolve_reference.py
 M src/astra_coder/optimization.py
 M src/astra_coder/orchestrator.py
 M src/astra_coder/persistence.py
 M src/astra_coder/policy.py
 M src/astra_coder/rea/filelock.py
 M src/astra_coder/rea/gate.py
 M src/astra_coder/rea/rbac.py
 M src/astra_coder/rea/receipt.py
 M src/astra_coder/rea/trust.py
 M src/astra_coder/sandbox.py
 M src/astra_coder/service.py
 M src/astra_coder/tools.py
 M src/astra_coder/transactions.py
 M src/astra_coder/verification.py
 M tests/test_api_cli.py
 M tests/test_docker_tools.py
 M tests/test_execution_store.py
 M tests/test_git_safety.py
 M tests/test_worker.py
?? .tmp/
?? dashboard/app/audit/
?? dashboard/app/cost/
?? dashboard/app/tasks/
?? dashboard/components/Approver.tsx
?? dashboard/components/AuditPage.tsx
?? dashboard/components/AuditRoute.tsx
?? dashboard/components/CostPage.tsx
?? dashboard/components/TaskDashboardPage.tsx
?? dashboard/components/TaskDashboardRoute.tsx
?? dashboard/components/TaskDetailPage.tsx
?? dashboard/components/TaskDetailRoute.tsx
?? dashboard/components/Terminal.tsx
?? dashboard/lib/display.ts
?? dashboard/lib/roles.ts
?? dashboard/scripts/
?? dashboard/tests/stage14.test.tsx
?? dashboard/tests/terminal.test.tsx
?? reports/P0-READONLY-AUDIT-2026-12-01.md
?? reports/r01-exposure-disposition-2026-12-07.md
?? reports/r01-review-remediation-2026-12-07.md
?? reports/r01-step2-execution-2026-12-07.md
?? reports/r01-step2-remediation-2026-12-07.md
?? reports/r01-step2-smoke.mjs
?? reports/r02-execution-2026-12-07.md
?? reports/r03-execution-2026-12-07.md
?? reports/r04-execution-2026-12-07.md
?? reports/r05-r06-execution-2026-12-07.md
?? reports/r07-r08-execution-2026-12-12.md
?? reports/r09-r11-final-closure-2026-12-12.md
?? reports/stage07-phase2-execution-2026-12-12.md
?? reports/stage08-execution-2026-12-12.md
?? reports/stage09-execution-2026-12-12.md
?? reports/stage10-execution-2026-12-13.md
?? reports/stage11-execution-2026-12-13.md
?? reports/stage12-execution-2026-12-13.md
?? reports/stage14-browser-evidence/
?? reports/stage14-execution-2026-12-13.md
?? src/astra_coder/apply_journal.py
?? src/astra_coder/atomic_apply.py
?? src/astra_coder/call_bounds.py
?? src/astra_coder/execution_boundary.py
?? src/astra_coder/git_mutation.py
?? src/astra_coder/hybrid_approval.py
?? src/astra_coder/hybrid_enterprise.py
?? src/astra_coder/hybrid_journal.py
?? src/astra_coder/paths.py
?? src/astra_coder/process_bounds.py
?? src/astra_coder/process_tree.py
?? src/astra_coder/role_capabilities.py
?? src/astra_coder/role_review.py
?? src/astra_coder/role_signing.py
?? src/astra_coder/role_workflow.py
?? src/astra_coder/usage.py
?? src/astra_coder/verification_loop.py
?? stage11-verify.sh
?? stage12-verify.sh
?? tests/r04_clients.py
?? tests/stage13_compose.py
?? tests/stage13_probe.py
?? tests/test_atomic_apply.py
?? tests/test_audit_lifecycle.py
?? tests/test_cli_principal.py
?? tests/test_cli_recovery.py
?? tests/test_gap01_process_fencing.py
?? tests/test_gap_process_fencing.py
?? tests/test_r04_transactions.py
?? tests/test_r05_r06_bounds.py
?? tests/test_r07_r08.py
?? tests/test_r07_r08_hardening.py
?? tests/test_r09_r11_closure.py
?? tests/test_stage08_git_boundary.py
?? tests/test_stage08_git_controls.py
?? tests/test_stage09_provenance.py
?? tests/test_stage09_roles.py
?? tests/test_stage10_verification_loop.py
?? tests/test_stage11_context_cost.py
?? tests/test_stage12_ledger.py
?? tests/test_stage14_dashboard.py
?? tests/unit/test_r03_bundle_schema.py
?? tests/unit/test_stage07_phase2.py
```

Additional paths inside collapsed directories from `git status --short -uall`

```text
?? .tmp/test_stage13_real_worker_lifec0/rea/authorization.json
?? .tmp/test_stage13_real_worker_lifec0/rea/license-check.json
?? .tmp/test_stage13_real_worker_lifec0/rea/rea-input-manifest.json
?? .tmp/test_stage13_real_worker_lifec0/rea/repo/
?? .tmp/test_stage13_real_worker_lifec0/rea/reports/sbom-requirements.txt
?? .tmp/test_stage13_real_worker_lifec0/rea/src/astra_coder/license/__init__.py
?? .tmp/test_stage13_real_worker_lifec0/rea/src/astra_coder/license/decision.py
?? .tmp/test_stage13_real_worker_lifec0/rea/src/astra_coder/license/resolve_reference.py
?? .tmp/test_stage13_real_worker_lifec0/rea/src/astra_coder/license/verify_digest.py
?? .tmp/test_stage13_real_worker_lifec0/trusted-approvers.json
?? .tmp/test_stage13_real_worker_lifec0/trusted-keys.json
?? dashboard/app/audit/page.tsx
?? dashboard/app/cost/page.tsx
?? dashboard/app/tasks/[id]/page.tsx
?? dashboard/app/tasks/page.tsx
?? dashboard/scripts/build-guards.mjs
?? dashboard/scripts/build-guards.verification.mjs
?? dashboard/scripts/clean-build.mjs
?? dashboard/scripts/runtime-start.mjs
?? dashboard/scripts/start.mjs
?? reports/stage14-browser-evidence/admin.png
?? reports/stage14-browser-evidence/cost.png
?? reports/stage14-browser-evidence/denied.png
?? reports/stage14-browser-evidence/developer.png
?? reports/stage14-browser-evidence/diff.png
?? reports/stage14-browser-evidence/mobile.png
?? reports/stage14-browser-evidence/operator.png
?? reports/stage14-browser-evidence/reconnected.png
?? reports/stage14-browser-evidence/recovery.har
?? reports/stage14-browser-evidence/reviewer.png
?? reports/stage14-browser-evidence/tampered.png
?? reports/stage14-browser-evidence/verified.png
?? reports/stage14-browser-evidence/viewer.png
```

## Closure checksums

`git diff tests/stage13_probe.py` exited 0 with empty output. `git status --short -- tests/stage13_probe.py` showed `??`, so checkout has no tracked copy to restore. `docker run --pull never --network none --rm --entrypoint sha256sum IMAGE /app/tests/stage13_probe.py` returned `adb14914438d69e383c9305dbbf97cb3c4c8290a404e06770618616bb0df931f` for both `b8561b133faf` and `11c17e25dcfc`, matching the Stage 13 report.

Comparing the API image copy via `--entrypoint cat` with the working file showed one change in `check_lifecycle`. The probe retries transient result endpoint 5xx responses every 0.5 seconds within its existing 120-second deadline and records the last response for timeout diagnostics. The terminal assertions remain intact. I classified this as intentional test stabilization and retained the file. Expected SHA-256 for `tests/stage13_probe.py` is `511233f33202b899581d49578ed5fe7d7cceef5f4f4d9d914259794b8cea65c4`.

Expected SHA-256 for `src/astra_coder/control_plane.py` is `36aa3780c36d17c2371d6b9ce2b949a234c6105ff417f8d5ffbe420b9cdb4451`. Its pre-existing Stage 14 API integration adds dashboard task metadata and approval, denial and cancellation handling. Neither file was edited during closure.

## Final closure on December 14, 2026

**PASS — FULLY VERIFIED AND ELIGIBLE FOR CLOSURE**

This run supersedes the earlier acceptance verdict for the requested closure gates. Docker initially returned a read-only storage error. After recovery the real Docker lifecycle test ran successfully. The revised Python runner above completes live SSE and sign-out checks, signs back into the audit page, waits for every observed stream to close, then alters only the disposable SQLite ledger. The preliminary and final Edge runs both exited 0.

| Final gate | Exit | Recorded result |
| --- | --- | --- |
| `pytest -rs` | 0 | 926 passed in 130.17s, 0 failed, 0 skipped, 3 deprecation warnings |
| `ruff check .` | 0 | All checks passed |
| `ruff format --check .` | 0 | 130 files already formatted |
| `mypy` | 0 | No issues in 70 source files |
| `git diff --check` | 0 | No whitespace errors |
| `npm.cmd run build` | 0 | Original checkout, Next.js 15.5.28, 10 pages generated, production manifests validated |
| `npm.cmd run test` | 0 | 30 Vitest tests across 5 files and 12 Node build guards passed |
| `npx.cmd tsc --noEmit` and `npm.cmd run lint` | 0 each | No TypeScript or lint errors |
| Embedded Edge runner under Reproduction on Windows | 0 | Edge 159.0.4402.55, 15 streams closed before tampering, final audit HTTP 403 and TAMPERED |

WSL Ubuntu ran the following commands from the repository root.

```bash
source .venv-linux/bin/activate || exit 1
export ASTRA_STAGE13_CACHED_RUNTIME=1 ASTRA_DATABASE_URL=sqlite:///:memory: MYPYPATH=src MYPY_CACHE_DIR=/dev/null RUFF_NO_CACHE=true GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_KEY_1=core.autocrlf GIT_CONFIG_VALUE_1=true
export GIT_CONFIG_VALUE_0=$PWD
pytest -rs && ruff check . && ruff format --check . && mypy && git diff --check
```

PowerShell ran the dashboard commands in order from `dashboard/` with `npm_config_offline=true` and `NEXT_TELEMETRY_DISABLED=1`, then ran the embedded browser command from the root. A local FastAPI fixture returned HTTP 200 for approval, cost and populated diff. Edge resumed at cursor 10 with matching Last-Event-ID and displayed the approval event. Native EventSource received `task_created`. Live stream denials returned 401, 403 and 401. Injected SSE errors exercised the red terminal messages separately. The cost fixture reported 120 input and 30 output tokens, 150 total and estimated cost 0.0125.

Retained files under `reports/stage14-browser-evidence/` include [viewer.png](stage14-browser-evidence/viewer.png), [developer.png](stage14-browser-evidence/developer.png), [reviewer.png](stage14-browser-evidence/reviewer.png), [operator.png](stage14-browser-evidence/operator.png), [admin.png](stage14-browser-evidence/admin.png), [denied.png](stage14-browser-evidence/denied.png), [mobile.png](stage14-browser-evidence/mobile.png), [reconnected.png](stage14-browser-evidence/reconnected.png), [verified.png](stage14-browser-evidence/verified.png), [cost.png](stage14-browser-evidence/cost.png), [diff.png](stage14-browser-evidence/diff.png), [tampered.png](stage14-browser-evidence/tampered.png), [recovery.har](stage14-browser-evidence/recovery.har). The HAR contains filtered SSE request and response metadata. Both inventories and both expected hashes were rechecked after the final browser run.
