"""Phase 2 test-only keys, durability and anchor adapters; no live infrastructure."""

import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from astra_coder.auth import StaticPrincipalResolver, authenticated
from astra_coder.hybrid_approval import (
    DOMAIN,
    PROFILE,
    REPOSITORY,
    ApprovalEnvelope,
    canonical,
    digest,
    parse_envelope,
)
from astra_coder.hybrid_enterprise import (
    CriticalRollbackError,
    HybridEnterpriseRunner,
    RecoveryPolicy,
)
from astra_coder.hybrid_journal import GENESIS, ApprovalJournal, DurableFiles
from astra_coder.hybrid_skill import (
    ExecutionPlan,
    PatchRequest,
    execution_bundle_digest,
    plan_digest,
)
from astra_coder.policy import Actor


class TestDurability(DurableFiles):
    __test__ = False

    def preflight(self, paths):
        pass

    def replace(self, path, content):
        super().replace(path, content)


class FakeAnchor:
    def __init__(self):
        self.head = (0, GENESIS)
        self.fail = False

    def read(self, scope):
        return self.head

    def compare_and_swap(self, scope, previous, updated):
        if self.fail or self.head != previous:
            return False
        self.head = updated
        return True


class FakeVault:
    def __init__(self):
        self.policy = RecoveryPolicy(
            "fixture", True, True, 86400, "human_authorized_after_reconciliation"
        )
        self.data = {}

    def preflight(self, scope):
        return True

    def save(self, operation, original):
        self.data[operation] = original

    def read(self, operation):
        return self.data[operation]


class FakeSandbox:
    def __init__(self):
        self.ready = True
        self.ok = True
        self.calls = 0
        self.hook = lambda: None

    def preflight(self, root):
        return self.ready

    def verify(self, root, commands):
        self.calls += 1
        self.hook()
        return self.ok


@pytest.fixture
def phase2(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a").write_bytes(b"old\n")
    plan = ExecutionPlan(
        plan_id="p",
        role="GPT_BRAINING_PLANNER",
        read_only=True,
        requires_rea_gate=True,
        risk_checks=["review"],
        allowed_target_paths=["a"],
        excluded_paths=[],
        steps=[
            {
                "step_id": "s",
                "description": "change",
                "target_path": "a",
                "verification_commands": ["pytest -q"],
            }
        ],
    )
    diff = "--- a/a\n+++ b/a\n@@ -1 +1 @@\n-old\n+new\n"
    patch = PatchRequest(
        role="CODEX_CODER",
        plan_id="p",
        plan_sha256=plan_digest(plan),
        step_id="s",
        diff_sha256=hashlib.sha256(diff.encode()).hexdigest(),
        diff=diff,
        rea_skill_binding={
            "skill": "rea-hybrid-braining-coding",
            "gate": "rea-gate",
            "fail_closed": True,
        },
    )
    key = Ed25519PrivateKey.generate()
    public = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    keys = tmp_path / "keys.json"
    approvers = tmp_path / "approvers.json"
    keys.write_text(json.dumps({"keys": {"k": {"public_key_pem": public, "status": "ACTIVE"}}}))
    approvers.write_text(
        json.dumps(
            {
                "approvers": {
                    "human": {
                        "status": "ACTIVE",
                        "role": "HUMAN_APPROVER",
                        "approval_signing_key_ids": ["k"],
                        "allowed_actions": ["RUN_REA_EXECUTION"],
                        "authorization_id": "auth",
                        "bundle_sha256": execution_bundle_digest(plan, patch),
                    }
                }
            }
        )
    )
    monkeypatch.setenv("ASTRA_REA_TRUSTED_KEYS_PATH", str(keys))
    monkeypatch.setenv("ASTRA_REA_APPROVER_REGISTRY_PATH", str(approvers))
    payload = dict(
        domain=DOMAIN,
        schema_version="1.0.0",
        canonicalization=PROFILE,
        repository=REPOSITORY,
        target_branch="fixture",
        baseline_commit="a" * 40,
        approval_id="approval",
        authorization_id="auth",
        approver_id="human",
        key_id="k",
        plan_id="p",
        step_id="s",
        plan_sha256=plan_digest(plan),
        diff_sha256=patch.diff_sha256,
        bundle_sha256=execution_bundle_digest(plan, patch),
        target_paths=["a"],
        preimage_sha256=hashlib.sha256(b"old\n").hexdigest(),
        issued_at="2026-12-12T00:00:00Z",
        expires_at="2026-12-13T00:00:00Z",
        nonce="n" * 32,
    )

    def sign(values):
        return canonical(
            {**values, "signature_base64": base64.b64encode(key.sign(canonical(values))).decode()}
        )

    approval = sign(payload)
    envelope = parse_envelope(approval)
    (root / "authorization.json").write_text(
        json.dumps(
            {
                "authorization": {
                    "authorization_id": "auth",
                    "expires_at_utc": "2026-12-14T00:00:00Z",
                },
                "bundle_sha256": envelope.bundle_sha256,
            }
        )
    )
    for authority_name in ("license-check.json", "rea-input-manifest.json"):
        (root / authority_name).write_text("{}")
    path, lock, audit = (tmp_path / name for name in ("journal.json", "journal.lock", "audit.json"))
    path.write_bytes(canonical({"scope": "fixture", "entries": []}))
    lock.write_bytes(b"")
    anchor = FakeAnchor()
    durability = TestDurability()
    for variable, value in {
        "ASTRA_PHASE2_ROOT": root,
        "ASTRA_PHASE2_JOURNAL": path,
        "ASTRA_PHASE2_LOCK": lock,
        "ASTRA_PHASE2_SCOPE": "fixture",
    }.items():
        monkeypatch.setenv(variable, str(value))
    store = ApprovalJournal(root, path, lock, "fixture", anchor, durability)
    sandbox, vault = FakeSandbox(), FakeVault()
    clock = [datetime(2026, 12, 12, 12, tzinfo=UTC)]
    runner = HybridEnterpriseRunner(
        root=root,
        branch="fixture",
        baseline="a" * 40,
        journal=store,
        audit=audit,
        clock=lambda: clock[0],
        sandbox=sandbox,
        recovery=vault,
        durability=durability,
    )
    monkeypatch.setattr(runner, "platform_supported", lambda: True)
    import astra_coder.hybrid_enterprise as enterprise

    monkeypatch.setattr(
        enterprise, "require_stage05b_execution", lambda **kw: SimpleNamespace(allowed=True)
    )
    actor = authenticated(
        StaticPrincipalResolver(Actor(actor_id="executor", role="executor")), None
    )
    calls = []

    def coder(request):
        entries = store.load()
        assert entries[-1]["state"] == "RESERVED"
        calls.append("coder")
        return request

    runner.coder = coder
    return SimpleNamespace(**locals())


def invoke(case, **updates):
    return case.runner.run(
        approval=case.approval, plan=case.plan, patch=case.patch, executor=case.actor, **updates
    )


def test_positive_reserved_before_provider_and_replay(phase2):
    c = phase2
    assert invoke(c).status == "COMPLETED"
    assert (c.root / "a").read_bytes() == b"new\n"
    assert c.store.load()[-1]["state"] == "CONSUMED_SUCCESS"
    assert c.calls == ["coder"]
    before = c.path.read_bytes()
    with pytest.raises(PermissionError):
        invoke(c)
    assert c.path.read_bytes() == before and c.calls == ["coder"]


@pytest.mark.parametrize("value", [None, True, -1, 1.5, float("nan"), "\u00e9", "\n"])
def test_canonical_rejects_unsupported(value):
    with pytest.raises(ValueError):
        canonical({"v": value})


def test_canonical_vector_and_duplicate_input(phase2):
    assert canonical({"z": ["x", 1], "a": "b"}) == b'{"a":"b","z":["x",1]}'
    assert digest({}, "A") != digest({}, "B")
    for raw in (b'{"a":1,"a":2}', b" {}", b"\xef\xbb\xbf{}"):
        with pytest.raises((ValueError, UnicodeError)):
            parse_envelope(raw)


@pytest.mark.parametrize(
    "field,value",
    [
        ("target_branch", "wrong"),
        ("baseline_commit", "b" * 40),
        ("plan_sha256", "b" * 64),
        ("diff_sha256", "b" * 64),
        ("bundle_sha256", "b" * 64),
        ("target_paths", ["../a"]),
        ("authorization_id", "foreign"),
        ("step_id", "foreign"),
        ("expires_at", "2026-12-11T00:00:00Z"),
        ("issued_at", "2026-12-13T00:00:00Z"),
        ("expires_at", "2026-12-13T00:00:00"),
        ("preimage_sha256", "b" * 64),
    ],
)
def test_signed_scope_denial_zero_calls(phase2, field, value):
    c = phase2
    c.approval = c.sign({**c.payload, field: value})
    before = c.path.read_bytes()
    with pytest.raises((ValueError, PermissionError)):
        invoke(c)
    assert not c.calls and c.path.read_bytes() == before
    assert (c.root / "a").read_bytes() == b"old\n"


@pytest.mark.parametrize(
    "attack",
    [
        "unknown",
        "missing",
        "duplicate",
        "ambiguous",
        "inactive",
        "revoked",
        "signature",
        "self",
        "spoof",
    ],
)
def test_authority_denial(phase2, attack):
    c = phase2
    registry = json.loads(c.approvers.read_text())
    record = registry["approvers"]["human"]
    if attack == "missing":
        record.pop("approval_signing_key_ids")
    elif attack == "unknown":
        record["approval_signing_key_ids"] = ["unknown"]
    elif attack == "duplicate":
        record["approval_signing_key_ids"] = ["k", "k"]
    elif attack == "ambiguous":
        registry["approvers"]["other"] = dict(record)
    elif attack in {"inactive", "revoked"}:
        record["status"] = attack.upper()
    elif attack == "signature":
        c.approval = canonical({**c.envelope.model_dump(), "signature_base64": "A" * 86 + "=="})
    elif attack == "self":
        c.actor = authenticated(
            StaticPrincipalResolver(Actor(actor_id="human", role="executor")), None
        )
    elif attack == "spoof":
        c.actor = Actor(actor_id="executor", role="executor")
    c.approvers.write_text(json.dumps(registry))
    with pytest.raises(PermissionError):
        invoke(c)
    assert not c.calls and (c.root / "a").read_bytes() == b"old\n"


@pytest.mark.parametrize("reason", ["mode", "sandbox", "recovery", "platform"])
def test_preflight_no_artifacts(phase2, reason, monkeypatch):
    c = phase2
    before = sorted(str(p) for p in c.tmp_path.rglob("*"))
    if reason == "sandbox":
        c.sandbox.ready = False
    if reason == "recovery":
        c.runner.recovery = None
    if reason == "platform":
        monkeypatch.setattr(c.runner, "platform_supported", lambda: False)
    result = invoke(c, mode="B" if reason == "mode" else "A")
    assert result.status.startswith("DENIED")
    assert not c.calls and sorted(str(p) for p in c.tmp_path.rglob("*")) == before


@pytest.mark.parametrize(
    "attack", ["missing", "truncated", "prefix", "ahead", "behind", "foreign", "hash"]
)
def test_anchor_and_chain_denial(phase2, attack):
    c = phase2
    with c.store.locked():
        c.store.append(c.envelope, "RESERVED", "RESERVED", "2026-12-12T12:00:00Z")
    document = json.loads(c.path.read_bytes())
    if attack == "missing":
        c.path.unlink()
    elif attack == "truncated":
        c.path.write_bytes(b"{")
    elif attack == "prefix":
        c.path.write_bytes(canonical({"scope": "fixture", "entries": []}))
    elif attack == "ahead":
        c.anchor.head = (0, GENESIS)
    elif attack == "behind":
        c.anchor.head = (2, "a" * 64)
    elif attack == "foreign":
        document["scope"] = "foreign"
        c.path.write_bytes(canonical(document))
    else:
        document["entries"][0]["entry_hash"] = "a" * 64
        c.path.write_bytes(canonical(document))
    with pytest.raises((ValueError, PermissionError)):
        invoke(c)
    assert not c.calls


def test_cas_failure_blocks_without_provider(phase2):
    c = phase2
    c.anchor.fail = True
    with pytest.raises(PermissionError):
        invoke(c)
    assert not c.calls and (c.root / "a").read_bytes() == b"old\n"
    with pytest.raises(PermissionError):
        c.store.load()


@pytest.mark.parametrize(
    "failure", ["verification", "coder", "registry", "audit", "foreign_writer"]
)
def test_consumed_failure_and_verified_rollback(phase2, failure, monkeypatch):
    c = phase2
    if failure == "verification":
        c.sandbox.ok = False
    elif failure == "coder":
        c.runner.coder = lambda patch: patch.model_copy(update={"diff": "altered"})
    elif failure == "registry":
        c.sandbox.hook = lambda: c.keys.write_text("{}")
    elif failure == "audit":
        original = c.runner._audit

        def audit(envelope, event, outcome):
            if event.endswith("COMPLETED"):
                raise OSError("fixture audit failure")
            original(envelope, event, outcome)

        monkeypatch.setattr(c.runner, "_audit", audit)
    else:
        c.sandbox.hook = lambda: (c.root / "a").write_bytes(b"foreign")
    if failure == "foreign_writer":
        with pytest.raises(CriticalRollbackError):
            invoke(c)
        assert (c.root / "a").read_bytes() == b"foreign"
    else:
        assert invoke(c).status == "CONSUMED_FAILED"
        assert (c.root / "a").read_bytes() == b"old\n"
    before = len(c.calls)
    with pytest.raises((PermissionError, ValueError)):
        invoke(c)
    assert len(c.calls) == before


@pytest.mark.parametrize("stage", ["reservation", "terminal", "rollback"])
def test_durability_failures_never_success(phase2, stage, monkeypatch):
    c = phase2
    original = c.durability.replace
    journal_writes = []

    def replace(path, content):
        if path == c.path:
            journal_writes.append(1)
            if stage == "reservation" or (stage == "terminal" and len(journal_writes) == 2):
                raise OSError("fixture durable failure")
        if stage == "rollback" and path == c.root / "a" and content == b"old\n":
            raise OSError("fixture rollback failure")
        original(path, content)

    monkeypatch.setattr(c.durability, "replace", replace)
    if stage == "rollback":
        c.sandbox.ok = False
        with pytest.raises(CriticalRollbackError):
            invoke(c)
    elif stage == "reservation":
        with pytest.raises(OSError):
            invoke(c)
        assert not c.calls
    else:
        assert invoke(c).status == "CONSUMED_FAILED"
        assert (c.root / "a").read_bytes() == b"old\n"


def test_missing_backend_and_windows_durability(phase2, monkeypatch):
    import astra_coder.hybrid_journal as journal

    monkeypatch.setattr(journal.os, "name", "nt")
    with pytest.raises(PermissionError, match="durability"):
        DurableFiles().preflight([phase2.root])


def test_core_gate_cannot_be_bypassed(phase2, monkeypatch):
    import astra_coder.hybrid_enterprise as enterprise

    monkeypatch.setattr(
        enterprise, "require_stage05b_execution", lambda **kw: SimpleNamespace(allowed=False)
    )
    with pytest.raises(PermissionError, match="REA"):
        invoke(phase2)
    assert not phase2.calls


def test_restart_reserved_never_retries(phase2):
    c = phase2
    with c.store.locked():
        c.store.append(c.envelope, "RESERVED", "RESERVED", "2026-12-12T12:00:00Z")
    c.runner.journal = ApprovalJournal(c.root, c.path, c.lock, "fixture", c.anchor, c.durability)
    with pytest.raises(PermissionError, match="reconciliation"):
        invoke(c)
    assert not c.calls


@pytest.mark.parametrize("field", ["approval_id", "authorization_id", "nonce"])
def test_replay_identity_not_reset_by_new_nonce(phase2, field):
    c = phase2
    assert invoke(c).status == "COMPLETED"
    envelope = c.envelope.model_copy(update={field: "different" if field != "nonce" else "x" * 32})
    with c.store.locked(), pytest.raises(PermissionError):
        c.store.append(envelope, "RESERVED", "RESERVED", "2026-12-12T12:00:00Z")
    assert len(c.calls) == 1


def test_hardlink_and_traversal_zero_provider(phase2):
    import os

    c = phase2
    os.link(c.root / "a", c.root / "alias")
    with pytest.raises(PermissionError):
        invoke(c)
    assert not c.calls


def test_real_rea_signed_integration(phase2, monkeypatch):
    """Real test-key R1/R2/R3/RBAC; only infrastructure adapters are fakes."""
    import importlib.util

    import astra_coder.hybrid_enterprise as enterprise
    from astra_coder.rea.enforcement import require_stage05b_execution

    c = phase2
    source = Path(__file__).parent / "rea/test_rea_enforcement.py"
    spec = importlib.util.spec_from_file_location("phase2_rea_fixtures", source)
    fixtures = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixtures)
    root = fixtures._build_gate_fixture(
        c.tmp_path,
        repo_name="real",
        auth_mutator=lambda auth: auth.update(bundle_sha256=c.envelope.bundle_sha256),
    )
    (root / "a").write_bytes(b"old\n")
    fixtures._edit_manifest(
        root,
        lambda manifest: manifest.update(
            bundle_sha256=c.envelope.bundle_sha256,
            inputs=[{"source_path_or_uri": "a", "sha256": c.envelope.preimage_sha256}],
        ),
    )
    auth = json.loads((root / "authorization.json").read_text())
    payload = {**c.payload, "authorization_id": auth["authorization"]["authorization_id"]}
    c.approval = c.sign(payload)
    c.envelope = parse_envelope(c.approval)
    # Keep the real R1 signing key, append the separate human-envelope public key.
    registry = json.loads(c.keys.read_text())
    registry["keys"]["k"] = {"public_key_pem": c.public, "status": "ACTIVE"}
    c.keys.write_text(json.dumps(registry))
    approver = fixtures._write_trusted_approver(
        c.tmp_path,
        monkeypatch,
        approver_id="human",
        binding_root=root,
        bundle_sha256=c.envelope.bundle_sha256,
    )
    registry = json.loads(approver.read_text())
    registry["approvers"]["human"]["approval_signing_key_ids"] = ["k"]
    approver.write_text(json.dumps(registry))
    monkeypatch.setenv("ASTRA_PHASE2_ROOT", str(root))
    store = ApprovalJournal(root, c.path, c.lock, "fixture", c.anchor, c.durability)
    c.runner = HybridEnterpriseRunner(
        root=root,
        branch="fixture",
        baseline="a" * 40,
        journal=store,
        audit=c.audit,
        clock=lambda: c.clock[0],
        sandbox=c.sandbox,
        recovery=c.vault,
        durability=c.durability,
    )
    monkeypatch.setattr(c.runner, "platform_supported", lambda: True)
    monkeypatch.setattr(enterprise, "require_stage05b_execution", require_stage05b_execution)
    assert invoke(c).status == "COMPLETED"
    assert (root / "a").read_bytes() == b"new\n"


class SharedTestAnchor:
    """Multiprocess test service; production independent ACLs are not certified."""

    def __init__(self, state, lock):
        self.state, self.lock = state, lock

    def read(self, scope):
        return tuple(self.state["head"])

    def compare_and_swap(self, scope, previous, updated):
        with self.lock:
            if tuple(self.state["head"]) != previous:
                return False
            self.state["head"] = updated
            return True


def _reserve_child(root, path, lock, envelope, anchor, barrier, pipe):
    import os

    store = ApprovalJournal(Path(root), Path(path), Path(lock), "fixture", anchor, TestDurability())
    barrier.wait(15)
    try:
        with store.locked():
            store.append(
                ApprovalEnvelope.model_validate(envelope),
                "RESERVED",
                "RESERVED",
                "2026-12-12T12:00:00Z",
            )
        pipe.send((os.getpid(), "reserved"))
    except PermissionError:
        pipe.send((os.getpid(), "denied"))
    finally:
        pipe.close()


def test_process_reservation_race_and_restart(phase2):
    import multiprocessing as mp

    c = phase2
    ctx = mp.get_context("spawn")
    with ctx.Manager() as manager:
        state = manager.dict(head=(0, GENESIS))
        anchor = SharedTestAnchor(state, manager.Lock())
        barrier = ctx.Barrier(2)
        children = []
        try:
            for _ in range(2):
                parent, child = ctx.Pipe()
                process = ctx.Process(
                    target=_reserve_child,
                    args=(
                        str(c.root),
                        str(c.path),
                        str(c.lock),
                        c.envelope.model_dump(),
                        anchor,
                        barrier,
                        child,
                    ),
                )
                process.start()
                children.append((process, parent))
            results = []
            for process, pipe in children:
                assert pipe.poll(20)
                results.append(pipe.recv())
                process.join(10)
                assert process.exitcode == 0
            assert len({pid for pid, _ in results}) == 2
            assert sorted(result for _, result in results) == ["denied", "reserved"]
            reopened = ApprovalJournal(c.root, c.path, c.lock, "fixture", anchor, c.durability)
            with pytest.raises(PermissionError, match="reconciliation"):
                with reopened.locked():
                    raise AssertionError("reservation replay allowed")
            print(f"Phase2 reservation PIDs/outcomes={results}; single anchored reservation")
        finally:
            for process, pipe in children:
                if process.is_alive():
                    process.terminate()
                process.join(10)
                pipe.close()


@pytest.mark.parametrize("failure", ["before_replace", "after_replace", "after_anchor"])
def test_crash_boundaries_block_or_preserve_consumption(phase2, failure, monkeypatch):
    c = phase2
    replace = c.durability.replace
    cas = c.anchor.compare_and_swap
    if failure in {"before_replace", "after_replace"}:

        def crash(path, content):
            if failure == "after_replace":
                replace(path, content)
            raise SystemExit(91)

        monkeypatch.setattr(c.durability, "replace", crash)
    else:

        def advance(*args):
            cas(*args)
            raise SystemExit(91)

        monkeypatch.setattr(c.anchor, "compare_and_swap", advance)
    with pytest.raises(SystemExit):
        invoke(c)
    assert not c.calls and (c.root / "a").read_bytes() == b"old\n"
    if failure == "before_replace":
        assert c.store.load() == []
    else:
        with pytest.raises(PermissionError):
            with c.store.locked():
                raise AssertionError("crash released reservation")


@pytest.mark.parametrize(
    "field,value",
    [
        ("seq", 3),
        ("domain", "foreign"),
        ("canonicalization", "JCS"),
        ("state", "CONSUMED_SUCCESS"),
        ("event_type", "COMPLETED"),
        ("schema_version", "2.0.0"),
        ("timestamp_utc", "naive"),
        ("bundle_sha256", "bad"),
        ("prev_entry_hash", "b" * 64),
    ],
)
def test_rehashed_malformed_journal_rejected(phase2, field, value):
    from astra_coder.hybrid_journal import DOMAIN as journal_domain

    c = phase2
    with c.store.locked():
        c.store.append(c.envelope, "RESERVED", "RESERVED", "2026-12-12T12:00:00Z")
    document = json.loads(c.path.read_bytes())
    entry = document["entries"][0]
    entry[field] = value
    entry["entry_hash"] = digest(
        {k: v for k, v in entry.items() if k != "entry_hash"}, journal_domain
    )
    c.anchor.head = (1, entry["entry_hash"])
    c.path.write_bytes(canonical(document))
    with pytest.raises((PermissionError, ValueError)):
        c.store.load()


@pytest.mark.parametrize(
    "failure", ["vault", "rollback_audit", "terminal_anchor", "clock", "core_change"]
)
def test_failures_latch_or_consume_without_success(phase2, failure, monkeypatch):
    c = phase2
    if failure == "vault":
        monkeypatch.setattr(c.vault, "read", lambda operation: b"wrong")
    elif failure == "rollback_audit":
        c.sandbox.ok = False
        original = c.runner._audit

        def audit(envelope, event, outcome):
            if event.endswith("ROLLED_BACK"):
                raise OSError("fixture lost audit")
            original(envelope, event, outcome)

        monkeypatch.setattr(c.runner, "_audit", audit)
    elif failure == "terminal_anchor":
        c.sandbox.hook = lambda: setattr(c.anchor, "fail", True)
    elif failure == "clock":
        c.sandbox.hook = lambda: c.clock.__setitem__(0, datetime(2026, 12, 11, tzinfo=UTC))
    else:
        c.sandbox.hook = lambda: (c.root / "license-check.json").write_text('{"changed":1}')
    if failure in {"rollback_audit", "terminal_anchor"}:
        with pytest.raises(CriticalRollbackError):
            invoke(c)
        with pytest.raises(PermissionError):
            with c.store.locked():
                raise AssertionError("blocked workspace resumed")
    else:
        assert invoke(c).status == "CONSUMED_FAILED"
    assert (c.root / "a").read_bytes() == b"old\n"


def test_lock_timeout_zero_provider(phase2, monkeypatch):
    from contextlib import contextmanager

    import astra_coder.hybrid_journal as journal

    @contextmanager
    def timeout(*args, **kwargs):
        raise TimeoutError("fixture lock timeout")
        yield  # pragma: no cover

    monkeypatch.setattr(journal, "exclusive_file_lock", timeout)
    with pytest.raises(TimeoutError):
        invoke(phase2)
    assert not phase2.calls


def _crash_child(root, path, lock, envelope, anchor, phase, pipe):
    import os

    class CrashFiles(TestDurability):
        def replace(self, destination, content):
            if phase == "before_replace":
                pipe.send("before_replace")
                os._exit(91)
            super().replace(destination, content)
            if phase == "after_replace":
                pipe.send("after_replace")
                os._exit(91)

    class CrashAnchor:
        def read(self, scope):
            return anchor.read(scope)

        def compare_and_swap(self, scope, previous, updated):
            result = anchor.compare_and_swap(scope, previous, updated)
            pipe.send("after_anchor")
            os._exit(91)
            return result

    store = ApprovalJournal(
        Path(root), Path(path), Path(lock), "fixture", CrashAnchor(), CrashFiles()
    )
    with store.locked():
        store.append(
            ApprovalEnvelope.model_validate(envelope),
            "RESERVED",
            "RESERVED",
            "2026-12-12T12:00:00Z",
        )


@pytest.mark.parametrize("phase", ["before_replace", "after_replace", "after_anchor"])
def test_real_process_crash_anchored_reservation(phase2, phase):
    import multiprocessing as mp

    c = phase2
    ctx = mp.get_context("spawn")
    with ctx.Manager() as manager:
        state = manager.dict(head=(0, GENESIS))
        anchor = SharedTestAnchor(state, manager.Lock())
        parent, child = ctx.Pipe()
        process = ctx.Process(
            target=_crash_child,
            args=(
                str(c.root),
                str(c.path),
                str(c.lock),
                c.envelope.model_dump(),
                anchor,
                phase,
                child,
            ),
        )
        try:
            process.start()
            assert parent.poll(20)
            assert parent.recv() == phase
            process.join(10)
            assert process.exitcode == 91
            store = ApprovalJournal(c.root, c.path, c.lock, "fixture", anchor, c.durability)
            if phase == "before_replace":
                assert store.load() == []
            else:
                with pytest.raises(PermissionError):
                    with store.locked():
                        raise AssertionError("unknown outcome replayed")
            print(f"Phase2 crash PID={process.pid}; checkpoint={phase}; exit=91")
        finally:
            if process.is_alive():
                process.terminate()
            process.join(10)
            parent.close()


@pytest.mark.parametrize("failure", ["missing", "unauthenticated", "readback"])
def test_anchor_service_failure_zero_execution(phase2, failure, monkeypatch):
    c = phase2
    reads = []

    def read(scope):
        reads.append(scope)
        if failure != "readback" or len(reads) > 2:
            raise PermissionError("anchor unavailable or unauthenticated")
        return c.anchor.head

    monkeypatch.setattr(c.anchor, "read", read)
    with pytest.raises(PermissionError):
        invoke(c)
    assert not c.calls
    assert (c.root / "a").read_bytes() == b"old\n"


@pytest.mark.parametrize("failure", ["preflight", "save", "corrupt", "lost_after_apply"])
def test_recovery_boundary_fail_closed(phase2, failure, monkeypatch):
    c = phase2
    if failure == "preflight":
        monkeypatch.setattr(c.vault, "preflight", lambda scope: False)
        assert invoke(c).status == "DENIED_RECOVERY_STORE"
        assert not c.calls
        return
    if failure == "save":

        def save(*args):
            raise PermissionError("untrusted store")

        monkeypatch.setattr(c.vault, "save", save)
    elif failure == "corrupt":
        monkeypatch.setattr(c.vault, "read", lambda operation: b"corrupt")
    else:
        c.sandbox.ok = False
        c.sandbox.hook = lambda: c.vault.data.clear()
    if failure == "lost_after_apply":
        with pytest.raises(CriticalRollbackError):
            invoke(c)
        with pytest.raises(PermissionError):
            with c.store.locked():
                raise AssertionError("lost recovery resumed")
    else:
        assert invoke(c).status == "CONSUMED_FAILED"
        assert (c.root / "a").read_bytes() == b"old\n"
        with pytest.raises(PermissionError):
            invoke(c)


@pytest.mark.parametrize("checkpoint", ["file_sync", "replace", "directory_sync"])
def test_native_replace_failure_order_and_preservation(tmp_path, monkeypatch, checkpoint):
    import astra_coder.hybrid_journal as journal

    target = tmp_path / "target"
    target.write_bytes(b"old")
    events = []

    class HarnessFiles(DurableFiles):
        def preflight(self, paths):
            events.append("directory_sync")
            if checkpoint == "directory_sync" and events.count("directory_sync") == 2:
                raise OSError("directory fsync failure")

    real_replace = journal.os.replace

    def sync(fd):
        events.append("file_sync")
        if checkpoint == "file_sync":
            raise OSError("file fsync failure")

    def replace(source, destination):
        events.append("replace")
        if checkpoint == "replace":
            raise OSError("replace failure")
        real_replace(source, destination)

    monkeypatch.setattr(journal.os, "fsync", sync)
    monkeypatch.setattr(journal.os, "replace", replace)
    with pytest.raises(OSError):
        HarnessFiles().replace(target, b"new")
    assert events[0] == "directory_sync"
    assert events[1] == "file_sync"
    assert target.read_bytes() == (b"new" if checkpoint == "directory_sync" else b"old")
    assert not list(tmp_path.glob(".astra-phase2-*"))


def test_anchor_protocol_has_no_runtime_provisioning():
    from astra_coder.hybrid_journal import AnchorService

    assert not any(hasattr(AnchorService, name) for name in ("initialize", "reset", "repair"))


@pytest.mark.parametrize("checkpoint", ["mid_apply", "post_apply", "post_verify", "post_commit"])
def test_execution_process_death_and_restart(phase2, checkpoint, monkeypatch):
    import multiprocessing as mp
    import os

    marker = os.environ.get("ASTRA_PHASE2_CRASH_TEST")
    c = phase2
    if marker:
        evidence = Path(os.environ["ASTRA_PHASE2_CRASH_EVIDENCE"])
        evidence.write_text(
            json.dumps({"root": str(c.root), "journal": str(c.path), "lock": str(c.lock)})
        )
        replace = c.durability.replace
        append = c.store.append

        def crash_replace(path, content):
            if path == c.root / "a" and checkpoint == "mid_apply":
                temporary = path.with_name(".interrupted-apply")
                temporary.write_bytes(content[:1])
                os._exit(91)
            replace(path, content)
            if path == c.root / "a" and checkpoint == "post_apply":
                os._exit(91)

        def crash_append(*args, **kwargs):
            append(*args, **kwargs)
            evidence.write_text(
                json.dumps(
                    {
                        "root": str(c.root),
                        "journal": str(c.path),
                        "lock": str(c.lock),
                        "head": c.anchor.head,
                    }
                )
            )
            if args[1] == "CONSUMED_SUCCESS" and checkpoint == "post_commit":
                os._exit(91)

        c.sandbox.hook = lambda: os._exit(91) if checkpoint == "post_verify" else None
        monkeypatch.setattr(c.durability, "replace", crash_replace)
        monkeypatch.setattr(c.store, "append", crash_append)
        invoke(c)
        raise AssertionError("checkpoint not reached")
    evidence = c.tmp_path / "child-evidence.json"
    node = f"{__file__}::test_execution_process_death_and_restart[{checkpoint}]"
    process = mp.get_context("spawn").Process(
        target=_execution_crash_pytest, args=(node, checkpoint, str(evidence))
    )
    try:
        process.start()
        process.join(40)
        assert process.exitcode == 91
    finally:
        if process.is_alive():
            process.terminate()
        process.join(10)
    state = json.loads(evidence.read_text())
    root, path, lock = (Path(state[k]) for k in ("root", "journal", "lock"))
    c.anchor.head = tuple(state["head"])
    for variable, value in {"ROOT": root, "JOURNAL": path, "LOCK": lock}.items():
        monkeypatch.setenv("ASTRA_PHASE2_" + variable, str(value))
    store = ApprovalJournal(root, path, lock, "fixture", c.anchor, c.durability)
    assert (root / "a").read_bytes() == (b"old\n" if checkpoint == "mid_apply" else b"new\n")
    if checkpoint != "post_commit":
        with pytest.raises(PermissionError, match="reconciliation"):
            with store.locked():
                raise AssertionError("crashed operation resumed")
    else:
        assert store.load()[-1]["state"] == "CONSUMED_SUCCESS"
        with store.locked(), pytest.raises(PermissionError):
            store.append(c.envelope, "RESERVED", "RESERVED", "2026-12-12T12:00:00Z")


def _execution_crash_pytest(node, checkpoint, evidence):
    import os

    os.environ["ASTRA_PHASE2_CRASH_TEST"] = checkpoint
    os.environ["ASTRA_PHASE2_CRASH_EVIDENCE"] = evidence
    raise SystemExit(pytest.main([node, "-q"]))


@pytest.mark.parametrize("failure", ["write", "flush"])
def test_explicit_stream_failure_preserves_original(tmp_path, monkeypatch, failure):
    import os

    from astra_coder import hybrid_journal

    target = tmp_path / "artifact"
    target.write_bytes(b"original")
    real_open = os.fdopen

    class BrokenStream:
        def __init__(self, descriptor, mode):
            self.stream = real_open(descriptor, mode)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.stream.close()

        def write(self, content):
            if failure == "write":
                self.stream.write(content[:1])
                raise OSError("injected partial write")
            return self.stream.write(content)

        def flush(self):
            raise OSError("injected flush")

        def fileno(self):
            return self.stream.fileno()

    monkeypatch.setattr(hybrid_journal.os, "fdopen", BrokenStream)
    with pytest.raises(OSError):
        TestDurability().replace(target, b"replacement")
    assert target.read_bytes() == b"original"
    assert not list(tmp_path.glob(".astra-phase2-*"))


@pytest.mark.parametrize(
    "argv", ["sh -c whoami", "python -c pass", "cmd /c dir", "powershell -Command dir"]
)
def test_phase2_typed_escape_denied(argv):
    from pydantic import ValidationError

    from astra_coder.tools import RunCommandInput

    with pytest.raises((ValidationError, ValueError)):
        RunCommandInput(argv=argv.split())


@pytest.mark.parametrize("stage", ["mid_write", "after_flush", "after_fsync"])
def test_journal_stream_process_crash(phase2, stage):
    import multiprocessing as mp

    c = phase2
    ctx = mp.get_context("spawn")
    with ctx.Manager() as manager:
        anchor = SharedTestAnchor(manager.dict(head=(0, GENESIS)), manager.Lock())
        process = ctx.Process(
            target=_journal_stream_crash,
            args=(str(c.root), str(c.path), str(c.lock), c.envelope.model_dump(), anchor, stage),
        )
        try:
            process.start()
            process.join(20)
            assert process.exitcode == 91
            reopened = ApprovalJournal(c.root, c.path, c.lock, "fixture", anchor, c.durability)
            assert reopened.load() == []
            assert (c.root / "a").read_bytes() == b"old\n"
            assert anchor.read("fixture") == (0, GENESIS)
        finally:
            if process.is_alive():
                process.terminate()
            process.join(10)


def _journal_stream_crash(root, path, lock, envelope, anchor, stage):
    import os

    real_open = os.fdopen
    real_sync = os.fsync

    class Stream:
        def __init__(self, fd, mode):
            self.stream = real_open(fd, mode)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.stream.close()

        def write(self, content):
            if stage == "mid_write":
                self.stream.write(content[:5])
                self.stream.flush()
                os._exit(91)
            return self.stream.write(content)

        def flush(self):
            self.stream.flush()
            if stage == "after_flush":
                os._exit(91)

        def fileno(self):
            return self.stream.fileno()

    def sync(fd):
        real_sync(fd)
        os._exit(91)

    os.fdopen = Stream
    os.fsync = sync
    store = ApprovalJournal(Path(root), Path(path), Path(lock), "fixture", anchor, TestDurability())
    with store.locked():
        store.append(
            ApprovalEnvelope.model_validate(envelope),
            "RESERVED",
            "RESERVED",
            "2026-12-12T12:00:00Z",
        )


def test_short_write_denied(tmp_path, monkeypatch):
    import astra_coder.hybrid_journal as journal

    target = tmp_path / "target"
    target.write_bytes(b"old")
    real_open = journal.os.fdopen

    class ShortStream:
        def __init__(self, fd, mode):
            self.stream = real_open(fd, mode)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.stream.close()

        def write(self, content):
            return self.stream.write(content[:1])

    monkeypatch.setattr(journal.os, "fdopen", ShortStream)
    with pytest.raises(OSError, match="incomplete"):
        TestDurability().replace(target, b"new")
    assert target.read_bytes() == b"old"
    assert not list(tmp_path.glob(".astra-phase2-*"))


def test_rfc8032_public_signature_vector():
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    public = Ed25519PublicKey.from_public_bytes(
        bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    )
    signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    public.verify(signature, b"")
    with pytest.raises(InvalidSignature):
        public.verify(signature, b"changed")


@pytest.mark.parametrize("field", ["ROOT", "JOURNAL", "LOCK", "SCOPE"])
def test_authoritative_host_binding_denies_alternates(phase2, monkeypatch, field):
    c = phase2
    before = c.path.read_bytes()
    monkeypatch.setenv("ASTRA_PHASE2_" + field, "untrusted")
    with pytest.raises(PermissionError, match="host binding"):
        invoke(c)
    assert not c.calls and c.path.read_bytes() == before
    assert (c.root / "a").read_bytes() == b"old\n"


@pytest.mark.parametrize("path", ["../outside", "a/../../outside", "C:/outside", "a\\b"])
def test_phase2_traversal_boundary(phase2, path):
    from astra_coder.paths import contained_path

    with pytest.raises(ValueError):
        contained_path(phase2.root, path)
    assert not phase2.calls


@pytest.mark.parametrize(
    "head", [None, (True, "0" * 64), (-1, "a" * 64), (0, "a" * 64), (1, "bad")]
)
def test_anchor_v1_malformed_head_denied(phase2, head):
    phase2.anchor.head = head
    with pytest.raises(PermissionError):
        invoke(phase2)
    assert not phase2.calls
    assert (phase2.root / "a").read_bytes() == b"old\n"


def test_anchor_v1_cas_contract(phase2):
    from astra_coder.hybrid_journal import ValidatedAnchor

    anchor = ValidatedAnchor(phase2.anchor)
    genesis = (0, GENESIS)
    first = (1, "a" * 64)
    assert anchor.compare_and_swap("fixture", genesis, first)
    assert not anchor.compare_and_swap("fixture", genesis, (1, "b" * 64))
    assert not anchor.compare_and_swap("fixture", (1, "c" * 64), (2, "d" * 64))
    for updated in [genesis, first, (3, "b" * 64), (2, "a" * 64)]:
        with pytest.raises(PermissionError):
            anchor.compare_and_swap("fixture", first, updated)
    assert anchor.read("fixture") == first
    assert not any(hasattr(anchor, name) for name in ["reset", "initialize", "genesis"])


@pytest.mark.parametrize(
    "field,value",
    [
        ("scope", "foreign"),
        ("encrypted", False),
        ("access_controlled", False),
        ("retention_seconds", 0),
        ("retention_seconds", True),
        ("cleanup", "automatic"),
    ],
)
def test_recovery_policy_denies_before_reservation(phase2, field, value):
    from dataclasses import replace

    c = phase2
    c.vault.policy = replace(c.vault.policy, **{field: value})
    before = c.path.read_bytes()
    with pytest.raises(PermissionError, match="policy"):
        invoke(c)
    assert c.path.read_bytes() == before and not c.calls and not c.vault.data
    assert (c.root / "a").read_bytes() == b"old\n"


def test_recovery_missing_policy_denies(phase2):
    del phase2.vault.policy
    assert invoke(phase2).status == "DENIED_RECOVERY_POLICY"
    assert not phase2.calls and not phase2.vault.data


def test_recovery_policy_revocation_blocks_restore(phase2):
    from dataclasses import replace

    c = phase2
    c.sandbox.ok = False
    c.sandbox.hook = lambda: setattr(c.vault, "policy", replace(c.vault.policy, encrypted=False))
    with pytest.raises(CriticalRollbackError):
        invoke(c)
    assert (c.root / "a").read_bytes() == b"new\n"
    with pytest.raises(PermissionError):
        invoke(c)
    assert len(c.calls) == 1


@pytest.mark.parametrize("location", ["outside", "nested"])
def test_phase2_cwd_independence(phase2, tmp_path, monkeypatch, location):
    c = phase2
    directory = tmp_path / "unrelated" if location == "outside" else c.root / "nested"
    directory.mkdir()
    sentinel = directory / "sentinel"
    sentinel.write_bytes(b"untouched")
    monkeypatch.chdir(directory)
    assert invoke(c).status == "COMPLETED"
    assert (c.root / "a").read_bytes() == b"new\n"
    assert sentinel.read_bytes() == b"untouched"
    assert sorted(p.name for p in directory.iterdir()) == ["sentinel"]


@pytest.mark.parametrize(
    "field", ["domain", "schema_version", "canonicalization", "signature_base64", "key_id"]
)
def test_fixed_envelope_vector_rejects_tampering(phase2, field):
    c = phase2
    payload = dict(c.payload)
    # Deterministic TEST-ONLY seed derived locally; no production credential involved.
    key = Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(b"ASTRA public test vector v1").digest()
    )
    assert hashlib.sha256(canonical(payload)).hexdigest() == (
        "ee7cc74ceb3232f6c490a068aa78a85b8dca39f2982eb486a50c09f3d7e56500"
    )
    signature = key.sign(canonical(payload))
    assert hashlib.sha256(signature).hexdigest() == (
        "b15d9f8a4be855dbfddd3de7c4357bc1fb0820544b2c5ab15542dd640a0f25fc"
    )
    document = {**payload, "signature_base64": base64.b64encode(signature).decode()}
    public = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    c.keys.write_text(json.dumps({"keys": {"k": {"public_key_pem": public, "status": "ACTIVE"}}}))
    envelope = parse_envelope(canonical(document))
    c.runner.verifier.verify(envelope, c.plan, c.patch, c.actor)()
    document[field] = (
        "wrong" if field != "signature_base64" else base64.b64encode(bytes(64)).decode()
    )
    with pytest.raises((ValueError, PermissionError)):
        altered = parse_envelope(canonical(document))
        c.runner.verifier.verify(altered, c.plan, c.patch, c.actor)
    assert not c.calls
    assert (c.root / "a").read_bytes() == b"old\n"


def test_concurrent_recovery_serializes_and_consumes(phase2):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    c = phase2
    entered, release, attempted = Event(), Event(), Event()
    c.sandbox.ok = False

    def verification():
        entered.set()
        assert release.wait(30)

    def duplicate():
        attempted.set()
        with pytest.raises(PermissionError):
            invoke(c)

    c.sandbox.hook = verification
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(invoke, c)
        assert entered.wait(30)
        second = pool.submit(duplicate)
        assert attempted.wait(30)
        release.set()
        assert first.result(timeout=30).status == "CONSUMED_FAILED"
        second.result(timeout=30)
    assert c.calls == ["coder"]
    assert (c.root / "a").read_bytes() == b"old\n"
    assert [entry["state"] for entry in c.store.load()] == ["RESERVED", "CONSUMED_FAILED"]
