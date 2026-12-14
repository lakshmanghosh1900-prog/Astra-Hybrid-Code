import base64
import importlib
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from astra_coder.auth import StaticPrincipalResolver, authenticated
from astra_coder.execution_boundary import (
    NativeBypassDenied,
    _guarded_system,
    execution_boundary,
    native_execution_boundary,
)
from astra_coder.git_mutation import (
    CleanupEvidence,
    GitMutationDenied,
    GitOperationToken,
    NonceLedger,
    TrustedGitMutationService,
)
from astra_coder.git_safety import GitSafety, GitSafetyError
from astra_coder.hybrid_approval import canonical
from astra_coder.policy import Actor
from test_git_safety import git, make_repo

KEY_ID = "stage08-key"
APPROVER_ID = "sovereign"


def _timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sign(private: Ed25519PrivateKey, payload: dict[str, str]) -> str:
    return base64.b64encode(private.sign(canonical(payload))).decode()


def _token(
    private: Ed25519PrivateKey,
    *,
    commit_sha: str,
    operation: str = "GIT_COMMIT",
    nonce: str | None = None,
    target_branch: str = "main",
    issued: datetime | None = None,
    expires: datetime | None = None,
) -> GitOperationToken:
    now = datetime.now(UTC)
    payload: dict[str, str] = {
        "domain": "ASTRA_STAGE08_GIT_MUTATION_V1",
        "schema_version": "1.0.0",
        "canonicalization": "ASTRA_ASCII_SORTED_JSON_V1",
        "operation": operation,
        "target_branch": target_branch,
        "commit_sha": commit_sha,
        "nonce": nonce or os.urandom(24).hex(),
        "issued_at": _timestamp(issued or now - timedelta(minutes=1)),
        "expires_at": _timestamp(expires or now + timedelta(hours=1)),
        "approver_id": APPROVER_ID,
        "key_id": KEY_ID,
    }
    payload["signature_base64"] = _sign(private, payload)
    return GitOperationToken.model_validate(payload)


def _evidence(
    private: Ed25519PrivateKey,
    *,
    commit_sha: str,
    kind: str = "HUMAN_DISCARD",
    merged_into: str = "",
    nonce: str | None = None,
    issued: datetime | None = None,
    expires: datetime | None = None,
) -> CleanupEvidence:
    now = datetime.now(UTC)
    payload: dict[str, str] = {
        "domain": "ASTRA_STAGE08_CLEANUP_EVIDENCE_V1",
        "schema_version": "1.0.0",
        "canonicalization": "ASTRA_ASCII_SORTED_JSON_V1",
        "kind": kind,
        "target_branch": "main",
        "worktree_commit_sha": commit_sha,
        "merged_into": merged_into,
        "nonce": nonce or os.urandom(24).hex(),
        "issued_at": _timestamp(issued or now - timedelta(minutes=1)),
        "expires_at": _timestamp(expires or now + timedelta(hours=1)),
        "approver_id": APPROVER_ID,
        "key_id": KEY_ID,
    }
    payload["signature_base64"] = _sign(private, payload)
    return CleanupEvidence.model_validate(payload)


@pytest.fixture
def signer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Ed25519PrivateKey:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    registry = tmp_path / "trusted-keys.json"
    registry.write_text(
        json.dumps({"keys": {KEY_ID: {"public_key_pem": public.decode(), "status": "ACTIVE"}}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("ASTRA_REA_TRUSTED_KEYS_PATH", str(registry))
    return private


@pytest.fixture
def service(tmp_path: Path) -> TrustedGitMutationService:
    ledger = NonceLedger(tmp_path / "nonce-ledger.jsonl")
    return TrustedGitMutationService(ledger, target_branch="main", required_approver_id=APPROVER_ID)


def _principal() -> Actor:
    return authenticated(StaticPrincipalResolver(Actor(actor_id="executor", role="EXECUTOR")), None)


def _repo(tmp_path: Path) -> Path:
    root = make_repo(tmp_path)
    git(root, "branch", "-M", "main")
    return root


def test_valid_token_is_accepted_and_nonce_is_consumed_once(
    signer: Ed25519PrivateKey, service: TrustedGitMutationService, tmp_path: Path
) -> None:
    token = _token(signer, commit_sha="a" * 40)
    consumed = service.authorize(token, operation="GIT_COMMIT", commit_sha="a" * 40)
    assert consumed.nonce == token.nonce
    assert (tmp_path / "nonce-ledger.jsonl").read_text(encoding="utf-8").count("\n") == 1
    with pytest.raises(GitMutationDenied, match="already been consumed"):
        service.authorize(token, operation="GIT_COMMIT", commit_sha="a" * 40)


def test_reused_nonce_is_rejected_even_with_new_signature(
    signer: Ed25519PrivateKey, service: TrustedGitMutationService
) -> None:
    nonce = os.urandom(24).hex()
    first = _token(signer, commit_sha="a" * 40, nonce=nonce)
    second = _token(
        signer,
        commit_sha="a" * 40,
        nonce=nonce,
        issued=datetime.now(UTC) - timedelta(minutes=2),
    )
    service.authorize(first, operation="GIT_COMMIT", commit_sha="a" * 40)
    with pytest.raises(GitMutationDenied, match="already been consumed"):
        service.authorize(second, operation="GIT_COMMIT", commit_sha="a" * 40)


def test_token_scope_mismatch_and_expiry_are_denied(
    signer: Ed25519PrivateKey, service: TrustedGitMutationService
) -> None:
    token = _token(signer, commit_sha="a" * 40)
    with pytest.raises(GitMutationDenied, match="commit does not match"):
        service.authorize(token, operation="GIT_COMMIT", commit_sha="b" * 40)
    expired = _token(
        signer,
        commit_sha="a" * 40,
        issued=datetime.now(UTC) - timedelta(hours=2),
        expires=datetime.now(UTC) - timedelta(hours=1),
    )
    with pytest.raises(GitMutationDenied, match="not valid at this time"):
        service.authorize(expired, operation="GIT_COMMIT", commit_sha="a" * 40)


def test_tampered_signature_is_denied(
    signer: Ed25519PrivateKey, service: TrustedGitMutationService
) -> None:
    token = _token(signer, commit_sha="a" * 40)
    tampered = token.model_copy(update={"commit_sha": "b" * 40})
    with pytest.raises(GitMutationDenied, match="signature verification failed"):
        service.authorize(tampered, operation="GIT_COMMIT", commit_sha="b" * 40)


def test_concurrent_same_nonce_only_one_consumer_wins(
    signer: Ed25519PrivateKey, service: TrustedGitMutationService
) -> None:
    token = _token(signer, commit_sha="a" * 40)

    def attempt(_: int) -> bool:
        try:
            service.authorize(token, operation="GIT_COMMIT", commit_sha="a" * 40)
        except GitMutationDenied:
            return False
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))
    assert results.count(True) == 1
    assert results.count(False) == 7


def test_corrupt_ledger_fails_closed(
    tmp_path: Path, signer: Ed25519PrivateKey, service: TrustedGitMutationService
) -> None:
    (tmp_path / "nonce-ledger.jsonl").write_text("not-json\n", encoding="utf-8")
    token = _token(signer, commit_sha="a" * 40)
    with pytest.raises(GitMutationDenied, match="corrupt"):
        service.authorize(token, operation="GIT_COMMIT", commit_sha="a" * 40)


def test_checkpoint_requires_signed_token_and_consumes_it(
    tmp_path: Path, signer: Ed25519PrivateKey, service: TrustedGitMutationService
) -> None:
    root = _repo(tmp_path)
    manager = GitSafety(
        root,
        worktree_parent=tmp_path / "tasks",
        principal=_principal(),
        mutation_service=service,
    )
    workspace = manager.create_worktree("task-token")
    (workspace.path / "agent.txt").write_text("work\n", encoding="utf-8")
    head = git(workspace.path, "rev-parse", "HEAD").strip()

    with pytest.raises(GitSafetyError, match="operation token required"):
        manager.checkpoint("task-token", "missing token")

    checkpoint = manager.checkpoint(
        "task-token", "signed checkpoint", token=_token(signer, commit_sha=head)
    )
    assert len(checkpoint.revision) == 40
    assert "agent.txt" in manager.diff("task-token")


def test_cleanup_without_evidence_fails_closed_and_preserves_worktree(
    tmp_path: Path, signer: Ed25519PrivateKey, service: TrustedGitMutationService
) -> None:
    root = _repo(tmp_path)
    manager = GitSafety(
        root,
        worktree_parent=tmp_path / "tasks",
        principal=_principal(),
        mutation_service=service,
    )
    workspace = manager.create_worktree("task-keep")
    (workspace.path / "agent.txt").write_text("work\n", encoding="utf-8")

    with pytest.raises(GitSafetyError, match="evidence"):
        manager.rollback("task-keep")
    assert workspace.path.exists()
    assert (workspace.path / "agent.txt").read_text(encoding="utf-8") == "work\n"


def test_cleanup_with_sovereign_discard_evidence_succeeds(
    tmp_path: Path, signer: Ed25519PrivateKey, service: TrustedGitMutationService
) -> None:
    root = _repo(tmp_path)
    manager = GitSafety(
        root,
        worktree_parent=tmp_path / "tasks",
        principal=_principal(),
        mutation_service=service,
    )
    workspace = manager.create_worktree("task-discard")
    (workspace.path / "agent.txt").write_text("work\n", encoding="utf-8")
    head = git(workspace.path, "rev-parse", "HEAD").strip()
    manager.checkpoint("task-discard", "checkpoint", token=_token(signer, commit_sha=head))
    committed = git(workspace.path, "rev-parse", "HEAD").strip()

    manager.rollback("task-discard", evidence=_evidence(signer, commit_sha=committed))
    assert not workspace.path.exists()


def test_cleanup_merge_evidence_requires_real_ancestry(
    tmp_path: Path, signer: Ed25519PrivateKey, service: TrustedGitMutationService
) -> None:
    root = _repo(tmp_path)
    manager = GitSafety(
        root,
        worktree_parent=tmp_path / "tasks",
        principal=_principal(),
        mutation_service=service,
    )
    workspace = manager.create_worktree("task-merge")
    (workspace.path / "agent.txt").write_text("work\n", encoding="utf-8")
    head = git(workspace.path, "rev-parse", "HEAD").strip()
    manager.checkpoint("task-merge", "checkpoint", token=_token(signer, commit_sha=head))
    committed = git(workspace.path, "rev-parse", "HEAD").strip()

    unmerged = _evidence(signer, commit_sha=committed, kind="MERGED", merged_into="main")
    with pytest.raises(GitSafetyError, match="not merged"):
        manager.rollback("task-merge", evidence=unmerged)
    assert workspace.path.exists()

    git(root, "merge", "--no-ff", committed, "-m", "merge task")
    merged = _evidence(signer, commit_sha=committed, kind="MERGED", merged_into="main")
    manager.rollback("task-merge", evidence=merged)
    assert not workspace.path.exists()


def test_cleanup_with_expired_evidence_is_denied(
    tmp_path: Path, signer: Ed25519PrivateKey, service: TrustedGitMutationService
) -> None:
    root = _repo(tmp_path)
    manager = GitSafety(
        root,
        worktree_parent=tmp_path / "tasks",
        principal=_principal(),
        mutation_service=service,
    )
    workspace = manager.create_worktree("task-expired")
    head = git(workspace.path, "rev-parse", "HEAD").strip()
    expired = _evidence(
        signer,
        commit_sha=head,
        issued=datetime.now(UTC) - timedelta(hours=2),
        expires=datetime.now(UTC) - timedelta(hours=1),
    )
    with pytest.raises(GitSafetyError, match="not valid"):
        manager.rollback("task-expired", evidence=expired)
    assert workspace.path.exists()


def test_native_code_and_direct_subprocess_bypasses_are_denied() -> None:
    original_system = os.system
    with execution_boundary():
        with pytest.raises(NativeBypassDenied):
            importlib.import_module("ctypes")
        with pytest.raises(NativeBypassDenied):
            subprocess.run(  # noqa: S603
                [sys.executable, "-c", "print('bypass')"], check=False
            )
        assert os.system is _guarded_system
        with pytest.raises(NativeBypassDenied, match="os.system"):
            _guarded_system("exit 0")

    assert os.system is original_system
    assert importlib.import_module("ctypes") is not None


def test_exact_authorized_native_argv_is_permitted() -> None:
    argv = [sys.executable, "-c", "print('authorized')"]
    with native_execution_boundary(argv):
        completed = subprocess.run(  # noqa: S603
            argv, capture_output=True, text=True, check=False
        )
    assert completed.returncode == 0
    assert "authorized" in completed.stdout
