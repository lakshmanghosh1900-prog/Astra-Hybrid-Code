"""W9.5 independent pre-release target attestation tests."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from astra_coder.pre_release_attestation import (
    AttestationError,
    DeploymentObservation,
    LocalHeadObservation,
    PreReleaseAttestationResult,
    RemoteHeadObservation,
    TargetAttestation,
    build_target_attestation,
    collect_local_head,
    collect_remote_head,
    load_deployment_observation,
    verify_pre_release_target,
)
from astra_coder.release_evidence import create_rollback_execution_record
from astra_coder.sign_off_attestation import canonical_timestamp
from w95_fixtures import (
    NOW,
    make_request,
    sign_for_request,
    verified_signature,
    write_signer_registry,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET = "stage13-control-plane"
HEAD = "1" * 40
BASE = "0" * 40
MANIFEST = "d" * 64
OBSERVED = "2026-12-16T11:59:30Z"
PREIMAGE = "a" * 64
POSTIMAGE = "b" * 64


def observations(
    *,
    branch: str = TARGET,
    head: str = HEAD,
    anchor: str = BASE,
    anchor_present: bool = True,
    dirty: tuple[str, ...] = (),
    conflicts: bool = False,
    remote_sha: str = HEAD,
    force_update: bool = False,
    release_target: str = TARGET,
    kill_switch: bool = False,
    runtime: bool = True,
    container: bool = True,
    socket: bool = True,
    observed_at: str = OBSERVED,
):
    local = LocalHeadObservation(
        branch=branch,
        head=head,
        base_anchor=anchor,
        base_anchor_present=anchor_present,
        dirty_paths=dirty,
        has_conflicts=conflicts,
        observed_at=observed_at,
    )
    remote = RemoteHeadObservation(
        remote="origin",
        branch=TARGET,
        ref_sha=remote_sha,
        expected_release_commit=HEAD,
        force_update_detected=force_update,
        observed_at=observed_at,
    )
    deployment = DeploymentObservation(
        environment="staging",
        release_target=release_target,
        manifest_digest=MANIFEST,
        kill_switch_enabled=kill_switch,
        runtime_healthy=runtime,
        container_healthy=container,
        sandbox_socket_available=socket,
        observed_at=observed_at,
    )
    return build_target_attestation(
        target_branch=TARGET,
        release_target=TARGET,
        expected_base_anchor=BASE,
        expected_release_commit=HEAD,
        local=local,
        remote=remote,
        deployment=deployment,
        collected_by="deploy-host",
    )


def gate(
    attestation: TargetAttestation,
    request,
    verification,
    *,
    expected_branch: str = TARGET,
    expected_target: str = TARGET,
    rollback: str = "verified",
):
    return verify_pre_release_target(
        attestation,
        expected_branch=expected_branch,
        expected_target=expected_target,
        expected_base_anchor=BASE,
        expected_release_commit=HEAD,
        expected_binding_digest=request.binding_digest,
        signature_verification=verification,
        rollback_gate_status=rollback,
        now=NOW,
        max_age_seconds=300,
    )


def test_independent_attestation_passes_and_never_authorizes(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    verification, _key, store, _signers = verified_signature(tmp_path, request)
    try:
        attestation = observations()
        assert attestation.release_authorized is False
        assert attestation.stage17_authorized is False
        assert attestation.production_authorized is False
        result = gate(attestation, request, verification)
        assert result.allowed is True
        assert all(result.checks.values())
        assert result.blocking_reasons == ()
        assert result.release_authorized is False
        assert result.stage17_authorized is False
        assert result.production_authorized is False
        assert TargetAttestation.model_validate_json(attestation.canonical()) == attestation
    finally:
        store.close()


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("release_authorized", True),
        ("stage17_authorized", True),
        ("production_authorized", True),
        ("release_authorized", 1),
        ("stage17_authorized", "true"),
        ("production_authorized", 0),
    ),
)
def test_pre_release_result_rejects_non_false_authorization_flags(field: str, value: Any) -> None:
    with pytest.raises(ValueError, match="must remain False"):
        PreReleaseAttestationResult(
            allowed=True,
            checks={"declared_scope": True},
            blocking_reasons=(),
            evaluated_at=OBSERVED,
            **{field: value},
        )


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    (
        ({"branch": "other-branch"}, "head_mismatch"),
        ({"head": "2" * 40}, "head_mismatch"),
        ({"anchor_present": False}, "base_anchor_missing"),
        ({"anchor": "3" * 40}, "base_anchor_missing"),
        ({"dirty": ("reports/dirty.md",)}, "worktree_dirty"),
        ({"conflicts": True}, "worktree_dirty"),
        ({"remote_sha": "4" * 40}, "remote_head_mismatch"),
        ({"force_update": True}, "remote_head_mismatch"),
        ({"kill_switch": True}, "kill_switch_enabled"),
        ({"runtime": False}, "runtime_unhealthy"),
        ({"container": False}, "runtime_unhealthy"),
        ({"socket": False}, "runtime_unhealthy"),
        ({"observed_at": "2026-12-16T11:00:00Z"}, "observation_stale"),
    ),
)
def test_local_remote_and_deployment_failures_are_fail_closed(
    tmp_path: Path, kwargs: dict[str, Any], reason: str
) -> None:
    request = make_request(tmp_path / "request")
    verification, _key, store, _signers = verified_signature(tmp_path, request)
    try:
        result = gate(observations(**kwargs), request, verification)
        assert result.allowed is False
        assert reason in result.blocking_reasons
        assert result.release_authorized is False
    finally:
        store.close()


def test_signature_and_rollback_gate_are_required(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    verification, _key, store, _signers = verified_signature(tmp_path, request)
    try:
        missing = gate(observations(), request, None)
        assert missing.allowed is False
        assert "signature_not_verified" in missing.blocking_reasons

        wrong_binding = gate(
            observations(), request, replace(verification, binding_digest="0" * 64)
        )
        assert wrong_binding.allowed is False
        assert "signature_not_verified" in wrong_binding.blocking_reasons

        wrong_scope = gate(observations(), request, replace(verification, release_target="main"))
        assert wrong_scope.allowed is False
        assert "signature_not_verified" in wrong_scope.blocking_reasons

        blocked_rollback = gate(observations(), request, verification, rollback="blocked")
        assert blocked_rollback.allowed is False
        assert "rollback_gate_blocked" in blocked_rollback.blocking_reasons
    finally:
        store.close()


def test_tampered_attestation_and_declared_scope_only_are_insufficient(
    tmp_path: Path,
) -> None:
    request = make_request(tmp_path / "request")
    verification, _key, store, _signers = verified_signature(tmp_path, request)
    try:
        forged = observations().model_copy(update={"expected_release_commit": "5" * 40})
        result = gate(forged, request, verification)
        assert result.allowed is False
        assert result.blocking_reasons == ("attestation_invalid",)

        result = gate(observations(), request, verification, expected_branch="main")
        assert result.allowed is False
        assert "attestation_invalid" in result.blocking_reasons

        escaped = observations().model_copy(
            update={
                "deployment": observations().deployment.model_copy(
                    update={"release_target": "main"}
                )
            }
        )
        result = gate(escaped, request, verification)
        assert result.allowed is False
        assert "attestation_invalid" in result.blocking_reasons
    finally:
        store.close()


def test_deployment_observation_must_be_external_and_strict(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    document = {
        "environment": "staging",
        "release_target": TARGET,
        "manifest_digest": MANIFEST,
        "kill_switch_enabled": False,
        "runtime_healthy": True,
        "container_healthy": True,
        "sandbox_socket_available": True,
        "observed_at": OBSERVED,
    }
    external = tmp_path / "deploy.json"
    external.write_text(json.dumps(document), encoding="utf-8")
    loaded = load_deployment_observation(external, repo_root=repo)
    assert loaded.release_target == TARGET

    inside = repo / "deploy.json"
    inside.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(AttestationError, match="deployment_observation_inside_repo"):
        load_deployment_observation(inside, repo_root=repo)

    extra = dict(document)
    extra["sneaky"] = True
    external.write_text(json.dumps(extra), encoding="utf-8")
    with pytest.raises(AttestationError, match="deployment_observation_invalid"):
        load_deployment_observation(external, repo_root=repo)

    bad = dict(document)
    bad["kill_switch_enabled"] = "false"
    external.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(AttestationError, match="deployment_observation_invalid"):
        load_deployment_observation(external, repo_root=repo)


pytestmark_git = pytest.mark.skipif(shutil.which("git") is None, reason="git unavailable")


def _git(root: Path, *arguments: str) -> str:
    git = shutil.which("git")
    assert git is not None
    completed = subprocess.run(  # noqa: S603
        [git, *arguments], cwd=root, capture_output=True, text=True, check=True
    )
    return completed.stdout.strip()


@pytestmark_git
def test_git_collectors_observe_branch_head_anchor_and_remote(tmp_path: Path) -> None:
    root = tmp_path / "work"
    root.mkdir()
    _git(root, "init")
    _git(root, "config", "user.email", "audit@example.invalid")
    _git(root, "config", "user.name", "Audit")
    (root / "app.py").write_text("print('ok')\n", encoding="utf-8")
    _git(root, "add", "app.py")
    _git(root, "commit", "-m", "initial")
    _git(root, "checkout", "-b", TARGET)
    head = _git(root, "rev-parse", "HEAD")

    local = collect_local_head(root, base_anchor=head, now=NOW)
    assert local.branch == TARGET
    assert local.head == head
    assert local.base_anchor_present is True
    assert local.dirty_paths == ()
    assert local.has_conflicts is False

    (root / "untracked.txt").write_text("dirty\n", encoding="utf-8")
    dirty = collect_local_head(root, base_anchor=head, now=NOW)
    assert "untracked.txt" in dirty.dirty_paths

    bare = tmp_path / "remote.git"
    bare.mkdir()
    _git(bare, "init", "--bare")
    _git(root, "remote", "add", "origin", str(bare))
    _git(root, "push", "-u", "origin", TARGET)
    remote = collect_remote_head(root, branch=TARGET, expected_release_commit=head, now=NOW)
    assert remote.ref_sha == head
    assert remote.branch == TARGET
    assert remote.force_update_detected is False


@pytestmark_git
def test_git_collector_detects_merge_conflicts(tmp_path: Path) -> None:
    root = tmp_path / "conflict"
    root.mkdir()
    _git(root, "init")
    _git(root, "config", "user.email", "audit@example.invalid")
    _git(root, "config", "user.name", "Audit")
    (root / "file.txt").write_text("base\n", encoding="utf-8")
    _git(root, "add", "file.txt")
    _git(root, "commit", "-m", "base")
    base_branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    _git(root, "checkout", "-b", "side")
    (root / "file.txt").write_text("side\n", encoding="utf-8")
    _git(root, "commit", "-am", "side")
    _git(root, "checkout", base_branch)
    (root / "file.txt").write_text("main\n", encoding="utf-8")
    _git(root, "commit", "-am", "main")
    subprocess.run(  # noqa: S603
        [shutil.which("git") or "git", "merge", "side"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    local = collect_local_head(root, base_anchor=_git(root, "rev-parse", "HEAD"), now=NOW)
    assert local.has_conflicts is True
    assert local.dirty_paths


def test_anchor_and_scope_schema_are_strict() -> None:
    with pytest.raises(ValidationError):
        observations(anchor="not-a-sha")
    with pytest.raises(ValidationError):
        DeploymentObservation(
            environment="staging",
            release_target=TARGET,
            manifest_digest="short",
            kill_switch_enabled=False,
            runtime_healthy=True,
            container_healthy=True,
            sandbox_socket_available=True,
            observed_at=OBSERVED,
        )
    with pytest.raises(ValidationError):
        observations(observed_at=NOW.isoformat())


def _run_cli(*arguments: str) -> subprocess.CompletedProcess[str]:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(REPO_ROOT / "src")
    return subprocess.run(  # noqa: S603
        [sys.executable, str(REPO_ROOT / "scripts" / "w95_evidence.py"), *arguments],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
        timeout=120,
    )


def test_cli_verify_target_requires_signature_and_executed_rollback(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    now = datetime.now(UTC)
    key = Ed25519PrivateKey.generate()
    registry = write_signer_registry(tmp_path / "trust" / "signers.json", key)
    sign_off = sign_for_request(
        request,
        key,
        issued_at=now - timedelta(minutes=1),
        expires_at=now + timedelta(hours=1),
    )
    sign_off_path = tmp_path / "sign-off.json"
    sign_off_path.write_text(sign_off.canonical() + "\n", encoding="utf-8")
    attestation_path = tmp_path / "attestation.json"
    attestation_path.write_text(
        observations(observed_at=canonical_timestamp(now)).canonical() + "\n",
        encoding="utf-8",
    )
    request_path = tmp_path / "request.json"
    request_path.write_text(request.canonical() + "\n", encoding="utf-8")
    common = (
        "verify-target",
        "--request",
        str(request_path),
        "--attestation",
        str(attestation_path),
        "--branch",
        TARGET,
        "--release-target",
        TARGET,
        "--base-anchor",
        BASE,
        "--release-commit",
        HEAD,
        "--anchor-commit",
        BASE,
        "--max-age-seconds",
        "3600",
        "--repo-root",
        str(tmp_path / "repo"),
    )

    blocked = _run_cli(*common)
    assert blocked.returncode == 1
    payload = json.loads(blocked.stdout)
    assert payload["allowed"] is False
    assert "signature_not_verified" in payload["blocking_reasons"]
    assert "rollback_gate_blocked" in payload["blocking_reasons"]
    assert payload["release_authorized"] is False

    execution = create_rollback_execution_record(
        request,
        operation_id="rb-cli",
        preimage_sha256=PREIMAGE,
        postimage_sha256=POSTIMAGE,
        recovered_sha256=PREIMAGE,
        executed_at=now - timedelta(minutes=5),
        executed_by="ops",
        verifier="auditor",
        verification_status="passed",
    )
    execution_path = tmp_path / "rollback.json"
    execution_path.write_text(execution.canonical() + "\n", encoding="utf-8")

    allowed = _run_cli(
        *common,
        "--sign-off",
        str(sign_off_path),
        "--trust",
        str(registry),
        "--nonce-db",
        str(tmp_path / "nonces.db"),
        "--rollback-execution",
        str(execution_path),
    )
    assert allowed.returncode == 0, allowed.stderr
    payload = json.loads(allowed.stdout)
    assert payload["allowed"] is True
    assert payload["rollback_gate"] == "verified"
    assert payload["release_authorized"] is False
    assert payload["stage17_authorized"] is False
    assert payload["production_authorized"] is False
