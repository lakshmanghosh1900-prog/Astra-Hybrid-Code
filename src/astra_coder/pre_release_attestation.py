"""Independent W9.5 pre-release environment and deployment-target attestation.

``ReleaseSignOffRequest.target_branch`` and ``release_target`` are declared
intent. They do not prove the checked-out local HEAD, the remote branch head or
the live deployment target. This module consumes observations gathered by the
deployment host (never by the sign-off requester) and verifies them against the
declared scope before any release step. Every failure is fail-closed and no
outcome authorizes release, Stage 17 or production.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, ValidationError, model_validator

from .discovery import Contract, Text
from .paths import configured_file
from .release_readiness import require_release_target
from .sign_off_attestation import (
    MAX_CLOCK_SKEW_SECONDS,
    SignOffVerification,
    canonical_timestamp,
    parse_canonical_timestamp,
)
from .synthesis import AgentId, Digest

CommitSha = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
_MAX_OBSERVED_PATHS = 256
_CONFLICT_CODES = frozenset({"DD", "AU", "UD", "UA", "DU", "AA", "UU"})
_MAX_EXTERNAL_JSON_BYTES = 1_000_000


class AttestationError(RuntimeError):
    """Observation collection or verification failed closed."""


def _sha256(payload: object) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return hashlib.sha256(encoded.encode()).hexdigest()


class LocalHeadObservation(Contract):
    """Local worktree facts collected with read-only git plumbing."""

    branch: str = Field(min_length=1, max_length=256)
    head: CommitSha
    base_anchor: CommitSha
    base_anchor_present: bool
    dirty_paths: tuple[Text, ...] = Field(default=(), max_length=_MAX_OBSERVED_PATHS)
    has_conflicts: bool
    observed_at: str

    @model_validator(mode="after")
    def canonical_observation(self) -> Self:
        parse_canonical_timestamp(self.observed_at)
        if len(set(self.dirty_paths)) != len(self.dirty_paths):
            raise ValueError("duplicate dirty path")
        return self


class RemoteHeadObservation(Contract):
    """Remote branch facts collected with ``git ls-remote`` by the host."""

    remote: str = Field(min_length=1, max_length=256)
    branch: str = Field(min_length=1, max_length=256)
    ref_sha: CommitSha
    expected_release_commit: CommitSha
    force_update_detected: bool
    observed_at: str

    @model_validator(mode="after")
    def canonical_observation(self) -> Self:
        parse_canonical_timestamp(self.observed_at)
        return self


class DeploymentObservation(Contract):
    """Deployment manifest, policy and runtime state observed on the host."""

    environment: str = Field(min_length=1, max_length=256)
    release_target: str
    manifest_digest: Digest
    kill_switch_enabled: bool
    runtime_healthy: bool
    container_healthy: bool
    sandbox_socket_available: bool
    observed_at: str

    @model_validator(mode="after")
    def canonical_observation(self) -> Self:
        require_release_target(self.release_target)
        parse_canonical_timestamp(self.observed_at)
        return self


class TargetAttestation(Contract):
    """Sealed bundle of the three independent pre-release observations."""

    version: Literal["W9.5-target/1"] = "W9.5-target/1"
    target_branch: str
    release_target: str
    expected_base_anchor: CommitSha
    expected_release_commit: CommitSha
    local: LocalHeadObservation
    remote: RemoteHeadObservation
    deployment: DeploymentObservation
    collected_by: AgentId
    attestation_digest: Digest
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def sealed(self) -> Self:
        require_release_target(self.target_branch)
        require_release_target(self.release_target)
        expected = _attestation_digest(self)
        if self.attestation_digest != expected:
            raise ValueError("target attestation digest mismatch")
        return self


def _attestation_digest(attestation: TargetAttestation) -> str:
    payload = attestation.model_dump(mode="json", exclude={"attestation_digest"})
    return _sha256(payload)


def build_target_attestation(
    *,
    target_branch: str,
    release_target: str,
    expected_base_anchor: str,
    expected_release_commit: str,
    local: LocalHeadObservation,
    remote: RemoteHeadObservation,
    deployment: DeploymentObservation,
    collected_by: str,
) -> TargetAttestation:
    """Seal independent observations; sealing is not an authorization."""
    provisional = TargetAttestation.model_construct(
        target_branch=require_release_target(target_branch),
        release_target=require_release_target(release_target),
        expected_base_anchor=expected_base_anchor,
        expected_release_commit=expected_release_commit,
        local=local,
        remote=remote,
        deployment=deployment,
        collected_by=collected_by,
        attestation_digest="0" * 64,
    )
    digest = _attestation_digest(provisional)
    return TargetAttestation(
        target_branch=provisional.target_branch,
        release_target=provisional.release_target,
        expected_base_anchor=expected_base_anchor,
        expected_release_commit=expected_release_commit,
        local=local,
        remote=remote,
        deployment=deployment,
        collected_by=collected_by,
        attestation_digest=digest,
    )


@dataclass(frozen=True)
class PreReleaseAttestationResult:
    """Deterministic result of the independent pre-release gate."""

    allowed: bool
    checks: dict[str, bool]
    blocking_reasons: tuple[str, ...]
    evaluated_at: str
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    def __post_init__(self) -> None:
        flags: tuple[tuple[str, object], ...] = (
            ("release_authorized", self.release_authorized),
            ("stage17_authorized", self.stage17_authorized),
            ("production_authorized", self.production_authorized),
        )
        for name, value in flags:
            if value is not False:
                raise ValueError(f"{name} must remain False")


def _fresh(observed_at: str, now: datetime, max_age_seconds: int) -> bool:
    observed = parse_canonical_timestamp(observed_at)
    age = (now - observed).total_seconds()
    return -MAX_CLOCK_SKEW_SECONDS <= age <= max_age_seconds


def verify_pre_release_target(
    attestation: TargetAttestation,
    *,
    expected_branch: str,
    expected_target: str,
    expected_base_anchor: str,
    expected_release_commit: str,
    expected_binding_digest: str,
    signature_verification: SignOffVerification | None,
    rollback_gate_status: str,
    now: datetime | None = None,
    max_age_seconds: int = 300,
) -> PreReleaseAttestationResult:
    """Cross-check observations against declared scope and release anchors.

    The gate never derives trust from ``target_branch``/``release_target``
    alone, but from the separately collected local, remote and deployment
    observations, the verified human signature and the executed rollback
    evidence.
    """
    reference = (now if now is not None else datetime.now(UTC)).astimezone(UTC)
    try:
        require_release_target(expected_branch)
        require_release_target(expected_target)
        validated = TargetAttestation.model_validate(attestation.model_dump(by_alias=True))
    except (ValueError, ValidationError):
        return PreReleaseAttestationResult(
            allowed=False,
            checks={"attestation_valid": False},
            blocking_reasons=("attestation_invalid",),
            evaluated_at=canonical_timestamp(reference),
        )
    checks = {
        "declared_scope": (
            validated.target_branch == expected_branch
            and validated.release_target == expected_target
        ),
        "local_branch": validated.local.branch == expected_branch,
        "local_head": validated.local.head == expected_release_commit,
        "base_anchor": (
            validated.local.base_anchor == expected_base_anchor
            and validated.expected_base_anchor == expected_base_anchor
            and validated.local.base_anchor_present
        ),
        "worktree_clean": (not validated.local.dirty_paths and not validated.local.has_conflicts),
        "remote_head": (
            validated.remote.branch == expected_branch
            and validated.remote.ref_sha == expected_release_commit
            and validated.remote.expected_release_commit == expected_release_commit
            and validated.remote.ref_sha == validated.local.head
            and not validated.remote.force_update_detected
        ),
        "deployment_target": validated.deployment.release_target == expected_target,
        "kill_switch_off": not validated.deployment.kill_switch_enabled,
        "runtime_healthy": (
            validated.deployment.runtime_healthy
            and validated.deployment.container_healthy
            and validated.deployment.sandbox_socket_available
        ),
        "observations_fresh": (
            _fresh(validated.local.observed_at, reference, max_age_seconds)
            and _fresh(validated.remote.observed_at, reference, max_age_seconds)
            and _fresh(validated.deployment.observed_at, reference, max_age_seconds)
        ),
        "human_signature": (
            signature_verification is not None
            and signature_verification.human_signature_verified
            and signature_verification.binding_digest == expected_binding_digest
            and signature_verification.target_branch == expected_branch
            and signature_verification.release_target == expected_target
        ),
        "rollback_executed": rollback_gate_status == "verified",
    }
    reasons: list[str] = []
    if not checks["declared_scope"]:
        reasons.append("scope_escape")
    if not checks["local_branch"] or not checks["local_head"]:
        reasons.append("head_mismatch")
    if not checks["base_anchor"]:
        reasons.append("base_anchor_missing")
    if not checks["worktree_clean"]:
        reasons.append("worktree_dirty")
    if not checks["remote_head"]:
        reasons.append("remote_head_mismatch")
    if not checks["deployment_target"]:
        reasons.append("deployment_target_mismatch")
    if not checks["kill_switch_off"]:
        reasons.append("kill_switch_enabled")
    if not checks["runtime_healthy"]:
        reasons.append("runtime_unhealthy")
    if not checks["observations_fresh"]:
        reasons.append("observation_stale")
    if not checks["human_signature"]:
        reasons.append("signature_not_verified")
    if not checks["rollback_executed"]:
        reasons.append("rollback_gate_blocked")
    return PreReleaseAttestationResult(
        allowed=all(checks.values()),
        checks=checks,
        blocking_reasons=tuple(reasons),
        evaluated_at=canonical_timestamp(reference),
    )


def _git(root: Path, *arguments: str) -> str:
    executable = shutil.which("git")
    if executable is None:
        raise AttestationError("git_unavailable")
    completed = subprocess.run(  # noqa: S603
        [executable, "-C", str(root), *arguments],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        raise AttestationError(completed.stderr.strip() or "git_failed")
    return completed.stdout


def _parse_porcelain(output: str) -> tuple[tuple[str, ...], bool]:
    dirty: list[str] = []
    conflicts = False
    for line in output.splitlines():
        if len(line) < 4:
            continue
        code = line[:2]
        if code in _CONFLICT_CODES:
            conflicts = True
        path = line[3:].strip()
        if " -> " in path:
            path = path.split(" -> ", 1)[1]
        if path:
            dirty.append(path)
    return tuple(sorted(dirty)), conflicts


def collect_local_head(
    root: Path,
    *,
    base_anchor: str,
    now: datetime | None = None,
) -> LocalHeadObservation:
    """Collect local branch, HEAD, anchor presence and worktree state read-only."""
    resolved = root.resolve(strict=True)
    branch = _git(resolved, "rev-parse", "--abbrev-ref", "HEAD").strip()
    head = _git(resolved, "rev-parse", "HEAD").strip()
    anchor_present = (
        subprocess.run(  # noqa: S603
            [
                shutil.which("git") or "git",
                "-C",
                str(resolved),
                "cat-file",
                "-e",
                f"{base_anchor}^{{commit}}",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        ).returncode
        == 0
    )
    dirty, conflicts = _parse_porcelain(_git(resolved, "status", "--porcelain=v1"))
    return LocalHeadObservation(
        branch=branch,
        head=head,
        base_anchor=base_anchor,
        base_anchor_present=anchor_present,
        dirty_paths=dirty,
        has_conflicts=conflicts,
        observed_at=canonical_timestamp(now if now is not None else datetime.now(UTC)),
    )


def collect_remote_head(
    root: Path,
    *,
    branch: str,
    expected_release_commit: str,
    remote: str = "origin",
    force_update_detected: bool = False,
    now: datetime | None = None,
) -> RemoteHeadObservation:
    """Collect the remote branch head without mutating the local repository."""
    resolved = root.resolve(strict=True)
    output = _git(resolved, "ls-remote", "--heads", remote, f"refs/heads/{branch}")
    ref_sha = ""
    for line in output.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == f"refs/heads/{branch}":
            ref_sha = parts[0]
    if not ref_sha:
        raise AttestationError("remote_branch_missing")
    return RemoteHeadObservation(
        remote=remote,
        branch=branch,
        ref_sha=ref_sha,
        expected_release_commit=expected_release_commit,
        force_update_detected=force_update_detected,
        observed_at=canonical_timestamp(now if now is not None else datetime.now(UTC)),
    )


_DEPLOYMENT_FIELDS = frozenset(
    {
        "environment",
        "release_target",
        "manifest_digest",
        "kill_switch_enabled",
        "runtime_healthy",
        "container_healthy",
        "sandbox_socket_available",
        "observed_at",
    }
)


def load_deployment_observation(
    path: str | Path,
    *,
    repo_root: Path,
) -> DeploymentObservation:
    """Load a host-owned deployment observation file outside the repository."""
    try:
        resolved = configured_file(path)
    except (OSError, ValueError):
        raise AttestationError("deployment_observation_unavailable") from None
    if resolved.is_relative_to(repo_root.resolve(strict=True)):
        raise AttestationError("deployment_observation_inside_repo")
    try:
        if not resolved.is_file() or resolved.stat().st_size > _MAX_EXTERNAL_JSON_BYTES:
            raise AttestationError("deployment_observation_unavailable")
        document = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise AttestationError("deployment_observation_invalid") from None
    if not isinstance(document, dict) or frozenset(document) != _DEPLOYMENT_FIELDS:
        raise AttestationError("deployment_observation_invalid")
    try:
        return DeploymentObservation.model_validate(document)
    except (ValueError, ValidationError):
        raise AttestationError("deployment_observation_invalid") from None
