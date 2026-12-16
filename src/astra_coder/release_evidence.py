"""W9.5 evidence manifest, rollback execution gate and post-release evidence.

Three independent evidence problems are addressed here, each with its own
fail-closed gate:

* a canonical evidence manifest that stores the scope-bound sign-off digest set
  and re-computes every digest and asset hash;
* a rollback gate that distinguishes scheduler planning from an executed and
  independently verified rollback/recovery record;
* a post-release smoke and ledger record that appends hashes only to the
  hash-chained ``W9_RELEASE`` ledger after all gates pass.

No function authorizes release, Stage 17 or production.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Literal, NoReturn, Self

from pydantic import Field, ValidationError, model_validator

from .audit_ledger import AuditLedger
from .auth import require_authenticated
from .discovery import Contract, Text
from .paths import contained_path
from .policy import Action, Actor, PolicyEngine, Role
from .release_readiness import (
    DEFAULT_RELEASE_TARGET,
    ReleaseSignOffRequest,
    release_sign_off_binding,
    require_release_target,
)
from .runtime import RiskTier
from .sign_off_attestation import (
    MAX_CLOCK_SKEW_SECONDS,
    SignOffVerification,
    canonical_timestamp,
    parse_canonical_timestamp,
)
from .synthesis import AgentId, Digest
from .tools import ToolResult

_LEDGER_EVENT_TYPE = "W9_RELEASE"
_ANCHOR_REF = "w7-baseline-safety-snapshot"
_OPERATION_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_CHECK_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_MAX_SMOKE_CHECKS = 64
_MAX_MANIFEST_BYTES = 1_000_000


class EvidenceError(ValueError):
    """Evidence verification failed closed with a stable machine code."""


def _fail(code: str) -> NoReturn:
    raise EvidenceError(code)


def _sha256(payload: object) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return hashlib.sha256(encoded.encode()).hexdigest()


def _relative_asset_path(value: str) -> str:
    path = PurePosixPath(value)
    if (
        not value
        or value != value.strip()
        or "\\" in value
        or ":" in value
        or path.is_absolute()
        or str(path) != value
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise ValueError("invalid asset path")
    return value


class ReleaseScope(Contract):
    """The declared and attested release scope."""

    target_branch: str
    release_target: str

    @model_validator(mode="after")
    def approved(self) -> Self:
        require_release_target(self.target_branch)
        require_release_target(self.release_target)
        return self


class SignOffDigestSet(Contract):
    """The four digests sealed by a W9.5 sign-off request."""

    package_digest: Digest
    chain_digest: Digest
    verification_digest: Digest
    binding_digest: Digest
    decision_owner: Text
    requested_by: AgentId


class FileAsset(Contract):
    """One repository file whose bytes are bound by SHA-256 and size."""

    path: str
    sha256: Digest
    size: int = Field(ge=0, le=10**12, strict=True)

    @model_validator(mode="after")
    def relative(self) -> Self:
        _relative_asset_path(self.path)
        return self


class GitAnchor(Contract):
    """An immutable git anchor referenced by the evidence."""

    ref: str = Field(min_length=1, max_length=256)
    commit: str = Field(pattern=r"^[0-9a-f]{40}$")

    @model_validator(mode="after")
    def canonical_ref(self) -> Self:
        if self.ref != _ANCHOR_REF:
            raise ValueError("unapproved snapshot anchor")
        return self


class AuditReference(Contract):
    """A digest recorded by the independent read-only audit.

    The original audit did not retain the candidate payload behind its binding
    digest, so the reference is retained for reconciliation but is explicitly
    not reproducible and never substitutes for the sealed digest set.
    """

    source: Literal["independent-read-only-audit"] = "independent-read-only-audit"
    binding_digest: Digest
    reproducible: Literal[False] = False
    note: Text


class EvidenceManifest(Contract):
    """Canonical W9.5 evidence manifest with deterministic recomputation."""

    version: Literal["W9.5-evidence/1"] = "W9.5-evidence/1"
    scope: ReleaseScope
    digests: SignOffDigestSet
    request_digest: Digest
    assets: tuple[FileAsset, ...] = Field(min_length=1, max_length=64)
    assets_binding: Digest
    snapshot_anchor: GitAnchor
    audit_reference: AuditReference | None = None
    manifest_digest: Digest
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def sealed(self) -> Self:
        if tuple(sorted(self.assets, key=lambda asset: asset.path)) != self.assets:
            raise ValueError("evidence assets must be sorted")
        if len({asset.path for asset in self.assets}) != len(self.assets):
            raise ValueError("duplicate evidence asset")
        if self.assets_binding != _assets_binding(self.assets):
            raise ValueError("evidence assets binding mismatch")
        expected_binding = release_sign_off_binding(
            self.digests.package_digest,
            self.digests.chain_digest,
            self.digests.verification_digest,
            self.digests.decision_owner,
            self.digests.requested_by,
            self.scope.target_branch,
            self.scope.release_target,
        )
        if self.digests.binding_digest != expected_binding:
            raise ValueError("evidence binding mismatch")
        if self.manifest_digest != _manifest_digest(self):
            raise ValueError("evidence manifest digest mismatch")
        return self


def _assets_binding(assets: tuple[FileAsset, ...]) -> str:
    return _sha256([[asset.path, asset.sha256, asset.size] for asset in assets])


def _manifest_digest(manifest: EvidenceManifest) -> str:
    return _sha256(manifest.model_dump(mode="json", exclude={"manifest_digest"}))


def build_evidence_manifest(
    request: ReleaseSignOffRequest,
    *,
    root: Path,
    asset_paths: tuple[str, ...],
    snapshot_anchor: GitAnchor,
    audit_reference: AuditReference | None = None,
) -> EvidenceManifest:
    """Hash the referenced assets and seal the current sign-off digest set."""
    validated = ReleaseSignOffRequest.model_validate(request.model_dump(by_alias=True))
    resolved_root = root.resolve(strict=True)
    if len(set(asset_paths)) != len(asset_paths):
        _fail("evidence_assets_duplicate")
    assets: list[FileAsset] = []
    for relative in asset_paths:
        try:
            _relative_asset_path(relative)
        except ValueError:
            _fail("evidence_asset_invalid")
        try:
            target = contained_path(resolved_root, relative)
        except (OSError, ValueError):
            _fail("evidence_asset_invalid")
        if not target.is_file():
            _fail("evidence_asset_missing")
        data = target.read_bytes()
        assets.append(
            FileAsset(path=relative, sha256=hashlib.sha256(data).hexdigest(), size=len(data))
        )
    ordered = tuple(sorted(assets, key=lambda asset: asset.path))
    scope = ReleaseScope(
        target_branch=validated.target_branch,
        release_target=validated.release_target,
    )
    digests = SignOffDigestSet(
        package_digest=validated.package_digest,
        chain_digest=validated.chain_digest,
        verification_digest=validated.verification_digest,
        binding_digest=validated.binding_digest,
        decision_owner=validated.decision_owner,
        requested_by=validated.requested_by,
    )
    assets_binding = _assets_binding(ordered)
    provisional = EvidenceManifest.model_construct(
        scope=scope,
        digests=digests,
        request_digest=validated.digest(),
        assets=ordered,
        assets_binding=assets_binding,
        snapshot_anchor=snapshot_anchor,
        audit_reference=audit_reference,
        manifest_digest="0" * 64,
    )
    return EvidenceManifest(
        scope=scope,
        digests=digests,
        request_digest=validated.digest(),
        assets=ordered,
        assets_binding=assets_binding,
        snapshot_anchor=snapshot_anchor,
        audit_reference=audit_reference,
        manifest_digest=_manifest_digest(provisional),
    )


def verify_evidence_manifest(
    manifest: EvidenceManifest,
    *,
    root: Path,
    anchor_present: bool,
    expected_target_branch: str = DEFAULT_RELEASE_TARGET,
    expected_release_target: str = DEFAULT_RELEASE_TARGET,
) -> EvidenceManifest:
    """Recompute every manifest digest and asset hash; fail closed on drift."""
    try:
        validated = EvidenceManifest.model_validate(manifest.model_dump(by_alias=True))
        require_release_target(expected_target_branch)
        require_release_target(expected_release_target)
    except (ValueError, ValidationError):
        _fail("evidence_manifest_invalid")
    if (
        validated.scope.target_branch != expected_target_branch
        or validated.scope.release_target != expected_release_target
    ):
        _fail("evidence_scope_mismatch")
    if not anchor_present:
        _fail("evidence_anchor_missing")
    resolved_root = root.resolve(strict=True)
    for asset in validated.assets:
        try:
            target = contained_path(resolved_root, asset.path)
        except (OSError, ValueError):
            _fail("evidence_asset_mismatch")
        if not target.is_file():
            _fail("evidence_asset_mismatch")
        data = target.read_bytes()
        if hashlib.sha256(data).hexdigest() != asset.sha256 or len(data) != asset.size:
            _fail("evidence_asset_mismatch")
    if validated.assets_binding != _assets_binding(validated.assets):
        _fail("evidence_binding_mismatch")
    expected_binding = release_sign_off_binding(
        validated.digests.package_digest,
        validated.digests.chain_digest,
        validated.digests.verification_digest,
        validated.digests.decision_owner,
        validated.digests.requested_by,
        validated.scope.target_branch,
        validated.scope.release_target,
    )
    if validated.digests.binding_digest != expected_binding:
        _fail("evidence_binding_mismatch")
    if validated.manifest_digest != _manifest_digest(validated):
        _fail("evidence_manifest_digest_mismatch")
    return validated


def verify_manifest_against_request(
    manifest: EvidenceManifest, request: ReleaseSignOffRequest
) -> EvidenceManifest:
    """Bind a manifest to the exact sign-off request it claims to evidence."""
    try:
        validated = EvidenceManifest.model_validate(manifest.model_dump(by_alias=True))
        validated_request = ReleaseSignOffRequest.model_validate(request.model_dump(by_alias=True))
    except (ValueError, ValidationError):
        _fail("evidence_manifest_invalid")
    if (
        validated.digests.package_digest != validated_request.package_digest
        or validated.digests.chain_digest != validated_request.chain_digest
        or validated.digests.verification_digest != validated_request.verification_digest
        or validated.digests.binding_digest != validated_request.binding_digest
        or validated.digests.decision_owner != validated_request.decision_owner
        or validated.digests.requested_by != validated_request.requested_by
        or validated.scope.target_branch != validated_request.target_branch
        or validated.scope.release_target != validated_request.release_target
        or validated.request_digest != validated_request.digest()
    ):
        _fail("evidence_request_mismatch")
    return validated


def audit_reference_status(manifest: EvidenceManifest) -> Literal["match", "drift", "absent"]:
    """Report whether the sealed binding matches the retained audit reference."""
    if manifest.audit_reference is None:
        return "absent"
    if manifest.audit_reference.binding_digest == manifest.digests.binding_digest:
        return "match"
    return "drift"


def write_evidence_manifest(path: Path, manifest: EvidenceManifest) -> None:
    """Write the canonical manifest, creating only its parent directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(manifest.canonical() + "\n", encoding="utf-8")


def read_evidence_manifest(path: Path) -> EvidenceManifest:
    if not path.is_file() or path.stat().st_size > _MAX_MANIFEST_BYTES:
        _fail("evidence_manifest_invalid")
    try:
        return EvidenceManifest.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, ValidationError):
        _fail("evidence_manifest_invalid")


class RollbackCheckpointEvidence(Contract):
    """One planned rollback checkpoint copied from the approved task graph."""

    task_id: str = Field(min_length=1, max_length=128)
    wave: int = Field(ge=1, le=999, strict=True)
    checkpoint: Text
    owner: Text
    verification: Text


class RollbackPlanningEvidence(Contract):
    """Planning-only evidence; never proof that a rollback executed."""

    version: Literal["W9.5-rollback-plan/1"] = "W9.5-rollback-plan/1"
    graph_digest: Digest
    snapshot_anchor: GitAnchor
    checkpoints: tuple[RollbackCheckpointEvidence, ...] = Field(min_length=1, max_length=100)
    owner: Text
    verification: Text
    planning_binding: Digest

    @model_validator(mode="after")
    def sealed(self) -> Self:
        if self.planning_binding != _planning_binding(self.graph_digest, self):
            raise ValueError("rollback planning binding mismatch")
        return self


def _planning_binding(graph_digest: str, planning: RollbackPlanningEvidence) -> str:
    return _sha256(
        [
            graph_digest,
            planning.snapshot_anchor.model_dump(mode="json"),
            planning.owner,
            planning.verification,
            [checkpoint.model_dump(mode="json") for checkpoint in planning.checkpoints],
        ]
    )


def build_rollback_planning(
    request: ReleaseSignOffRequest,
    *,
    snapshot_anchor: GitAnchor,
) -> RollbackPlanningEvidence:
    """Extract scheduler rollback checkpoints as planning evidence only."""
    validated = ReleaseSignOffRequest.model_validate(request.model_dump(by_alias=True))
    graph = validated.package.verification.report.bridge.code_review.bundle.plan.graph
    if graph.digest() != validated.package.provenance.graph_digest:
        _fail("rollback_planning_mismatch")
    checkpoints = tuple(
        RollbackCheckpointEvidence(
            task_id=checkpoint.task_id,
            wave=checkpoint.wave,
            checkpoint=checkpoint.checkpoint,
            owner=checkpoint.owner,
            verification=checkpoint.verification,
        )
        for checkpoint in graph.rollback_checkpoints
    )
    provisional = RollbackPlanningEvidence.model_construct(
        graph_digest=graph.digest(),
        snapshot_anchor=snapshot_anchor,
        checkpoints=checkpoints,
        owner=graph.rollback_owner,
        verification=graph.rollback_verification,
        planning_binding="0" * 64,
    )
    binding = _planning_binding(graph.digest(), provisional)
    return RollbackPlanningEvidence(
        graph_digest=graph.digest(),
        snapshot_anchor=snapshot_anchor,
        checkpoints=checkpoints,
        owner=graph.rollback_owner,
        verification=graph.rollback_verification,
        planning_binding=binding,
    )


class RollbackExecutionRecord(Contract):
    """Executed rollback and recovery evidence, independently verified."""

    version: Literal["W9.5-rollback-execution/1"] = "W9.5-rollback-execution/1"
    operation_id: str = Field(min_length=1, max_length=128)
    package_digest: Digest
    chain_digest: Digest
    binding_digest: Digest
    scope: ReleaseScope
    preimage_sha256: Digest
    postimage_sha256: Digest
    recovered_sha256: Digest
    executed_at: str
    executed_by: AgentId
    verifier: AgentId
    verification_status: Literal["passed", "failed"]
    record_digest: Digest

    @model_validator(mode="after")
    def sealed(self) -> Self:
        if not _OPERATION_PATTERN.fullmatch(self.operation_id):
            raise ValueError("invalid rollback operation id")
        parse_canonical_timestamp(self.executed_at)
        if self.executed_by == self.verifier:
            raise ValueError("rollback execution requires an independent verifier")
        if self.verification_status == "passed" and self.recovered_sha256 != self.preimage_sha256:
            raise ValueError("rollback recovery mismatch")
        if self.record_digest != _rollback_record_digest(self):
            raise ValueError("rollback record digest mismatch")
        return self


def _rollback_record_digest(record: RollbackExecutionRecord) -> str:
    return _sha256(record.model_dump(mode="json", exclude={"record_digest"}))


def create_rollback_execution_record(
    request: ReleaseSignOffRequest,
    *,
    operation_id: str,
    preimage_sha256: str,
    postimage_sha256: str,
    recovered_sha256: str,
    executed_at: datetime,
    executed_by: str,
    verifier: str,
    verification_status: Literal["passed", "failed"],
) -> RollbackExecutionRecord:
    """Seal an executed rollback record; sealing does not imply success."""
    validated = ReleaseSignOffRequest.model_validate(request.model_dump(by_alias=True))
    provisional = RollbackExecutionRecord.model_construct(
        operation_id=operation_id,
        package_digest=validated.package_digest,
        chain_digest=validated.chain_digest,
        binding_digest=validated.binding_digest,
        scope=ReleaseScope(
            target_branch=validated.target_branch,
            release_target=validated.release_target,
        ),
        preimage_sha256=preimage_sha256,
        postimage_sha256=postimage_sha256,
        recovered_sha256=recovered_sha256,
        executed_at=canonical_timestamp(executed_at),
        executed_by=executed_by,
        verifier=verifier,
        verification_status=verification_status,
        record_digest="0" * 64,
    )
    return RollbackExecutionRecord(
        operation_id=operation_id,
        package_digest=validated.package_digest,
        chain_digest=validated.chain_digest,
        binding_digest=validated.binding_digest,
        scope=provisional.scope,
        preimage_sha256=preimage_sha256,
        postimage_sha256=postimage_sha256,
        recovered_sha256=recovered_sha256,
        executed_at=provisional.executed_at,
        executed_by=executed_by,
        verifier=verifier,
        verification_status=verification_status,
        record_digest=_rollback_record_digest(provisional),
    )


class RollbackGateResult(Contract):
    """Separate rollback gate: planning alone stays blocked."""

    version: Literal["W9.5-rollback-gate/1"] = "W9.5-rollback-gate/1"
    status: Literal["blocked", "verified"]
    planning_binding: Digest
    execution_binding: Digest | None = None
    blocking_reasons: tuple[Text, ...] = Field(default=(), max_length=32)
    evaluated_at: str
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def consistent(self) -> Self:
        parse_canonical_timestamp(self.evaluated_at)
        if (self.status == "verified") != (not self.blocking_reasons):
            raise ValueError("rollback gate status mismatch")
        if self.status == "verified" and self.execution_binding is None:
            raise ValueError("rollback gate execution missing")
        return self


def evaluate_rollback_gate(
    request: ReleaseSignOffRequest,
    planning: RollbackPlanningEvidence,
    execution: RollbackExecutionRecord | None = None,
    *,
    now: datetime | None = None,
) -> RollbackGateResult:
    """Fail closed unless planning matches and execution/recovery is verified."""
    reference = (now if now is not None else datetime.now(UTC)).astimezone(UTC)
    try:
        validated_request = ReleaseSignOffRequest.model_validate(request.model_dump(by_alias=True))
        validated_planning = RollbackPlanningEvidence.model_validate(
            planning.model_dump(by_alias=True)
        )
    except (ValueError, ValidationError):
        return RollbackGateResult(
            status="blocked",
            planning_binding="0" * 64,
            blocking_reasons=("rollback_planning_invalid",),
            evaluated_at=canonical_timestamp(reference),
        )
    reasons: list[str] = []
    expected_planning = build_rollback_planning(
        validated_request,
        snapshot_anchor=validated_planning.snapshot_anchor,
    )
    if validated_planning != expected_planning:
        reasons.append("rollback_planning_mismatch")
    if execution is None:
        reasons.append("rollback_execution_missing")
        return RollbackGateResult(
            status="blocked",
            planning_binding=validated_planning.planning_binding,
            blocking_reasons=tuple(reasons),
            evaluated_at=canonical_timestamp(reference),
        )
    try:
        validated_execution = RollbackExecutionRecord.model_validate(
            execution.model_dump(by_alias=True)
        )
    except (ValueError, ValidationError):
        reasons.append("rollback_execution_invalid")
        return RollbackGateResult(
            status="blocked",
            planning_binding=validated_planning.planning_binding,
            blocking_reasons=tuple(reasons),
            evaluated_at=canonical_timestamp(reference),
        )
    if (
        validated_execution.package_digest != validated_request.package_digest
        or validated_execution.chain_digest != validated_request.chain_digest
        or validated_execution.binding_digest != validated_request.binding_digest
        or validated_execution.scope.target_branch != validated_request.target_branch
        or validated_execution.scope.release_target != validated_request.release_target
    ):
        reasons.append("rollback_execution_mismatch")
    if validated_execution.verification_status != "passed":
        reasons.append("rollback_execution_failed")
    if validated_execution.postimage_sha256 == validated_execution.preimage_sha256:
        reasons.append("rollback_execution_noop")
    executed_at = parse_canonical_timestamp(validated_execution.executed_at)
    if executed_at > reference + timedelta(seconds=MAX_CLOCK_SKEW_SECONDS):
        reasons.append("rollback_timestamp_invalid")
    if reasons:
        return RollbackGateResult(
            status="blocked",
            planning_binding=validated_planning.planning_binding,
            execution_binding=validated_execution.record_digest,
            blocking_reasons=tuple(reasons),
            evaluated_at=canonical_timestamp(reference),
        )
    return RollbackGateResult(
        status="verified",
        planning_binding=validated_planning.planning_binding,
        execution_binding=validated_execution.record_digest,
        evaluated_at=canonical_timestamp(reference),
    )


class SmokeCheck(Contract):
    """One health smoke check with its own evidence digest."""

    name: str
    passed: bool
    evidence_digest: Digest

    @model_validator(mode="after")
    def named(self) -> Self:
        if not _CHECK_NAME_PATTERN.fullmatch(self.name):
            raise ValueError("invalid smoke check name")
        return self


class PostReleaseSmokeResult(Contract):
    """Post-release health evidence bound to the released sign-off request."""

    version: Literal["W9.5-smoke/1"] = "W9.5-smoke/1"
    environment: str = Field(min_length=1, max_length=256)
    target_branch: str
    release_target: str
    package_digest: Digest
    chain_digest: Digest
    binding_digest: Digest
    observed_at: str
    checks: tuple[SmokeCheck, ...] = Field(min_length=1, max_length=_MAX_SMOKE_CHECKS)
    result_digest: Digest
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def sealed(self) -> Self:
        require_release_target(self.target_branch)
        require_release_target(self.release_target)
        parse_canonical_timestamp(self.observed_at)
        if len({check.name for check in self.checks}) != len(self.checks):
            raise ValueError("duplicate smoke check")
        if self.result_digest != _smoke_digest(self):
            raise ValueError("smoke result digest mismatch")
        return self


def _smoke_digest(smoke: PostReleaseSmokeResult) -> str:
    return _sha256(smoke.model_dump(mode="json", exclude={"result_digest"}))


def seal_post_release_smoke(
    request: ReleaseSignOffRequest,
    *,
    environment: str,
    checks: tuple[SmokeCheck, ...],
    observed_at: datetime,
) -> PostReleaseSmokeResult:
    validated = ReleaseSignOffRequest.model_validate(request.model_dump(by_alias=True))
    provisional = PostReleaseSmokeResult.model_construct(
        environment=environment,
        target_branch=validated.target_branch,
        release_target=validated.release_target,
        package_digest=validated.package_digest,
        chain_digest=validated.chain_digest,
        binding_digest=validated.binding_digest,
        observed_at=canonical_timestamp(observed_at),
        checks=checks,
        result_digest="0" * 64,
    )
    return PostReleaseSmokeResult(
        environment=environment,
        target_branch=validated.target_branch,
        release_target=validated.release_target,
        package_digest=validated.package_digest,
        chain_digest=validated.chain_digest,
        binding_digest=validated.binding_digest,
        observed_at=provisional.observed_at,
        checks=checks,
        result_digest=_smoke_digest(provisional),
    )


class ReleaseLedgerEvent(Contract):
    """Redacted final release event for the hash-chained W9_RELEASE ledger."""

    version: Literal["W9.5-release-event/1"] = "W9.5-release-event/1"
    event_type: Literal["W9_RELEASE"] = "W9_RELEASE"
    outcome: Literal["released"] = "released"
    package_digest: Digest
    chain_digest: Digest
    binding_digest: Digest
    request_digest: Digest
    smoke_result_digest: Digest
    attestation_digest: Digest
    rollback_binding: Digest
    target_branch: str
    release_target: str
    occurred_at: str
    event_digest: Digest
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def sealed(self) -> Self:
        require_release_target(self.target_branch)
        require_release_target(self.release_target)
        parse_canonical_timestamp(self.occurred_at)
        if self.event_digest != _event_digest(self):
            raise ValueError("release event digest mismatch")
        return self


def _event_digest(event: ReleaseLedgerEvent) -> str:
    return _sha256(event.model_dump(mode="json", exclude={"event_digest"}))


def _release_event(
    request: ReleaseSignOffRequest,
    smoke: PostReleaseSmokeResult,
    verification: SignOffVerification,
    rollback_gate: RollbackGateResult,
    *,
    occurred_at: datetime,
) -> ReleaseLedgerEvent:
    provisional = ReleaseLedgerEvent.model_construct(
        package_digest=request.package_digest,
        chain_digest=request.chain_digest,
        binding_digest=request.binding_digest,
        request_digest=request.digest(),
        smoke_result_digest=smoke.result_digest,
        attestation_digest=verification.attestation_digest,
        rollback_binding=rollback_gate.execution_binding or "0" * 64,
        target_branch=request.target_branch,
        release_target=request.release_target,
        occurred_at=canonical_timestamp(occurred_at),
        event_digest="0" * 64,
    )
    return ReleaseLedgerEvent(
        package_digest=request.package_digest,
        chain_digest=request.chain_digest,
        binding_digest=request.binding_digest,
        request_digest=request.digest(),
        smoke_result_digest=smoke.result_digest,
        attestation_digest=verification.attestation_digest,
        rollback_binding=rollback_gate.execution_binding or "0" * 64,
        target_branch=request.target_branch,
        release_target=request.release_target,
        occurred_at=provisional.occurred_at,
        event_digest=_event_digest(provisional),
    )


class PostReleaseEvidenceRecorder:
    """Authenticated, policy-checked, append-only post-release evidence writer."""

    def __init__(self, policy: PolicyEngine, ledger: AuditLedger, *, owner: str) -> None:
        if not owner or owner.strip() != owner:
            raise ValueError("invalid decision owner")
        self.policy = policy
        self.ledger = ledger
        self.owner = owner

    def record(
        self,
        actor: Actor,
        request: ReleaseSignOffRequest,
        smoke: PostReleaseSmokeResult,
        verification: SignOffVerification,
        rollback_gate: RollbackGateResult,
        *,
        now: datetime | None = None,
    ) -> ToolResult:
        """Append the final release event only after every evidence gate passes."""
        require_authenticated(actor)
        reference = (now if now is not None else datetime.now(UTC)).astimezone(UTC)
        if actor.actor_id != self.owner:
            return ToolResult(ok=False, error="owner_mismatch")
        try:
            validated_request = ReleaseSignOffRequest.model_validate(
                request.model_dump(by_alias=True)
            )
            validated_smoke = PostReleaseSmokeResult.model_validate(smoke.model_dump(by_alias=True))
            validated_rollback = RollbackGateResult.model_validate(
                rollback_gate.model_dump(by_alias=True)
            )
        except (ValueError, ValidationError):
            return ToolResult(ok=False, error="evidence_invalid")
        if (
            validated_smoke.package_digest != validated_request.package_digest
            or validated_smoke.chain_digest != validated_request.chain_digest
            or validated_smoke.binding_digest != validated_request.binding_digest
            or validated_smoke.target_branch != validated_request.target_branch
            or validated_smoke.release_target != validated_request.release_target
        ):
            return ToolResult(ok=False, error="evidence_mismatch")
        if (
            verification.request_digest != validated_request.digest()
            or verification.binding_digest != validated_request.binding_digest
            or verification.package_digest != validated_request.package_digest
            or verification.chain_digest != validated_request.chain_digest
            or verification.verification_digest != validated_request.verification_digest
            or verification.target_branch != validated_request.target_branch
            or verification.release_target != validated_request.release_target
            or verification.decision_owner != validated_request.decision_owner
            or verification.requested_by != validated_request.requested_by
            or not verification.human_signature_verified
        ):
            return ToolResult(ok=False, error="signature_not_verified")
        if validated_rollback.status != "verified":
            return ToolResult(ok=False, error="rollback_gate_blocked")
        if not all(check.passed for check in validated_smoke.checks):
            return ToolResult(ok=False, error="smoke_failed")
        decision = self.policy.evaluate(
            actor,
            Action.APPROVE,
            RiskTier.T1,
            "w9.5-post-release-" + validated_smoke.result_digest,
            spec_hash=validated_smoke.result_digest,
        )
        if not decision.allowed or self.policy.kill_switch_enabled:
            return ToolResult(ok=False, error="denied")
        event = _release_event(
            validated_request,
            validated_smoke,
            verification,
            validated_rollback,
            occurred_at=reference,
        )
        role = "reviewer" if actor.role in (Role.REVIEWER, Role.ADMIN) else "editor"
        self.ledger.append(
            "w9.5-post-release-" + event.event_digest,
            _LEDGER_EVENT_TYPE,
            role,
            event.canonical(),
        )
        return ToolResult(ok=True, output=event.canonical())
