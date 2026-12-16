"""W9.7 mobile evidence matrix, readiness decision and app-store publication gate.

Every mandatory evidence class must be present and passing for both Android and
iOS where the class is platform-specific. Missing or failed evidence blocks the
mobile candidate. App-store publication is never implied by passing evidence:
it requires a separate explicit human approval, and every record keeps
``release_authorized``, ``stage17_authorized`` and ``production_authorized``
fixed to ``Literal[False]``.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator

from .discovery import Contract, Text
from .mobile_generation import PLATFORMS, MobilePlatform, MobileScopeRecord
from .synthesis import Digest

MobileEvidenceKind = Literal[
    "contract_parity",
    "denied_access",
    "credential_boundaries",
    "offline_recovery",
    "notification_routing",
    "automated_builds",
    "device_simulator_results",
    "cost_reconciliation",
    "audit_provenance",
    "human_approval",
]

SUITE_EVIDENCE: tuple[MobileEvidenceKind, ...] = (
    "contract_parity",
    "denied_access",
    "credential_boundaries",
    "offline_recovery",
    "notification_routing",
)

ADDITIONAL_EVIDENCE: tuple[MobileEvidenceKind, ...] = (
    "cost_reconciliation",
    "audit_provenance",
    "human_approval",
)

PLATFORM_EVIDENCE: tuple[MobileEvidenceKind, ...] = (
    "automated_builds",
    "device_simulator_results",
)

# W9.7 verification checklist: failing control blocks its named gate.
CONTROL_GATES: dict[str, str] = {
    "storage_and_cache": "release_candidate",
    "offline_replay": "offline_recovery",
    "cross_tenant_queue": "denied_access",
    "push_routing": "notification_routing",
}


class MobileEvidenceItem(Contract):
    """One recorded evidence item; platform is required only for platform evidence."""

    kind: MobileEvidenceKind
    platform: MobilePlatform | None = None
    evidence_digest: Digest
    passed: bool

    @model_validator(mode="after")
    def platform_rule(self) -> Self:
        if self.kind in PLATFORM_EVIDENCE:
            if self.platform is None:
                raise ValueError("platform_required")
        elif self.platform is not None:
            raise ValueError("platform_not_allowed")
        return self


class MobileEvidenceManifest(Contract):
    """Hash-bound evidence set for one mobile scope."""

    scope_digest: Digest
    items: tuple[MobileEvidenceItem, ...] = Field(default=(), max_length=64)
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def unique(self) -> Self:
        pairs = [(item.kind, item.platform) for item in self.items]
        if len(pairs) != len(set(pairs)):
            raise ValueError("duplicate_evidence")
        return self

    def blocking_gaps(self) -> tuple[str, ...]:
        gaps: list[str] = []
        for kind in SUITE_EVIDENCE:
            if not any(
                item.kind == kind and item.platform is None and item.passed for item in self.items
            ):
                gaps.append(kind)
        for kind in PLATFORM_EVIDENCE:
            for platform in PLATFORMS:
                if not any(
                    item.kind == kind and item.platform == platform and item.passed
                    for item in self.items
                ):
                    gaps.append(f"{kind}:{platform}")
        return tuple(gaps)


class MobileReadinessDecision(Contract):
    """Fail-closed readiness result; publication is never authorized here."""

    ready: bool
    gaps: tuple[Text, ...] = Field(default=(), max_length=16)
    publication_requires_human_approval: Literal[True] = True
    publication_authorized: Literal[False] = False
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class AppStorePublicationGate(Contract):
    """Separate explicit human approval for app-store publication."""

    platform: MobilePlatform
    publication_requested: bool
    human_approval_digest: Digest | None = None
    approved: bool = False
    publication_authorized: Literal[False] = False
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def gated(self) -> Self:
        if self.approved and (not self.publication_requested or self.human_approval_digest is None):
            raise ValueError("publication_approval_missing")
        return self


def evaluate_mobile_readiness(
    scope: MobileScopeRecord, manifest: MobileEvidenceManifest
) -> MobileReadinessDecision:
    """Combine scope parity and evidence completeness into one blocked/ready result."""
    gaps: list[str] = []
    if not scope.scope_approved:
        gaps.append("mobile_scope_not_approved")
    if not scope.parity_complete():
        gaps.append("platform_parity_incomplete")
    if manifest.scope_digest != scope.digest():
        gaps.append("scope_binding_mismatch")
    gaps.extend(manifest.blocking_gaps())
    return MobileReadinessDecision(ready=not gaps, gaps=tuple(gaps))


def publication_gate(
    platform: MobilePlatform, *, human_approval_digest: str | None = None
) -> AppStorePublicationGate:
    """Build the publication gate; approval requires an explicit human digest."""
    return AppStorePublicationGate(
        platform=platform,
        publication_requested=True,
        human_approval_digest=human_approval_digest,
        approved=human_approval_digest is not None,
    )


V2GateId = Literal[
    "V2-G01",
    "V2-G02",
    "V2-G03",
    "V2-G04",
    "V2-G05",
    "V2-G06",
    "V2-G07",
    "V2-G08",
    "V2-G09",
    "V2-G10",
    "V2-G11",
    "V2-G12",
]

V2_GATE_NAMES: dict[str, str] = {
    "V2-G01": "Requirements & PRD Traceability",
    "V2-G02": "Architecture & Dependency Integrity",
    "V2-G03": "Reproducible Build",
    "V2-G04": "Database & Tenant Isolation",
    "V2-G05": "Authentication & RBAC Enforcement",
    "V2-G06": "API, Webhook & Integration Verification",
    "V2-G07": "Security, Secret & Dependency Clearance",
    "V2-G08": "Browser E2E & User Workflow Tests",
    "V2-G09": "Recovery, Rollback & Fault Tolerance",
    "V2-G10": "Cost, Token & Budget Reconciliation",
    "V2-G11": "SHA-256 Provenance & Audit Trail",
    "V2-G12": "Human Approval & Controlled Release",
}

V2_GATE_EVIDENCE: dict[str, tuple[str, ...]] = {
    "V2-G01": ("contract_parity",),
    "V2-G02": ("contract_parity",),
    "V2-G03": ("automated_builds:android", "automated_builds:ios"),
    "V2-G04": ("denied_access",),
    "V2-G05": ("denied_access", "contract_parity"),
    "V2-G06": ("contract_parity", "offline_recovery"),
    "V2-G07": ("credential_boundaries",),
    "V2-G08": ("device_simulator_results:android", "device_simulator_results:ios"),
    "V2-G09": ("offline_recovery",),
    "V2-G10": ("cost_reconciliation",),
    "V2-G11": ("audit_provenance",),
    "V2-G12": ("human_approval",),
}


class EvidenceArtifact(Contract):
    """Hash-bound evidence observation produced by an identified collector."""

    kind: MobileEvidenceKind
    platform: MobilePlatform | None = None
    collector: Text
    command: Text
    artifact_digest: Digest
    passed: bool
    recorded_at: datetime

    @model_validator(mode="after")
    def platform_rule(self) -> Self:
        if self.kind in PLATFORM_EVIDENCE:
            if self.platform is None:
                raise ValueError("platform_required")
        elif self.platform is not None:
            raise ValueError("platform_not_allowed")
        if self.recorded_at.tzinfo is None:
            raise ValueError("recorded_at_timezone_required")
        return self


def collect_evidence_artifact(
    kind: MobileEvidenceKind,
    artifact_path: Path,
    *,
    collector: str,
    command: str,
    passed: bool,
    platform: MobilePlatform | None = None,
    recorded_at: datetime | None = None,
) -> EvidenceArtifact:
    """Hash an actual evidence file; missing artifacts cannot be recorded as passed."""
    if not artifact_path.is_file():
        raise ValueError("evidence_artifact_missing")
    digest = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
    return EvidenceArtifact(
        kind=kind,
        platform=platform,
        collector=collector,
        command=command,
        artifact_digest=digest,
        passed=passed,
        recorded_at=recorded_at or datetime.now(UTC),
    )


def manifest_from_artifacts(
    scope_digest: str, artifacts: tuple[EvidenceArtifact, ...]
) -> MobileEvidenceManifest:
    return MobileEvidenceManifest(
        scope_digest=scope_digest,
        items=tuple(
            MobileEvidenceItem(
                kind=artifact.kind,
                platform=artifact.platform,
                evidence_digest=artifact.artifact_digest,
                passed=artifact.passed,
            )
            for artifact in artifacts
        ),
    )


class V2GateResult(Contract):
    """One V2 acceptance gate result; failed/missing evidence is always BLOCKED."""

    gate_id: V2GateId
    gate_name: Text
    status: Literal["PASS", "BLOCKED"]
    evidence_digests: tuple[Digest, ...] = Field(default=(), max_length=64)
    blocking_reasons: tuple[Text, ...] = Field(default=(), max_length=32)
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class MobileEvidenceReport(Contract):
    """Full V2-G01..G12 mobile report; never authorizes publication or release."""

    scope_digest: Digest
    manifest_digest: Digest
    decision: MobileReadinessDecision
    gates: tuple[V2GateResult, ...] = Field(min_length=12, max_length=12)
    publication_requires_human_approval: Literal[True] = True
    publication_authorized: Literal[False] = False
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


def _evidence_key(kind: str, platform: MobilePlatform | None = None) -> tuple[str, str | None]:
    return (kind, platform)


def evaluate_v2_gates(
    scope: MobileScopeRecord,
    manifest: MobileEvidenceManifest,
    *,
    publication_gate: AppStorePublicationGate | None = None,
) -> tuple[V2GateResult, ...]:
    """Evaluate V2-G01..G12 strictly from supplied evidence and separate approval."""
    decisions: dict[tuple[str, str | None], tuple[bool, str]] = {}
    for item in manifest.items:
        key = _evidence_key(item.kind, item.platform)
        if key not in decisions:
            decisions[key] = (False, item.evidence_digest)
        if item.passed:
            decisions[key] = (True, item.evidence_digest)
    results: list[V2GateResult] = []
    for gate_id in (
        "V2-G01",
        "V2-G02",
        "V2-G03",
        "V2-G04",
        "V2-G05",
        "V2-G06",
        "V2-G07",
        "V2-G08",
        "V2-G09",
        "V2-G10",
        "V2-G11",
        "V2-G12",
    ):
        reasons: list[str] = []
        digests: list[str] = []
        for requirement in V2_GATE_EVIDENCE[gate_id]:
            if ":" in requirement:
                required_kind, required_platform = requirement.split(":", 1)
                requirement_key: tuple[str, str | None] = (
                    required_kind,
                    required_platform,
                )
            else:
                requirement_key = (requirement, None)
            passed, digest = decisions.get(requirement_key, (False, ""))
            if passed:
                digests.append(digest)
            else:
                reasons.append(f"missing_or_failed:{requirement}")
        if manifest.scope_digest != scope.digest():
            reasons.append("scope_binding_mismatch")
        if not scope.scope_approved:
            reasons.append("mobile_scope_not_approved")
        if gate_id == "V2-G12":
            if publication_gate is None or not publication_gate.approved:
                reasons.append("separate_human_approval_required")
            elif publication_gate.platform not in PLATFORMS:
                reasons.append("publication_platform_invalid")
        status: Literal["PASS", "BLOCKED"] = "PASS" if not reasons else "BLOCKED"
        results.append(
            V2GateResult(
                gate_id=gate_id,
                gate_name=V2_GATE_NAMES[gate_id],
                status=status,
                evidence_digests=tuple(digests),
                blocking_reasons=tuple(reasons),
            )
        )
    return tuple(results)


def evaluate_mobile_evidence_report(
    scope: MobileScopeRecord,
    manifest: MobileEvidenceManifest,
    *,
    publication_gate: AppStorePublicationGate | None = None,
) -> MobileEvidenceReport:
    """Build the readiness decision and V2 gate report without granting authority."""
    return MobileEvidenceReport(
        scope_digest=scope.digest(),
        manifest_digest=manifest.digest(),
        decision=evaluate_mobile_readiness(scope, manifest),
        gates=evaluate_v2_gates(scope, manifest, publication_gate=publication_gate),
    )


__all__ = [
    "ADDITIONAL_EVIDENCE",
    "CONTROL_GATES",
    "V2_GATE_EVIDENCE",
    "V2_GATE_NAMES",
    "EvidenceArtifact",
    "MobileEvidenceReport",
    "V2GateId",
    "V2GateResult",
    "collect_evidence_artifact",
    "evaluate_mobile_evidence_report",
    "evaluate_v2_gates",
    "manifest_from_artifacts",
    "PLATFORM_EVIDENCE",
    "SUITE_EVIDENCE",
    "AppStorePublicationGate",
    "MobileEvidenceItem",
    "MobileEvidenceKind",
    "MobileEvidenceManifest",
    "MobileReadinessDecision",
    "evaluate_mobile_readiness",
    "publication_gate",
]
