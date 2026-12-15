"""W9.5 end-to-end V2.0 provenance, readiness, and human sign-off gating.

The module is deterministic data derivation only. It consumes an approved W9.4
verification review (which transitively embeds W9.3/W9.2/W9.1/W9.0 artifacts),
re-verifies the full cryptographic chain, checks the hash-chained audit ledger,
evaluates the release-readiness checklist, and emits a non-executing package
that always requires human sovereign sign-off. It never executes work, deploys,
releases, charges a budget, or authorizes Stage 17 or production.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from enum import StrEnum
from typing import Literal, Self, cast

from pydantic import Field, ValidationError, model_validator

from .architecture import BlueprintReview
from .audit_ledger import AuditLedger, LedgerError
from .auth import require_authenticated
from .discovery import Contract, Text
from .feasibility import ReviewOutput
from .multi_gate_verification import (
    VerificationReport,
    VerificationReview,
    require_approved_verification,
    verify_verification_chain,
)
from .policy import Action, Actor, PolicyEngine, Role
from .runtime import RiskTier
from .synthesis import AgentId, Digest
from .tools import ToolResult

_KNOWN_CODES = frozenset(
    {
        "bridge_rejected",
        "blueprint_rejected",
        "code_rejected",
        "feasibility_rejected",
        "synthesis_rejected",
        "upstream_mismatch",
        "verification_rejected",
    }
)


class ReadinessCheck(StrEnum):
    """Deterministic release-readiness checklist items."""

    PROVENANCE = "provenance"
    APPROVALS = "approvals"
    VERIFICATION = "verification"
    HEALING = "healing"
    LEDGER = "ledger"
    SCOPE = "scope"
    QUOTA = "quota"
    GOVERNANCE = "governance"


READINESS_CHECKS: tuple[ReadinessCheck, ...] = (
    ReadinessCheck.PROVENANCE,
    ReadinessCheck.APPROVALS,
    ReadinessCheck.VERIFICATION,
    ReadinessCheck.HEALING,
    ReadinessCheck.LEDGER,
    ReadinessCheck.SCOPE,
    ReadinessCheck.QUOTA,
    ReadinessCheck.GOVERNANCE,
)

RELEASE_TARGET_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
FORBIDDEN_RELEASE_TARGETS: frozenset[str] = frozenset({"main", "master", "develop"})
APPROVED_RELEASE_TARGETS: frozenset[str] = frozenset({"stage13-control-plane"})
DEFAULT_RELEASE_TARGET: str = "stage13-control-plane"


def require_release_target(target: str) -> str:
    """Fail closed unless the target is an approved, non-prohibited release branch.

    Only the designated release targets may appear in a sign-off payload.
    Empty, whitespace-padded, control-character, path-traversal, and
    pull-request values are rejected outright; prohibited branches (main and
    friends) are rejected; every other value is rejected as unapproved.
    """
    if not target or target != target.strip() or len(target) > 128:
        raise ValueError("invalid release target")
    lowered = target.lower()
    if "#" in target or lowered.startswith(("refs/pull/", "pull/")):
        raise ValueError("pull request release targets are prohibited")
    if not RELEASE_TARGET_PATTERN.fullmatch(target):
        raise ValueError("invalid release target")
    if ".." in target or "//" in target:
        raise ValueError("invalid release target")
    if lowered in FORBIDDEN_RELEASE_TARGETS:
        raise ValueError("prohibited release target")
    if target not in APPROVED_RELEASE_TARGETS:
        raise ValueError("unapproved release target")
    return target


def _require_digest(value: str, label: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError(f"invalid {label}")
    return value


def _sha256(values: object) -> str:
    payload = json.dumps(values, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(payload.encode()).hexdigest()


def _provenance_digest(
    prd_digest: str,
    feasibility_digest: str,
    blueprint_digest: str,
    blueprint_binding: str,
    graph_digest: str,
    graph_upstream_binding: str,
    synthesis_digest: str,
    synthesis_binding: str,
    code_digest: str,
    code_binding: str,
    bridge_digest: str,
    verification_digest: str,
    evidence_binding: str,
) -> str:
    return _sha256(
        [
            "V2.0/1",
            prd_digest,
            feasibility_digest,
            blueprint_digest,
            blueprint_binding,
            graph_digest,
            graph_upstream_binding,
            synthesis_digest,
            synthesis_binding,
            code_digest,
            code_binding,
            bridge_digest,
            verification_digest,
            evidence_binding,
        ]
    )


def _items_binding(items: tuple[ReadinessItem, ...]) -> str:
    return _sha256([[item.check.value, item.status, item.evidence_digest] for item in items])


def _ledger_evidence(ledger: AuditLedger) -> str:
    records = ledger.safe_records()
    last_id = int(cast(int, records[-1]["id"])) if records else 0
    return _sha256([len(records), last_id])


class ProvenanceChain(Contract):
    """Typed W9.0 -> W9.4 digest continuity, sealed into one chain digest."""

    version: Literal["V2.0/1"] = "V2.0/1"
    prd_digest: Digest
    feasibility_digest: Digest
    blueprint_digest: Digest
    blueprint_binding: Digest
    graph_digest: Digest
    graph_upstream_binding: Digest
    synthesis_digest: Digest
    synthesis_binding: Digest
    code_digest: Digest
    code_binding: Digest
    bridge_digest: Digest
    verification_digest: Digest
    evidence_binding: Digest
    chain_digest: Digest

    @model_validator(mode="after")
    def continuous(self) -> Self:
        expected = _provenance_digest(
            self.prd_digest,
            self.feasibility_digest,
            self.blueprint_digest,
            self.blueprint_binding,
            self.graph_digest,
            self.graph_upstream_binding,
            self.synthesis_digest,
            self.synthesis_binding,
            self.code_digest,
            self.code_binding,
            self.bridge_digest,
            self.verification_digest,
            self.evidence_binding,
        )
        if self.chain_digest != expected:
            raise ValueError("provenance chain digest mismatch")
        return self


class ReadinessItem(Contract):
    """One redacted readiness checklist result."""

    check: ReadinessCheck
    status: Literal["passed", "failed"]
    evidence_digest: Digest


class ReleaseReadinessPackage(Contract):
    """Non-executing V2.0 release-readiness package awaiting human sign-off."""

    version: Literal["W9.5/1"] = "W9.5/1"
    verification: VerificationReview
    provenance: ProvenanceChain
    items: tuple[ReadinessItem, ...] = Field(
        min_length=len(READINESS_CHECKS), max_length=len(READINESS_CHECKS)
    )
    items_binding: Digest
    decision_owner: Text
    prepared_by: AgentId
    ready: bool
    sign_off_required: Literal[True] = True
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False
    binding_digest: Digest

    @model_validator(mode="after")
    def bound(self) -> Self:
        approved = require_approved_verification(self.verification)
        report = approved.report
        bundle = report.bridge.code_review.bundle
        provenance = self.provenance
        if (
            provenance.prd_digest != report.prd_digest
            or provenance.feasibility_digest != report.feasibility_digest
            or provenance.blueprint_digest != report.blueprint_digest
            or provenance.blueprint_binding != report.blueprint_binding
            or provenance.graph_digest != report.graph_digest
            or provenance.graph_upstream_binding != report.graph_upstream_binding
            or provenance.synthesis_digest != report.synthesis_digest
            or provenance.synthesis_binding != bundle.synthesis_binding
            or provenance.code_digest != report.code_digest
            or provenance.code_binding != report.bridge.code_review.binding_digest
            or provenance.bridge_digest != report.bridge_digest
            or provenance.verification_digest != approved.digest()
            or provenance.evidence_binding != report.evidence_binding
        ):
            raise ValueError("provenance mismatch")
        expected = tuple(check for check in READINESS_CHECKS)
        actual = tuple(item.check for item in self.items)
        if actual != expected:
            raise ValueError("readiness checklist mismatch")
        if self.items_binding != _items_binding(self.items):
            raise ValueError("readiness items binding mismatch")
        if self.ready != all(item.status == "passed" for item in self.items):
            raise ValueError("readiness status mismatch")
        if self.decision_owner != report.decision_owner:
            raise ValueError("readiness owner mismatch")
        if self.prepared_by == self.decision_owner:
            raise ValueError("readiness self-preparation prohibited")
        expected_binding = release_readiness_binding(
            self.provenance.chain_digest,
            approved.digest(),
            self.items_binding,
            self.decision_owner,
            self.prepared_by,
        )
        if self.binding_digest != expected_binding:
            raise ValueError("readiness binding mismatch")
        return self


def release_readiness_binding(
    chain_digest: str,
    verification_digest: str,
    items_binding: str,
    decision_owner: str,
    prepared_by: str,
) -> str:
    """Bind the W9.5 package to the chain, verification, checklist, and actors."""
    values = (
        _require_digest(chain_digest, "provenance chain digest"),
        _require_digest(verification_digest, "verification digest"),
        _require_digest(items_binding, "readiness items binding"),
    )
    if not decision_owner or decision_owner != decision_owner.strip():
        raise ValueError("invalid decision owner")
    if not prepared_by or prepared_by != prepared_by.strip():
        raise ValueError("invalid preparer identity")
    return _sha256([*values, decision_owner, prepared_by])


def _provenance_for(report: VerificationReport, verification_digest: str) -> ProvenanceChain:
    bundle = report.bridge.code_review.bundle
    values = (
        report.prd_digest,
        report.feasibility_digest,
        report.blueprint_digest,
        report.blueprint_binding,
        report.graph_digest,
        report.graph_upstream_binding,
        report.synthesis_digest,
        bundle.synthesis_binding,
        report.code_digest,
        report.bridge.code_review.binding_digest,
        report.bridge_digest,
        verification_digest,
        report.evidence_binding,
    )
    return ProvenanceChain(
        prd_digest=values[0],
        feasibility_digest=values[1],
        blueprint_digest=values[2],
        blueprint_binding=values[3],
        graph_digest=values[4],
        graph_upstream_binding=values[5],
        synthesis_digest=values[6],
        synthesis_binding=values[7],
        code_digest=values[8],
        code_binding=values[9],
        bridge_digest=values[10],
        verification_digest=values[11],
        evidence_binding=values[12],
        chain_digest=_provenance_digest(*values),
    )


def _readiness_items(
    report: VerificationReport, verification_digest: str, ledger_digest: str
) -> tuple[ReadinessItem, ...]:
    bridge = report.bridge
    graph = bridge.code_review.bundle.plan.graph
    governance_ok = report.verified_by != report.decision_owner
    quota_ok = (
        bridge.total_tokens <= graph.total_tokens
        and bridge.total_cost_cents <= graph.total_cost_cents
        and bridge.total_time_seconds <= graph.total_time_seconds
    )
    statuses: tuple[tuple[ReadinessCheck, bool, str], ...] = (
        (ReadinessCheck.PROVENANCE, True, report.evidence_binding),
        (ReadinessCheck.APPROVALS, report.status == "verified", verification_digest),
        (ReadinessCheck.VERIFICATION, report.status == "verified", report.evidence_binding),
        (
            ReadinessCheck.HEALING,
            len(report.remediation) <= report.limits.max_attempts,
            _sha256([len(report.remediation), report.evidence_binding]),
        ),
        (ReadinessCheck.LEDGER, True, ledger_digest),
        (ReadinessCheck.SCOPE, True, report.bridge_digest),
        (
            ReadinessCheck.QUOTA,
            quota_ok,
            _sha256(
                [
                    bridge.total_tokens,
                    bridge.total_cost_cents,
                    bridge.total_time_seconds,
                    graph.total_tokens,
                    graph.total_cost_cents,
                    graph.total_time_seconds,
                ]
            ),
        ),
        (ReadinessCheck.GOVERNANCE, governance_ok, verification_digest),
    )
    return tuple(
        ReadinessItem(
            check=check,
            status="passed" if passed else "failed",
            evidence_digest=evidence,
        )
        for check, passed, evidence in statuses
    )


def assess_release_readiness(
    verification: VerificationReview,
    blueprint_review: BlueprintReview,
    feasibility_review: ReviewOutput,
    ledger: AuditLedger,
    *,
    prepared_by: str,
) -> ReleaseReadinessPackage:
    """Re-verify W9.0-W9.4, validate the ledger, and seal a W9.5 package."""
    try:
        approved = require_approved_verification(verification)
    except (ValueError, ValidationError):
        raise ValueError("verification_not_approved") from None
    report = verify_verification_chain(approved.report, blueprint_review, feasibility_review)
    try:
        ledger.verify()
    except LedgerError:
        raise ValueError("ledger_invalid") from None
    if not prepared_by or prepared_by != prepared_by.strip() or len(prepared_by) > 256:
        raise ValueError("invalid preparer identity")
    verification_digest = approved.digest()
    provenance = _provenance_for(report, verification_digest)
    items = _readiness_items(report, verification_digest, _ledger_evidence(ledger))
    ready = all(item.status == "passed" for item in items)
    items_binding = _items_binding(items)
    return ReleaseReadinessPackage(
        verification=cast(VerificationReview, approved.model_dump(by_alias=True)),
        provenance=provenance,
        items=items,
        items_binding=items_binding,
        decision_owner=report.decision_owner,
        prepared_by=prepared_by,
        ready=ready,
        binding_digest=release_readiness_binding(
            provenance.chain_digest,
            verification_digest,
            items_binding,
            report.decision_owner,
            prepared_by,
        ),
    )


def verify_release_chain(
    package: ReleaseReadinessPackage,
    blueprint_review: BlueprintReview,
    feasibility_review: ReviewOutput,
) -> ReleaseReadinessPackage:
    """Re-verify a W9.5 package against the original W9.0-W9.4 chain."""
    try:
        validated = ReleaseReadinessPackage.model_validate(package.model_dump(by_alias=True))
    except (ValueError, ValidationError):
        raise ValueError("provenance_invalid") from None
    try:
        approved = require_approved_verification(validated.verification)
    except (ValueError, ValidationError):
        raise ValueError("verification_not_approved") from None
    report = verify_verification_chain(approved.report, blueprint_review, feasibility_review)
    expected = _provenance_for(report, approved.digest())
    if expected != validated.provenance:
        raise ValueError("provenance_mismatch")
    return validated


class ReleaseSignOffRequest(Contract):
    """A pending human-sovereign sign-off request; never an authorization."""

    version: Literal["W9.5/1"] = "W9.5/1"
    package: ReleaseReadinessPackage
    package_digest: Digest = Field(alias="digest")
    chain_digest: Digest
    verification_digest: Digest
    decision_owner: Text
    requested_by: AgentId
    target_branch: str
    release_target: str
    status: Literal["pending_human_sign_off"] = "pending_human_sign_off"
    sign_off_required: Literal[True] = True
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False
    binding_digest: Digest

    @model_validator(mode="after")
    def bound(self) -> Self:
        require_release_target(self.target_branch)
        require_release_target(self.release_target)
        package = self.package
        if not package.ready:
            raise ValueError("readiness failed")
        if self.package_digest != package.digest():
            raise ValueError("release package digest mismatch")
        if (
            self.chain_digest != package.provenance.chain_digest
            or self.verification_digest != package.verification.digest()
            or self.decision_owner != package.decision_owner
        ):
            raise ValueError("release package binding mismatch")
        if self.requested_by == package.prepared_by:
            raise ValueError("sign-off requires an independent reviewer")
        if self.requested_by != package.decision_owner:
            raise ValueError("sign-off requires the independent decision owner")
        expected = release_sign_off_binding(
            self.package_digest,
            self.chain_digest,
            self.verification_digest,
            self.decision_owner,
            self.requested_by,
            self.target_branch,
            self.release_target,
        )
        if self.binding_digest != expected:
            raise ValueError("sign-off binding mismatch")
        return self


def release_sign_off_binding(
    package_digest: str,
    chain_digest: str,
    verification_digest: str,
    decision_owner: str,
    requested_by: str,
    target_branch: str,
    release_target: str,
) -> str:
    """Bind a pending sign-off request to the W9.5 package, actors, and scope.

    The release scope is part of the binding: mutating ``target_branch`` or
    ``release_target`` after compilation invalidates ``binding_digest``.
    """
    values = (
        _require_digest(package_digest, "release package digest"),
        _require_digest(chain_digest, "provenance chain digest"),
        _require_digest(verification_digest, "verification digest"),
    )
    return _sha256(
        [
            *values,
            decision_owner,
            requested_by,
            require_release_target(target_branch),
            require_release_target(release_target),
        ]
    )


def compile_sign_off_request(
    package: ReleaseReadinessPackage,
    *,
    requested_by: str,
    target_branch: str = DEFAULT_RELEASE_TARGET,
    release_target: str = DEFAULT_RELEASE_TARGET,
) -> ReleaseSignOffRequest:
    """Build a pending human sign-off request; never grants release authority.

    The release scope (``target_branch`` / ``release_target``) is validated
    fail-closed and sealed into ``binding_digest``.
    """
    validated = ReleaseReadinessPackage.model_validate(package.model_dump(by_alias=True))
    if not validated.ready:
        raise ValueError("readiness failed")
    if requested_by == validated.prepared_by:
        raise ValueError("sign-off requires an independent reviewer")
    if requested_by != validated.decision_owner:
        raise ValueError("sign-off requires the independent decision owner")
    if not requested_by or requested_by != requested_by.strip() or len(requested_by) > 256:
        raise ValueError("invalid sign-off identity")
    require_release_target(target_branch)
    require_release_target(release_target)
    digest = validated.digest()
    return ReleaseSignOffRequest(
        package=cast(ReleaseReadinessPackage, validated.model_dump(by_alias=True)),
        digest=digest,
        chain_digest=validated.provenance.chain_digest,
        verification_digest=validated.verification.digest(),
        decision_owner=validated.decision_owner,
        requested_by=requested_by,
        target_branch=target_branch,
        release_target=release_target,
        binding_digest=release_sign_off_binding(
            digest,
            validated.provenance.chain_digest,
            validated.verification.digest(),
            validated.decision_owner,
            requested_by,
            target_branch,
            release_target,
        ),
    )


def _failure_code(error: Exception) -> str:
    message = str(error)
    if message in _KNOWN_CODES:
        return message
    if message == "verification_not_approved":
        return message
    if "ledger" in message:
        return "ledger_invalid"
    if "release target" in message or "release targets" in message:
        return "scope_escape"
    if "self-preparation" in message or "independent reviewer" in message:
        return "self_approval"
    if "decision owner" in message or "owner" in message:
        return "owner_mismatch"
    if "approval" in message or "approved" in message:
        return "verification_not_approved"
    if "readiness" in message:
        return "readiness_failed"
    if "digest" in message or "binding" in message or "provenance" in message:
        return "provenance_invalid"
    if "quota" in message:
        return "quota_exceeded"
    if "scope" in message:
        return "scope_escape"
    return "release_rejected"


class ReleaseReadinessTool:
    """Authenticated, policy-checked, audit-logged W9.5 readiness assembly."""

    def __init__(self, policy: PolicyEngine, ledger: AuditLedger, *, owner: str) -> None:
        if not owner or owner.strip() != owner:
            raise ValueError("invalid decision owner")
        self.policy = policy
        self.ledger = ledger
        self.owner = owner

    def _record(
        self,
        actor: Actor,
        *,
        kind: str,
        action: str,
        status: str,
        verification_digest: str | None = None,
        chain_digest: str | None = None,
        package_digest: str | None = None,
        item_count: int = 0,
        failed_count: int = 0,
    ) -> None:
        payload = json.dumps(
            {
                "actor_hash": hashlib.sha256(actor.actor_id.encode()).hexdigest(),
                "kind": kind,
                "action": action,
                "status": status,
                "verification_digest": verification_digest,
                "chain_digest": chain_digest,
                "package_digest": package_digest,
                "item_count": item_count,
                "failed_count": failed_count,
            },
            sort_keys=True,
        )
        role = "reviewer" if actor.role in (Role.REVIEWER, Role.ADMIN) else "editor"
        self.ledger.append("w9.5-release-" + uuid.uuid4().hex, "W9_RELEASE", role, payload)

    def prepare(
        self,
        actor: Actor,
        verification: VerificationReview,
        blueprint_review: BlueprintReview,
        feasibility_review: ReviewOutput,
    ) -> ToolResult:
        require_authenticated(actor)
        try:
            package = assess_release_readiness(
                verification,
                blueprint_review,
                feasibility_review,
                self.ledger,
                prepared_by=actor.actor_id,
            )
        except (ValueError, ValidationError) as error:
            code = _failure_code(error)
            if code != "ledger_invalid":
                self._record(
                    actor,
                    kind="prepare",
                    action=Action.EDIT,
                    status=code,
                    verification_digest=verification.report_digest,
                )
            return ToolResult(ok=False, error=code)
        digest = package.digest()
        decision = self.policy.evaluate(
            actor,
            Action.EDIT,
            RiskTier.T1,
            "w9.5-release-" + digest,
            spec_hash=digest,
            touched_paths=tuple(
                write.path
                for task in package.verification.report.bridge.tasks
                for write in task.writes
            ),
        )
        status: Literal["denied", "owner_mismatch", "readiness_failed", "ready"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif package.decision_owner != self.owner:
            status = "owner_mismatch"
        elif not package.ready:
            status = "readiness_failed"
        else:
            status = "ready"
        failed_count = sum(1 for item in package.items if item.status == "failed")
        self._record(
            actor,
            kind="prepare",
            action=Action.EDIT,
            status=status,
            verification_digest=package.verification.digest(),
            chain_digest=package.provenance.chain_digest,
            package_digest=digest,
            item_count=len(package.items),
            failed_count=failed_count,
        )
        if status != "ready":
            return ToolResult(ok=False, error=status)
        return ToolResult(ok=True, output=package.canonical())

    def request_sign_off(
        self,
        actor: Actor,
        package: ReleaseReadinessPackage,
        *,
        target_branch: str = DEFAULT_RELEASE_TARGET,
        release_target: str = DEFAULT_RELEASE_TARGET,
    ) -> ToolResult:
        require_authenticated(actor)
        try:
            request = compile_sign_off_request(
                package,
                requested_by=actor.actor_id,
                target_branch=target_branch,
                release_target=release_target,
            )
        except (ValueError, ValidationError) as error:
            code = _failure_code(error)
            self._record(
                actor,
                kind="sign_off",
                action=Action.APPROVE,
                status=code,
                verification_digest=package.verification.digest(),
                chain_digest=package.provenance.chain_digest,
                package_digest=package.digest(),
            )
            return ToolResult(ok=False, error=code)
        digest = request.digest()
        decision = self.policy.evaluate(
            actor,
            Action.APPROVE,
            RiskTier.T1,
            "w9.5-signoff-" + digest,
            spec_hash=digest,
        )
        status: Literal["denied", "owner_mismatch", "self_approval", "readiness_failed", "pending"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif package.decision_owner != self.owner or actor.actor_id != package.decision_owner:
            status = "owner_mismatch"
        elif actor.actor_id == package.prepared_by:
            status = "self_approval"
        elif not package.ready:
            status = "readiness_failed"
        else:
            status = "pending"
        self._record(
            actor,
            kind="sign_off",
            action=Action.APPROVE,
            status=status,
            verification_digest=request.verification_digest,
            chain_digest=request.chain_digest,
            package_digest=request.package_digest,
            item_count=len(package.items),
            failed_count=sum(1 for item in package.items if item.status == "failed"),
        )
        if status != "pending":
            return ToolResult(ok=False, error=status)
        return ToolResult(ok=True, output=request.canonical())
