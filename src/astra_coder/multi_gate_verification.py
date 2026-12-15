"""W9.4 multi-gate verification, bounded self-healing, and independent sign-off.

The module is deterministic data derivation only. It consumes the approved
W9.3 code review/bundle and compiled sandbox-bridge plan, aggregates typed gate
evidence, compiles bounded remediation directives, and binds every report and
approval to the exact W9.0-W9.3 digests. It never executes a command, launches
Docker, deploys, charges a budget, or spends autonomously.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import uuid
from enum import StrEnum
from typing import Annotated, Literal, Self, cast

from pydantic import Field, StringConstraints, ValidationError, model_validator

from .architecture import BlueprintReview
from .audit_ledger import AuditLedger
from .auth import require_authenticated
from .discovery import Contract, Text
from .feasibility import ReviewOutput
from .policy import Action, Actor, PolicyEngine, Role
from .runtime import RiskTier
from .sandbox_bridge import SandboxBridgePlan
from .scheduler import TaskId
from .synthesis import (
    AgentId,
    CodeReview,
    Digest,
    require_approved_code,
    verify_synthesis_plan_chain,
)
from .tools import ToolResult
from .usage import MAX_TOKENS

GateCommand = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2048)
]
_KNOWN_CODES = frozenset(
    {
        "bridge_rejected",
        "blueprint_rejected",
        "code_rejected",
        "feasibility_rejected",
        "synthesis_rejected",
        "upstream_mismatch",
    }
)
_SECRET_MARKERS = (
    "api_key",
    "apikey",
    "authorization:",
    "bearer ",
    "begin private",
    "password",
    "passwd",
    "private key",
    "secret",
)


class GateKind(StrEnum):
    """The mandatory verification gates every W9.3 task must clear."""

    TESTS = "tests"
    LINT = "lint"
    FORMAT = "format"
    TYPES = "types"
    SECURITY = "security"
    SCOPE = "scope"


REQUIRED_GATES: tuple[GateKind, ...] = (
    GateKind.TESTS,
    GateKind.LINT,
    GateKind.FORMAT,
    GateKind.TYPES,
    GateKind.SECURITY,
    GateKind.SCOPE,
)
_GATE_ORDER: dict[GateKind, int] = {gate: index for index, gate in enumerate(REQUIRED_GATES)}


def _require_digest(value: str, label: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError(f"invalid {label}")
    return value


def _sha256(values: object) -> str:
    payload = json.dumps(values, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(payload.encode()).hexdigest()


def _directive_digest(
    task_id: str,
    gates: tuple[GateKind, ...],
    scope: tuple[str, ...],
    token_reservation: int,
    cost_cents_reservation: int,
    time_seconds_reservation: int,
) -> str:
    return _sha256(
        [
            task_id,
            [gate.value for gate in gates],
            list(scope),
            token_reservation,
            cost_cents_reservation,
            time_seconds_reservation,
        ]
    )


def _cycle_digest(
    attempt: int,
    previous_digest: str | None,
    report_digest: str,
    evidence_binding: str,
    code_digest: str,
    bridge_digest: str,
    upstream_binding: str,
    directives: tuple[RemediationDirective, ...],
    tokens_reserved: int,
    cost_cents_reserved: int,
    time_seconds_reserved: int,
) -> str:
    return _sha256(
        [
            "W9.4/1",
            attempt,
            previous_digest,
            report_digest,
            evidence_binding,
            code_digest,
            bridge_digest,
            upstream_binding,
            [directive.directive_digest for directive in directives],
            tokens_reserved,
            cost_cents_reserved,
            time_seconds_reserved,
        ]
    )


def _evidence_binding(evidence: tuple[GateEvidence, ...]) -> str:
    return _sha256([[item.task_id, item.gate.value, item.digest()] for item in evidence])


class GateEvidence(Contract):
    """One typed, redacted gate observation for a single W9.3 task."""

    task_id: TaskId
    gate: GateKind
    command: GateCommand
    exit_code: int = Field(ge=0, le=255, strict=True)
    output_digest: Digest
    output_bytes: int = Field(ge=0, le=10**9, strict=True)
    duration_seconds: float = Field(ge=0.0, le=3600.0, strict=True)
    attempts: int = Field(ge=1, le=10, strict=True)
    status: Literal["passed", "failed"]

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if (self.exit_code == 0) != (self.status == "passed"):
            raise ValueError("gate evidence status mismatch")
        if not math.isfinite(self.duration_seconds):
            raise ValueError("gate evidence duration must be finite")
        lowered = self.command.casefold()
        if any(marker in lowered for marker in _SECRET_MARKERS):
            raise ValueError("gate evidence contains secret material")
        return self


class HealingLimits(Contract):
    """Explicit, caller-visible caps for the self-healing loop."""

    max_attempts: int = Field(ge=0, le=5, strict=True)
    max_tokens: int = Field(gt=0, le=MAX_TOKENS, strict=True)
    max_cost_cents: int = Field(ge=0, le=10**12, strict=True)
    max_time_seconds: int = Field(gt=0, le=10**9, strict=True)


def healing_limits_for(bridge: SandboxBridgePlan, *, max_attempts: int = 2) -> HealingLimits:
    """Derive healing caps that can never exceed the approved plan quota."""
    return HealingLimits(
        max_attempts=max_attempts,
        max_tokens=bridge.total_tokens,
        max_cost_cents=bridge.total_cost_cents,
        max_time_seconds=bridge.total_time_seconds,
    )


class RemediationDirective(Contract):
    """A deterministic, file-scoped repair directive for one failed task."""

    task_id: TaskId
    gates: tuple[GateKind, ...] = Field(min_length=1, max_length=len(REQUIRED_GATES))
    scope: tuple[Text, ...] = Field(min_length=1, max_length=64)
    token_reservation: int = Field(gt=0, le=MAX_TOKENS, strict=True)
    cost_cents_reservation: int = Field(ge=0, le=10**12, strict=True)
    time_seconds_reservation: int = Field(gt=0, le=10**9, strict=True)
    directive_digest: Digest

    @model_validator(mode="after")
    def bound(self) -> Self:
        ordered = tuple(sorted(set(self.gates), key=_GATE_ORDER.__getitem__))
        if ordered != self.gates:
            raise ValueError("remediation gate order mismatch")
        expected = _directive_digest(
            self.task_id,
            self.gates,
            self.scope,
            self.token_reservation,
            self.cost_cents_reservation,
            self.time_seconds_reservation,
        )
        if self.directive_digest != expected:
            raise ValueError("remediation directive digest mismatch")
        return self


class RemediationCycle(Contract):
    """One bounded, hash-chained self-healing cycle."""

    version: Literal["W9.4/1"] = "W9.4/1"
    attempt: int = Field(ge=1, le=5, strict=True)
    previous_digest: Digest | None
    report_digest: Digest
    evidence_binding: Digest
    code_digest: Digest
    bridge_digest: Digest
    upstream_binding: Digest
    directives: tuple[RemediationDirective, ...] = Field(min_length=1, max_length=100)
    tokens_reserved: int = Field(gt=0, le=MAX_TOKENS, strict=True)
    cost_cents_reserved: int = Field(ge=0, le=10**12, strict=True)
    time_seconds_reserved: int = Field(gt=0, le=10**9, strict=True)
    cycle_digest: Digest

    @model_validator(mode="after")
    def bound(self) -> Self:
        if (self.attempt == 1) != (self.previous_digest is None):
            raise ValueError("remediation chain mismatch")
        task_ids = [directive.task_id for directive in self.directives]
        if len(set(task_ids)) != len(task_ids):
            raise ValueError("remediation directive duplicate")
        if self.tokens_reserved != sum(item.token_reservation for item in self.directives):
            raise ValueError("remediation reservation mismatch")
        if self.cost_cents_reserved != sum(item.cost_cents_reservation for item in self.directives):
            raise ValueError("remediation reservation mismatch")
        if self.time_seconds_reserved != sum(
            item.time_seconds_reservation for item in self.directives
        ):
            raise ValueError("remediation reservation mismatch")
        expected = _cycle_digest(
            self.attempt,
            self.previous_digest,
            self.report_digest,
            self.evidence_binding,
            self.code_digest,
            self.bridge_digest,
            self.upstream_binding,
            self.directives,
            self.tokens_reserved,
            self.cost_cents_reserved,
            self.time_seconds_reserved,
        )
        if self.cycle_digest != expected:
            raise ValueError("remediation cycle digest mismatch")
        return self


class VerificationReport(Contract):
    """Aggregated multi-gate evidence bound to the approved W9.3 chain."""

    version: Literal["W9.4/1"] = "W9.4/1"
    bridge: SandboxBridgePlan
    bridge_digest: Digest
    code_digest: Digest
    synthesis_digest: Digest
    upstream_binding: Digest
    prd_digest: Digest
    feasibility_digest: Digest
    blueprint_digest: Digest
    blueprint_binding: Digest
    graph_digest: Digest
    graph_upstream_binding: Digest
    decision_owner: Text
    verified_by: AgentId
    evidence: tuple[GateEvidence, ...] = Field(min_length=len(REQUIRED_GATES), max_length=600)
    evidence_binding: Digest
    gate_count: int = Field(gt=0, le=600, strict=True)
    passed_count: int = Field(ge=0, le=600, strict=True)
    failed_count: int = Field(ge=0, le=600, strict=True)
    status: Literal["verified", "failed"]
    limits: HealingLimits
    remediation: tuple[RemediationCycle, ...] = Field(default=(), max_length=5)

    @model_validator(mode="after")
    def bound(self) -> Self:
        bridge = self.bridge
        bundle = bridge.code_review.bundle
        if self.bridge_digest != bridge.digest():
            raise ValueError("bridge digest mismatch")
        if self.code_digest != bridge.code_review.bundle_digest:
            raise ValueError("code digest mismatch")
        if (
            self.synthesis_digest != bridge.synthesis_digest
            or self.upstream_binding != bridge.upstream_binding
            or self.prd_digest != bridge.prd_digest
            or self.feasibility_digest != bridge.feasibility_digest
            or self.blueprint_digest != bridge.blueprint_digest
            or self.blueprint_binding != bridge.blueprint_binding
            or self.graph_digest != bridge.graph_digest
            or self.graph_upstream_binding != bridge.graph_upstream_binding
        ):
            raise ValueError("verification upstream binding mismatch")
        if self.decision_owner != bundle.plan.decision_owner:
            raise ValueError("verification owner mismatch")
        expected = tuple(
            (task_id, gate) for task_id in bridge.execution_order for gate in REQUIRED_GATES
        )
        actual = tuple((item.task_id, item.gate) for item in self.evidence)
        if len(set(actual)) != len(actual):
            raise ValueError("verification evidence duplicate")
        if actual != expected:
            raise ValueError("verification evidence incomplete")
        if self.evidence_binding != _evidence_binding(self.evidence):
            raise ValueError("verification evidence binding mismatch")
        if self.gate_count != len(self.evidence):
            raise ValueError("verification gate count mismatch")
        if self.passed_count != sum(item.status == "passed" for item in self.evidence):
            raise ValueError("verification gate count mismatch")
        if self.failed_count != self.gate_count - self.passed_count:
            raise ValueError("verification gate count mismatch")
        if (self.status == "verified") != (self.failed_count == 0):
            raise ValueError("verification status mismatch")
        if (
            self.limits.max_tokens > bridge.total_tokens
            or self.limits.max_cost_cents > bridge.total_cost_cents
            or self.limits.max_time_seconds > bridge.total_time_seconds
        ):
            raise ValueError("healing limits exceed plan quota")
        if len(self.remediation) > self.limits.max_attempts:
            raise ValueError("remediation attempts exceeded")
        previous: str | None = None
        for index, cycle in enumerate(self.remediation, start=1):
            if cycle.attempt != index:
                raise ValueError("remediation chain mismatch")
            if cycle.previous_digest != previous:
                raise ValueError("remediation chain mismatch")
            if (
                cycle.code_digest != self.code_digest
                or cycle.bridge_digest != self.bridge_digest
                or cycle.upstream_binding != self.upstream_binding
            ):
                raise ValueError("remediation chain mismatch")
            previous = cycle.cycle_digest
        return self


def _ordered_evidence(
    bridge: SandboxBridgePlan, evidence: tuple[GateEvidence, ...]
) -> tuple[GateEvidence, ...]:
    index: dict[tuple[str, GateKind], GateEvidence] = {}
    for item in evidence:
        try:
            validated = GateEvidence.model_validate(item.model_dump(by_alias=True))
        except (ValueError, ValidationError):
            raise ValueError("invalid verification evidence") from None
        key = (validated.task_id, validated.gate)
        if key in index:
            raise ValueError("verification evidence duplicate")
        index[key] = validated
    ordered: list[GateEvidence] = []
    for task_id in bridge.execution_order:
        for gate in REQUIRED_GATES:
            found = index.get((task_id, gate))
            if found is None:
                raise ValueError("verification evidence incomplete")
            ordered.append(found)
    if len(index) != len(ordered):
        raise ValueError("verification evidence incomplete")
    return tuple(ordered)


def verify_code_bundle(
    code_review: CodeReview,
    bridge: SandboxBridgePlan,
    blueprint_review: BlueprintReview,
    feasibility_review: ReviewOutput,
    evidence: tuple[GateEvidence, ...],
    *,
    verified_by: str,
    limits: HealingLimits | None = None,
    remediation: tuple[RemediationCycle, ...] = (),
) -> VerificationReport:
    """Aggregate typed gate evidence into a hash-bound verification report."""
    approved = require_approved_code(code_review)
    try:
        validated_bridge = SandboxBridgePlan.model_validate(bridge.model_dump(by_alias=True))
    except (ValueError, ValidationError):
        raise ValueError("bridge_rejected") from None
    if validated_bridge.code_review.bundle_digest != approved.bundle_digest:
        raise ValueError("bridge_rejected")
    verify_synthesis_plan_chain(approved.bundle.plan, blueprint_review, feasibility_review)
    if not verified_by or verified_by != verified_by.strip() or len(verified_by) > 256:
        raise ValueError("invalid verifier identity")
    effective = limits if limits is not None else healing_limits_for(validated_bridge)
    ordered = _ordered_evidence(validated_bridge, evidence)
    passed_count = sum(1 for item in ordered if item.status == "passed")
    gate_count = len(ordered)
    failed_count = gate_count - passed_count
    bundle = validated_bridge.code_review.bundle
    return VerificationReport(
        bridge=cast(SandboxBridgePlan, validated_bridge.model_dump(by_alias=True)),
        bridge_digest=validated_bridge.digest(),
        code_digest=validated_bridge.code_review.bundle_digest,
        synthesis_digest=validated_bridge.synthesis_digest,
        upstream_binding=validated_bridge.upstream_binding,
        prd_digest=validated_bridge.prd_digest,
        feasibility_digest=validated_bridge.feasibility_digest,
        blueprint_digest=validated_bridge.blueprint_digest,
        blueprint_binding=validated_bridge.blueprint_binding,
        graph_digest=validated_bridge.graph_digest,
        graph_upstream_binding=validated_bridge.graph_upstream_binding,
        decision_owner=bundle.plan.decision_owner,
        verified_by=verified_by,
        evidence=ordered,
        evidence_binding=_evidence_binding(ordered),
        gate_count=gate_count,
        passed_count=passed_count,
        failed_count=failed_count,
        status="verified" if failed_count == 0 else "failed",
        limits=cast(HealingLimits, effective.model_dump()),
        remediation=remediation,
    )


def compile_remediation(report: VerificationReport) -> RemediationCycle:
    """Compile the next bounded repair cycle or fail closed on exhaustion."""
    validated = VerificationReport.model_validate(report.model_dump(by_alias=True))
    if validated.status != "failed":
        raise ValueError("verification already passed")
    history = validated.remediation
    if len(history) >= validated.limits.max_attempts:
        raise ValueError("remediation attempts exhausted")
    failed: dict[str, list[GateKind]] = {}
    for item in validated.evidence:
        if item.status == "failed":
            failed.setdefault(item.task_id, []).append(item.gate)
    if not failed:
        raise ValueError("verification already passed")
    bridge = validated.bridge
    graph_index = {task.id: task for task in bridge.code_review.bundle.plan.graph.tasks}
    directives: list[RemediationDirective] = []
    for task_id in bridge.execution_order:
        gates = failed.get(task_id)
        if not gates:
            continue
        spec = graph_index[task_id]
        ordered_gates = tuple(sorted(gates, key=_GATE_ORDER.__getitem__))
        # Deterministic, floored share of each task quota. Cumulative
        # reservations across the chain may never exceed the report limits.
        token_reservation = max(1, spec.token_quota // 32)
        cost_cents_reservation = spec.cost_quota_cents // 16
        time_seconds_reservation = max(1, spec.time_quota_seconds // 32)
        directives.append(
            RemediationDirective(
                task_id=task_id,
                gates=ordered_gates,
                scope=spec.file_scopes,
                token_reservation=token_reservation,
                cost_cents_reservation=cost_cents_reservation,
                time_seconds_reservation=time_seconds_reservation,
                directive_digest=_directive_digest(
                    task_id,
                    ordered_gates,
                    spec.file_scopes,
                    token_reservation,
                    cost_cents_reservation,
                    time_seconds_reservation,
                ),
            )
        )
    frozen = tuple(directives)
    tokens_reserved = sum(cycle.tokens_reserved for cycle in history) + sum(
        item.token_reservation for item in frozen
    )
    cost_cents_reserved = sum(cycle.cost_cents_reserved for cycle in history) + sum(
        item.cost_cents_reservation for item in frozen
    )
    time_seconds_reserved = sum(cycle.time_seconds_reserved for cycle in history) + sum(
        item.time_seconds_reservation for item in frozen
    )
    if tokens_reserved > validated.limits.max_tokens:
        raise ValueError("remediation quota exceeded")
    if cost_cents_reserved > validated.limits.max_cost_cents:
        raise ValueError("remediation quota exceeded")
    if time_seconds_reserved > validated.limits.max_time_seconds:
        raise ValueError("remediation quota exceeded")
    attempt = len(history) + 1
    previous_digest = history[-1].cycle_digest if history else None
    report_digest = validated.digest()
    return RemediationCycle(
        attempt=attempt,
        previous_digest=previous_digest,
        report_digest=report_digest,
        evidence_binding=validated.evidence_binding,
        code_digest=validated.code_digest,
        bridge_digest=validated.bridge_digest,
        upstream_binding=validated.upstream_binding,
        directives=frozen,
        tokens_reserved=tokens_reserved,
        cost_cents_reserved=cost_cents_reserved,
        time_seconds_reserved=time_seconds_reserved,
        cycle_digest=_cycle_digest(
            attempt,
            previous_digest,
            report_digest,
            validated.evidence_binding,
            validated.code_digest,
            validated.bridge_digest,
            validated.upstream_binding,
            frozen,
            tokens_reserved,
            cost_cents_reserved,
            time_seconds_reserved,
        ),
    )


def verification_approval_binding(
    upstream_binding: str,
    code_digest: str,
    bridge_digest: str,
    evidence_binding: str,
    report_digest: str,
) -> str:
    """Bind an independent sign-off to every W9.3 and gate-evidence digest."""
    values = (
        _require_digest(upstream_binding, "verification upstream binding"),
        _require_digest(code_digest, "code digest"),
        _require_digest(bridge_digest, "bridge digest"),
        _require_digest(evidence_binding, "evidence binding"),
        _require_digest(report_digest, "verification report digest"),
    )
    return _sha256(list(values))


def verify_verification_chain(
    report: VerificationReport,
    blueprint_review: BlueprintReview,
    feasibility_review: ReviewOutput,
) -> VerificationReport:
    """Re-verify a report against the original W9.1/W9.2 approval chain."""
    try:
        validated = VerificationReport.model_validate(report.model_dump(by_alias=True))
    except (ValueError, ValidationError):
        raise ValueError("verification_rejected") from None
    try:
        require_approved_code(validated.bridge.code_review)
    except (ValueError, ValidationError):
        raise ValueError("code_rejected") from None
    verify_synthesis_plan_chain(
        validated.bridge.code_review.bundle.plan, blueprint_review, feasibility_review
    )
    return validated


class VerificationReview(Contract):
    """Draft or independently approved W9.4 verification disposition."""

    status: Literal["draft", "approved"]
    report_digest: Digest = Field(alias="digest")
    code_digest: Digest
    bridge_digest: Digest
    upstream_binding: Digest
    evidence_binding: Digest
    binding_digest: Digest
    report: VerificationReport

    @model_validator(mode="after")
    def bound(self) -> Self:
        if self.report_digest != self.report.digest():
            raise ValueError("verification report digest mismatch")
        if (
            self.code_digest != self.report.code_digest
            or self.bridge_digest != self.report.bridge_digest
            or self.upstream_binding != self.report.upstream_binding
            or self.evidence_binding != self.report.evidence_binding
        ):
            raise ValueError("verification report binding mismatch")
        expected = verification_approval_binding(
            self.upstream_binding,
            self.code_digest,
            self.bridge_digest,
            self.evidence_binding,
            self.report_digest,
        )
        if self.binding_digest != expected:
            raise ValueError("verification approval binding mismatch")
        if self.status == "approved" and self.report.status != "verified":
            raise ValueError("verification failed")
        return self


def require_approved_verification(review: VerificationReview) -> VerificationReview:
    """Fail closed unless the W9.4 review is approved over a verified report."""
    validated = VerificationReview.model_validate(review.model_dump(by_alias=True))
    if validated.status != "approved":
        raise ValueError("approved verification required")
    if validated.report.status != "verified":
        raise ValueError("verification failed")
    return validated


def _failure_code(error: Exception) -> str:
    message = str(error)
    if message in _KNOWN_CODES:
        return message
    if "attempt" in message or "exhaust" in message:
        return "attempts_exhausted"
    if "quota" in message:
        return "quota_exceeded"
    if "scope" in message:
        return "scope_escape"
    if "evidence" in message:
        return "evidence_rejected"
    if "approval" in message or "digest" in message or "binding" in message:
        return "code_rejected"
    return "verification_rejected"


class VerificationTool:
    """Authenticated, policy-checked, audit-logged W9.4 verification loop."""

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
        synthesis_digest: str | None = None,
        code_digest: str | None = None,
        bridge_digest: str | None = None,
        upstream_binding: str | None = None,
        report_digest: str | None = None,
        evidence_binding: str | None = None,
        gate_count: int = 0,
        failed_count: int = 0,
        attempt: int = 0,
    ) -> None:
        payload = json.dumps(
            {
                "actor_hash": hashlib.sha256(actor.actor_id.encode()).hexdigest(),
                "kind": kind,
                "action": action,
                "status": status,
                "synthesis_digest": synthesis_digest,
                "code_digest": code_digest,
                "bridge_digest": bridge_digest,
                "upstream_binding": upstream_binding,
                "report_digest": report_digest,
                "evidence_binding": evidence_binding,
                "gate_count": gate_count,
                "failed_count": failed_count,
                "attempt": attempt,
            },
            sort_keys=True,
        )
        role = "reviewer" if actor.role in (Role.REVIEWER, Role.ADMIN) else "editor"
        self.ledger.append("w9.4-verify-" + uuid.uuid4().hex, "W9_VERIFICATION", role, payload)

    def _review(
        self, report: VerificationReport, *, status: Literal["draft", "approved"]
    ) -> VerificationReview:
        digest = report.digest()
        return VerificationReview(
            status=status,
            digest=digest,
            code_digest=report.code_digest,
            bridge_digest=report.bridge_digest,
            upstream_binding=report.upstream_binding,
            evidence_binding=report.evidence_binding,
            binding_digest=verification_approval_binding(
                report.upstream_binding,
                report.code_digest,
                report.bridge_digest,
                report.evidence_binding,
                digest,
            ),
            report=cast(VerificationReport, report.model_dump(by_alias=True)),
        )

    def verify(
        self,
        actor: Actor,
        code_review: CodeReview,
        bridge: SandboxBridgePlan,
        blueprint_review: BlueprintReview,
        feasibility_review: ReviewOutput,
        evidence: tuple[GateEvidence, ...],
        *,
        limits: HealingLimits | None = None,
        remediation: tuple[RemediationCycle, ...] = (),
    ) -> ToolResult:
        require_authenticated(actor)
        try:
            report = verify_code_bundle(
                code_review,
                bridge,
                blueprint_review,
                feasibility_review,
                evidence,
                verified_by=actor.actor_id,
                limits=limits,
                remediation=remediation,
            )
        except (ValueError, ValidationError) as error:
            code = _failure_code(error)
            self._record(
                actor,
                kind="verify",
                action=Action.TEST,
                status=code,
                code_digest=code_review.bundle_digest,
                bridge_digest=bridge.digest(),
            )
            return ToolResult(ok=False, error=code)
        digest = report.digest()
        decision = self.policy.evaluate(
            actor,
            Action.TEST,
            RiskTier.T1,
            "w9.4-verify-" + digest,
            spec_hash=digest,
            estimated_tokens=report.bridge.total_tokens,
            estimated_cost=report.bridge.total_cost_cents / 100,
            touched_paths=tuple(
                write.path for task in report.bridge.tasks for write in task.writes
            ),
        )
        status: Literal["denied", "owner_mismatch", "draft"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif report.decision_owner != self.owner:
            status = "owner_mismatch"
        else:
            status = "draft"
        self._record(
            actor,
            kind="verify",
            action=Action.TEST,
            status=status,
            synthesis_digest=report.synthesis_digest,
            code_digest=report.code_digest,
            bridge_digest=report.bridge_digest,
            upstream_binding=report.upstream_binding,
            report_digest=digest,
            evidence_binding=report.evidence_binding,
            gate_count=report.gate_count,
            failed_count=report.failed_count,
            attempt=len(report.remediation),
        )
        if status != "draft":
            return ToolResult(ok=False, error=status)
        return ToolResult(ok=True, output=self._review(report, status="draft").canonical())

    def remediate(self, actor: Actor, review: VerificationReview) -> ToolResult:
        require_authenticated(actor)
        try:
            validated = VerificationReview.model_validate(review.model_dump(by_alias=True))
            report = validated.report
            cycle = compile_remediation(report)
        except (ValueError, ValidationError) as error:
            code = _failure_code(error)
            self._record(
                actor,
                kind="remediate",
                action=Action.EDIT,
                status=code,
                code_digest=review.code_digest,
                bridge_digest=review.bridge_digest,
                report_digest=review.report_digest,
                evidence_binding=review.evidence_binding,
            )
            return ToolResult(ok=False, error=code)
        plan = report.bridge.code_review.bundle.plan
        coder_ids = {assignment.coder_id for assignment in plan.assignments}
        decision = self.policy.evaluate(
            actor,
            Action.EDIT,
            RiskTier.T1,
            "w9.4-remediate-" + report.digest(),
            spec_hash=report.digest(),
            estimated_tokens=cycle.tokens_reserved,
            estimated_cost=cycle.cost_cents_reserved / 100,
            touched_paths=tuple(
                write.path for task in report.bridge.tasks for write in task.writes
            ),
        )
        status: Literal["denied", "role_conflict", "role_mismatch", "ready"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif actor.actor_id == plan.decision_owner:
            status = "role_conflict"
        elif len(coder_ids) != 1 or actor.actor_id not in coder_ids:
            status = "role_mismatch"
        else:
            status = "ready"
        self._record(
            actor,
            kind="remediate",
            action=Action.EDIT,
            status=status,
            synthesis_digest=report.synthesis_digest,
            code_digest=report.code_digest,
            bridge_digest=report.bridge_digest,
            upstream_binding=report.upstream_binding,
            report_digest=report.digest(),
            evidence_binding=report.evidence_binding,
            gate_count=report.gate_count,
            failed_count=report.failed_count,
            attempt=cycle.attempt,
        )
        if status != "ready":
            return ToolResult(ok=False, error=status)
        return ToolResult(ok=True, output=cycle.canonical())

    def approve(
        self,
        actor: Actor,
        review: VerificationReview,
        blueprint_review: BlueprintReview,
        feasibility_review: ReviewOutput,
        *,
        report_digest: str,
    ) -> ToolResult:
        require_authenticated(actor)
        try:
            validated = VerificationReview.model_validate(review.model_dump(by_alias=True))
            report = verify_verification_chain(
                validated.report, blueprint_review, feasibility_review
            )
        except (ValueError, ValidationError) as error:
            code = _failure_code(error)
            self._record(
                actor,
                kind="approval",
                action=Action.APPROVE,
                status=code,
                code_digest=review.code_digest,
                bridge_digest=review.bridge_digest,
                report_digest=review.report_digest,
                evidence_binding=review.evidence_binding,
            )
            return ToolResult(ok=False, error=code)
        digest = report.digest()
        decision = self.policy.evaluate(
            actor,
            Action.APPROVE,
            RiskTier.T1,
            "w9.4-verify-" + digest,
            spec_hash=digest,
        )
        status: Literal[
            "denied",
            "owner_mismatch",
            "self_approval",
            "verification_failed",
            "stale",
            "approved",
        ]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif report.decision_owner != self.owner or actor.actor_id != report.decision_owner:
            status = "owner_mismatch"
        elif actor.actor_id == report.verified_by:
            status = "self_approval"
        elif report.status != "verified":
            status = "verification_failed"
        elif report_digest != digest:
            status = "stale"
        else:
            status = "approved"
        self._record(
            actor,
            kind="approval",
            action=Action.APPROVE,
            status=status,
            synthesis_digest=report.synthesis_digest,
            code_digest=report.code_digest,
            bridge_digest=report.bridge_digest,
            upstream_binding=report.upstream_binding,
            report_digest=digest,
            evidence_binding=report.evidence_binding,
            gate_count=report.gate_count,
            failed_count=report.failed_count,
            attempt=len(report.remediation),
        )
        if status != "approved":
            return ToolResult(ok=False, error=status)
        return ToolResult(ok=True, output=self._review(report, status="approved").canonical())
