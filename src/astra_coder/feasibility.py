"""W9.0 advisory planning. Approval never executes work or reserves funds."""

import hashlib
import json
import re
from enum import StrEnum
from typing import Literal, Self
from uuid import uuid4

from pydantic import Field, model_validator

from .audit_ledger import AuditLedger
from .auth import require_authenticated
from .discovery import PRD, Contract, Discovery, generate_prd
from .policy import Action, Actor, PolicyEngine, Role
from .runtime import RiskTier
from .tools import ToolResult


class Blocker(StrEnum):
    AMBIGUOUS = "Resolve unclear requirements and open questions with the decision owner."
    CONFLICT = "Reconcile conflicting constraints before resubmission."
    BUILD = "Reduce build scope within the build ceiling."
    OPERATIONS = "Reduce recurring costs within the monthly ceiling."
    CAPACITY = "Defer work beyond available hours."
    PROVIDER = "Select an available provider and reassess."
    TECHNICAL = "Revise the technical plan and verify compatibility."
    LEGAL = "Obtain legal clearance or exclude the restricted scope."
    SPECIALIST = "Remove unverified specialists or complete all review checks."


def blockers(prd: PRD) -> tuple[Blocker, ...]:
    d = prd.discovery
    p = d.plan
    unclear = re.search(
        r"\b(?:tbd|todo|tbc|unknown|undecided|maybe|possibly|unspecified)\b|\?", d.canonical(), re.I
    )
    checks = {
        Blocker.AMBIGUOUS: bool(unclear or d.questions),
        Blocker.CONFLICT: bool(d.conflicts),
        Blocker.BUILD: p.build_cents > p.build_limit_cents,
        Blocker.OPERATIONS: p.monthly_cents > p.monthly_limit_cents,
        Blocker.CAPACITY: p.required_hours > p.available_hours,
        Blocker.PROVIDER: not p.provider_available,
        Blocker.TECHNICAL: not p.technical_fit,
        Blocker.LEGAL: not p.legal_clearance,
        Blocker.SPECIALIST: any(not s.verified() for s in p.specialists),
    }
    return tuple(issue for issue, failed in checks.items() if failed)


class Assessment(Contract):
    prd: PRD
    issues: tuple[Blocker, ...]

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.issues != blockers(self.prd):
            raise ValueError("assessment mismatch")
        return self


def assess(intake: Discovery) -> Assessment:
    prd = generate_prd(intake)
    return Assessment(prd=prd, issues=blockers(prd))


class ReviewOutput(Contract):
    """Validate report integrity. Authorization remains with the audited tool."""

    status: Literal["draft", "approved", "blocked"]
    assessment_digest: str = Field(alias="digest")
    assessment: Assessment

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.assessment_digest != self.assessment.digest():
            raise ValueError("assessment digest mismatch")
        if (self.status == "blocked") != bool(self.assessment.issues):
            raise ValueError("review status mismatch")
        return self


class DiscoveryTool:
    """Inject the trusted decision owner independently of submitted product data."""

    def __init__(self, policy: PolicyEngine, ledger: AuditLedger, *, owner: str) -> None:
        if not owner or owner.strip() != owner:
            raise ValueError("invalid decision owner")
        self.policy = policy
        self.ledger = ledger
        self.owner = owner

    def review(
        self, actor: Actor, intake: Discovery, *, approve_digest: str | None = None
    ) -> ToolResult:
        require_authenticated(actor)
        report = assess(intake)
        digest = report.digest()
        approval = approve_digest is not None
        action = Action.APPROVE if approval else Action.EDIT
        decision = self.policy.evaluate(
            actor, action, RiskTier.T1, "w9-" + digest, spec_hash=digest
        )
        status: Literal["denied", "owner_mismatch", "stale", "blocked", "approved", "draft"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif report.prd.discovery.decision_owner != self.owner or (
            approval and actor.actor_id != self.owner
        ):
            status = "owner_mismatch"
        elif approval and approve_digest != digest:
            status = "stale"
        elif report.issues:
            status = "blocked"
        else:
            status = "approved" if approval else "draft"
        payload = json.dumps(
            dict(
                actor_hash=hashlib.sha256(actor.actor_id.encode()).hexdigest(),
                assessment=digest,
                action=action,
                status=status,
                issues=[b.name for b in report.issues],
            ),
            sort_keys=True,
        )
        # The ledger uses functional roles for review and authoring events.
        role = "reviewer" if actor.role in (Role.REVIEWER, Role.ADMIN) else "editor"
        self.ledger.append("w9-" + uuid4().hex, "W9_REVIEW", role, payload)
        if status == "denied" or status == "owner_mismatch" or status == "stale":
            return ToolResult(ok=False, error=status)
        return ToolResult(
            ok=status != "blocked",
            error="blocked" if report.issues else None,
            output=ReviewOutput(status=status, digest=digest, assessment=report).canonical(),
        )

    def approve(self, actor: Actor, intake: Discovery, *, assessment_digest: str) -> ToolResult:
        """Explicit approval entry point bound to the reviewed assessment digest.

        Mirrors ``ArchitectureTool.approve`` and ``TaskGraphTool.approve`` so all
        three W9 stages expose the same digest-bound approval contract. It adds no
        authority: the same authentication, policy, owner and digest checks run.
        """
        return self.review(actor, intake, approve_digest=assessment_digest)
