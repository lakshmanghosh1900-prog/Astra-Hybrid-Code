"""W9.6 governance: spend ceilings and the fail-closed recovery state machine.

Recovery is permitted only along ``DISCONNECTED -> REVOKED -> RECONCILED ->
RESUMED``. Resuming requires reconciled charges and a trusted local state
digest, and a governance decision is accepted only for a verified candidate,
a valid export, a bounded spend and a ready recovery record. No function
authorizes release, Stage 17 or production.
"""

from __future__ import annotations

from typing import Literal, Self

from pydantic import Field, model_validator

from .builder_due_diligence import (
    BuilderDueDiligenceRecord,
    CandidateName,
    candidate_record,
)
from .discovery import Amount, Contract, Text
from .external_builder import (
    BuilderExportProvenance,
    BuilderTaskEnvelope,
    BuilderUsageRecord,
    validate_export,
)
from .synthesis import Digest

RecoveryState = Literal["DISCONNECTED", "REVOKED", "RECONCILED", "RESUMED"]

_NEXT: dict[RecoveryState, RecoveryState] = {
    "DISCONNECTED": "REVOKED",
    "REVOKED": "RECONCILED",
    "RECONCILED": "RESUMED",
}


class BuilderGovernanceError(ValueError):
    """Governance failed closed with a stable machine code."""


class RecoveryTransition(Contract):
    """One evidence-bound step of the recovery chain."""

    from_state: RecoveryState
    to_state: RecoveryState
    evidence_digest: Digest

    @model_validator(mode="after")
    def sequential(self) -> Self:
        if _NEXT.get(self.from_state) != self.to_state:
            raise ValueError("invalid_recovery_transition")
        return self


class BuilderRecoveryRecord(Contract):
    """Recovery state for one candidate task; never an authorization."""

    candidate: CandidateName
    task_id: Text
    state: RecoveryState = "DISCONNECTED"
    transitions: tuple[RecoveryTransition, ...] = Field(default=(), max_length=3)
    charges_reconciled: bool = False
    trusted_state_digest: Digest | None = None
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def consistent(self) -> Self:
        state: RecoveryState = "DISCONNECTED"
        for transition in self.transitions:
            if transition.from_state != state:
                raise ValueError("recovery_chain_broken")
            state = transition.to_state
        if state != self.state:
            raise ValueError("recovery_state_mismatch")
        if self.charges_reconciled and self.state not in ("RECONCILED", "RESUMED"):
            raise ValueError("reconciliation_before_state")
        if self.state == "RESUMED" and not self.charges_reconciled:
            raise ValueError("resume_requires_reconciliation")
        if self.state == "RESUMED" and self.trusted_state_digest is None:
            raise ValueError("resume_requires_trusted_state")
        return self


def advance_recovery(
    record: BuilderRecoveryRecord,
    *,
    evidence_digest: str,
    charges_reconciled: bool | None = None,
    trusted_state_digest: str | None = None,
) -> BuilderRecoveryRecord:
    """Advance exactly one state; skips and premature resumes fail closed."""
    next_state = _NEXT.get(record.state)
    if next_state is None:
        raise BuilderGovernanceError("already_resumed")
    transition = RecoveryTransition(
        from_state=record.state,
        to_state=next_state,
        evidence_digest=evidence_digest,
    )
    return BuilderRecoveryRecord(
        candidate=record.candidate,
        task_id=record.task_id,
        state=next_state,
        transitions=record.transitions + (transition,),
        charges_reconciled=(
            record.charges_reconciled if charges_reconciled is None else charges_reconciled
        ),
        trusted_state_digest=(
            record.trusted_state_digest if trusted_state_digest is None else trusted_state_digest
        ),
    )


def recovery_ready(record: BuilderRecoveryRecord) -> bool:
    """A fresh task or a fully resumed recovery may proceed; anything else blocks."""
    return record.state == "RESUMED" or (record.state == "DISCONNECTED" and not record.transitions)


class SpendDecision(Contract):
    """Bounded spend evaluation; never an authorization."""

    within_ceiling: bool
    spent_cents: Amount
    ceiling_cents: Amount
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


def evaluate_spend(usage: BuilderUsageRecord, envelope: BuilderTaskEnvelope) -> SpendDecision:
    """Compare metered cost against the envelope ceiling."""
    return SpendDecision(
        within_ceiling=usage.cost_cents <= envelope.spend_ceiling_cents,
        spent_cents=usage.cost_cents,
        ceiling_cents=envelope.spend_ceiling_cents,
    )


class BuilderGovernanceDecision(Contract):
    """Combined fail-closed decision for one builder task."""

    candidate: CandidateName
    accepted: bool
    reasons: tuple[Text, ...] = Field(default=(), max_length=16)
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


def govern_builder_task(
    *,
    due_diligence: BuilderDueDiligenceRecord,
    envelope: BuilderTaskEnvelope,
    export: BuilderExportProvenance,
    recovery: BuilderRecoveryRecord,
) -> BuilderGovernanceDecision:
    """Accept only a verified candidate, valid export, bounded spend and ready recovery."""
    reasons: list[str] = []
    if envelope.candidate != export.candidate:
        reasons.append("candidate_mismatch")
    if recovery.candidate != envelope.candidate:
        reasons.append("recovery_candidate_mismatch")
    if recovery.task_id != envelope.task_id:
        reasons.append("recovery_task_mismatch")
    if not candidate_record(due_diligence, envelope.candidate).approved():
        reasons.append("candidate_unverified")
    reasons.extend(validate_export(envelope, export).reasons)
    if not evaluate_spend(export.usage, envelope).within_ceiling:
        reasons.append("spend_ceiling_exceeded")
    if not recovery_ready(recovery):
        reasons.append("recovery_not_resumed")
    unique = tuple(dict.fromkeys(reasons))
    return BuilderGovernanceDecision(
        candidate=envelope.candidate,
        accepted=not unique,
        reasons=unique,
    )


__all__ = [
    "BuilderGovernanceDecision",
    "BuilderGovernanceError",
    "BuilderRecoveryRecord",
    "RecoveryState",
    "RecoveryTransition",
    "SpendDecision",
    "advance_recovery",
    "evaluate_spend",
    "govern_builder_task",
    "recovery_ready",
]
