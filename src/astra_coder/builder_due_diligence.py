"""W9.6 due-diligence records for vendor-neutral external builder candidates.

Every blueprint candidate starts ``UNVERIFIED``. A candidate is promoted only
when all mandatory dimensions carry inspectable, satisfying evidence; a failing
dimension rejects it and missing evidence keeps it unverified (fail closed).
No function authorizes release, Stage 17 or production.
"""

from __future__ import annotations

from typing import Literal, Self

from pydantic import Field, model_validator

from .discovery import Contract
from .synthesis import Digest

CandidateName = Literal[
    "Dyad",
    "bolt.diy",
    "Blink.new",
    "Vercel v0",
    "December",
    "Open Lovable",
    "Appsmith",
    "ToolJet",
]

CANDIDATES: tuple[CandidateName, ...] = (
    "Dyad",
    "bolt.diy",
    "Blink.new",
    "Vercel v0",
    "December",
    "Open Lovable",
    "Appsmith",
    "ToolJet",
)

DueDiligenceDimension = Literal[
    "license_compatibility",
    "api_contract_stability",
    "credential_isolation",
    "cost_and_credit_ceilings",
    "source_code_ownership",
    "privacy_and_egress_bounds",
    "export_portability",
    "failure_recovery",
    "bounded_task_input_contract",
    "excess_spend_rejection",
]

DIMENSIONS: tuple[DueDiligenceDimension, ...] = (
    "license_compatibility",
    "api_contract_stability",
    "credential_isolation",
    "cost_and_credit_ceilings",
    "source_code_ownership",
    "privacy_and_egress_bounds",
    "export_portability",
    "failure_recovery",
    "bounded_task_input_contract",
    "excess_spend_rejection",
)

CandidateStatus = Literal["UNVERIFIED", "VERIFIED", "REJECTED"]


class BuilderDueDiligenceError(ValueError):
    """Due diligence failed closed with a stable machine code."""


class DimensionEvidence(Contract):
    """Recorded evidence for one mandatory due-diligence dimension."""

    dimension: DueDiligenceDimension
    evidence_digest: Digest
    satisfies_requirement: bool


class BuilderCandidateRecord(Contract):
    """One candidate; UNVERIFIED unless complete satisfying evidence exists."""

    candidate: CandidateName
    status: CandidateStatus = "UNVERIFIED"
    evidence: tuple[DimensionEvidence, ...] = Field(default=(), max_length=len(DIMENSIONS))
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def consistent(self) -> Self:
        dimensions = [item.dimension for item in self.evidence]
        if len(dimensions) != len(set(dimensions)):
            raise ValueError("duplicate_dimension")
        satisfied = {item.dimension for item in self.evidence if item.satisfies_requirement}
        if any(not item.satisfies_requirement for item in self.evidence):
            if self.status == "VERIFIED":
                raise ValueError("failed_dimension_cannot_verify")
        if self.status == "VERIFIED" and satisfied != set(DIMENSIONS):
            raise ValueError("incomplete_evidence_cannot_verify")
        return self

    def approved(self) -> bool:
        satisfied = {item.dimension for item in self.evidence if item.satisfies_requirement}
        return self.status == "VERIFIED" and satisfied == set(DIMENSIONS)


class DueDiligenceDecision(Contract):
    """Fail-closed evaluation of one candidate record."""

    candidate: CandidateName
    approved: bool
    status: CandidateStatus
    missing: tuple[DueDiligenceDimension, ...] = Field(max_length=len(DIMENSIONS))
    rejected: tuple[DueDiligenceDimension, ...] = Field(max_length=len(DIMENSIONS))
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class BuilderDueDiligenceRecord(Contract):
    """The complete eight-candidate due-diligence set, all UNVERIFIED by default."""

    candidates: tuple[BuilderCandidateRecord, ...] = Field(
        default_factory=lambda: tuple(
            BuilderCandidateRecord(candidate=candidate) for candidate in CANDIDATES
        ),
        min_length=len(CANDIDATES),
        max_length=len(CANDIDATES),
    )
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def complete(self) -> Self:
        names = [record.candidate for record in self.candidates]
        if len(names) != len(CANDIDATES) or set(names) != set(CANDIDATES):
            raise ValueError("candidate_set_mismatch")
        return self


def require_candidate(value: str) -> CandidateName:
    """Return a known candidate name or fail closed."""
    for candidate in CANDIDATES:
        if value == candidate:
            return candidate
    raise BuilderDueDiligenceError("unknown_candidate")


def candidate_record(
    record: BuilderDueDiligenceRecord, candidate: CandidateName
) -> BuilderCandidateRecord:
    """Return the record for one candidate or fail closed."""
    for item in record.candidates:
        if item.candidate == candidate:
            return item
    raise BuilderDueDiligenceError("unknown_candidate")


def replace_candidate(
    record: BuilderDueDiligenceRecord, updated: BuilderCandidateRecord
) -> BuilderDueDiligenceRecord:
    """Rebuild the set with one candidate replaced, revalidating everything."""
    return BuilderDueDiligenceRecord(
        candidates=tuple(
            updated if item.candidate == updated.candidate else item for item in record.candidates
        )
    )


def record_evidence(
    record: BuilderCandidateRecord, evidence: DimensionEvidence
) -> BuilderCandidateRecord:
    """Append evidence and recompute status; duplicates fail closed."""
    if any(item.dimension == evidence.dimension for item in record.evidence):
        raise BuilderDueDiligenceError("duplicate_dimension")
    merged = record.evidence + (evidence,)
    satisfied = {item.dimension for item in merged if item.satisfies_requirement}
    status: CandidateStatus
    if any(not item.satisfies_requirement for item in merged):
        status = "REJECTED"
    elif all(dimension in satisfied for dimension in DIMENSIONS):
        status = "VERIFIED"
    else:
        status = "UNVERIFIED"
    return BuilderCandidateRecord(
        candidate=record.candidate,
        status=status,
        evidence=merged,
    )


def evaluate_candidate(record: BuilderCandidateRecord) -> DueDiligenceDecision:
    """Evaluate one candidate without ever authorizing release or deployment."""
    satisfied = {item.dimension for item in record.evidence if item.satisfies_requirement}
    rejected = tuple(item.dimension for item in record.evidence if not item.satisfies_requirement)
    missing = tuple(dimension for dimension in DIMENSIONS if dimension not in satisfied)
    return DueDiligenceDecision(
        candidate=record.candidate,
        approved=record.status == "VERIFIED" and not missing and not rejected,
        status=record.status,
        missing=missing,
        rejected=rejected,
    )


__all__ = [
    "CANDIDATES",
    "DIMENSIONS",
    "BuilderCandidateRecord",
    "BuilderDueDiligenceError",
    "BuilderDueDiligenceRecord",
    "CandidateName",
    "CandidateStatus",
    "DimensionEvidence",
    "DueDiligenceDecision",
    "DueDiligenceDimension",
    "candidate_record",
    "evaluate_candidate",
    "record_evidence",
    "replace_candidate",
    "require_candidate",
]
