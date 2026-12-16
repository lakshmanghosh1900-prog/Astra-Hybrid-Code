"""W9.6 due-diligence tests: eight UNVERIFIED candidates and fail-closed promotion."""

from __future__ import annotations

import hashlib

import pytest
from pydantic import ValidationError

from astra_coder.builder_due_diligence import (
    CANDIDATES,
    DIMENSIONS,
    BuilderCandidateRecord,
    BuilderDueDiligenceError,
    BuilderDueDiligenceRecord,
    CandidateName,
    DimensionEvidence,
    DueDiligenceDimension,
    candidate_record,
    evaluate_candidate,
    record_evidence,
    replace_candidate,
    require_candidate,
)


def satisfying_evidence(dimension: DueDiligenceDimension) -> DimensionEvidence:
    return DimensionEvidence(
        dimension=dimension,
        evidence_digest=hashlib.sha256(dimension.encode()).hexdigest(),
        satisfies_requirement=True,
    )


def failing_evidence(dimension: DueDiligenceDimension) -> DimensionEvidence:
    return DimensionEvidence(
        dimension=dimension,
        evidence_digest=hashlib.sha256(dimension.encode()).hexdigest(),
        satisfies_requirement=False,
    )


def fully_evidenced(candidate: CandidateName = "Dyad") -> BuilderCandidateRecord:
    record = BuilderCandidateRecord(candidate=candidate)
    for dimension in DIMENSIONS:
        record = record_evidence(record, satisfying_evidence(dimension))
    return record


def test_all_eight_candidates_start_unverified() -> None:
    record = BuilderDueDiligenceRecord()
    assert tuple(item.candidate for item in record.candidates) == CANDIDATES
    assert len(record.candidates) == 8
    for item in record.candidates:
        assert item.status == "UNVERIFIED"
        assert item.evidence == ()
        assert evaluate_candidate(item).approved is False
    assert record.release_authorized is False
    assert record.stage17_authorized is False
    assert record.production_authorized is False


def test_unknown_candidate_is_rejected() -> None:
    with pytest.raises(ValidationError):
        BuilderCandidateRecord.model_validate({"candidate": "Unknown Builder"})
    with pytest.raises(BuilderDueDiligenceError, match="unknown_candidate"):
        require_candidate("Unknown Builder")


def test_missing_dimensions_keep_candidate_unverified() -> None:
    record = BuilderCandidateRecord(candidate="Dyad")
    record = record_evidence(record, satisfying_evidence("license_compatibility"))
    decision = evaluate_candidate(record)
    assert record.status == "UNVERIFIED"
    assert decision.approved is False
    assert "license_compatibility" not in decision.missing
    assert len(decision.missing) == len(DIMENSIONS) - 1


def test_failing_dimension_rejects_candidate() -> None:
    record = BuilderCandidateRecord(candidate="Dyad")
    record = record_evidence(record, failing_evidence("privacy_and_egress_bounds"))
    decision = evaluate_candidate(record)
    assert record.status == "REJECTED"
    assert decision.approved is False
    assert decision.rejected == ("privacy_and_egress_bounds",)


def test_duplicate_dimension_evidence_fails_closed() -> None:
    record = BuilderCandidateRecord(candidate="Dyad")
    record = record_evidence(record, satisfying_evidence("license_compatibility"))
    with pytest.raises(BuilderDueDiligenceError, match="duplicate_dimension"):
        record_evidence(record, satisfying_evidence("license_compatibility"))


def test_complete_satisfying_evidence_verifies_candidate() -> None:
    record = fully_evidenced()
    decision = evaluate_candidate(record)
    assert record.status == "VERIFIED"
    assert record.approved() is True
    assert decision.approved is True
    assert decision.missing == ()
    assert decision.rejected == ()


def test_verified_status_requires_complete_evidence() -> None:
    with pytest.raises(ValidationError, match="incomplete_evidence_cannot_verify"):
        BuilderCandidateRecord(candidate="Dyad", status="VERIFIED")


def test_failed_dimension_cannot_be_verified() -> None:
    with pytest.raises(ValidationError, match="failed_dimension_cannot_verify"):
        BuilderCandidateRecord(
            candidate="Dyad",
            status="VERIFIED",
            evidence=(failing_evidence("license_compatibility"),),
        )


def test_due_diligence_record_requires_exact_candidate_set() -> None:
    with pytest.raises(ValidationError):
        BuilderDueDiligenceRecord(candidates=())
    duplicate = (BuilderCandidateRecord(candidate="Dyad"),) * 8
    with pytest.raises(ValidationError, match="candidate_set_mismatch"):
        BuilderDueDiligenceRecord(candidates=duplicate)


def test_replace_candidate_updates_one_record_only() -> None:
    record = BuilderDueDiligenceRecord()
    record = replace_candidate(record, fully_evidenced("bolt.diy"))
    assert candidate_record(record, "bolt.diy").status == "VERIFIED"
    assert candidate_record(record, "Dyad").status == "UNVERIFIED"
    assert len(record.candidates) == 8


def test_authorization_flags_are_literal_false() -> None:
    record = BuilderCandidateRecord(candidate="Dyad")
    assert record.release_authorized is False
    assert record.stage17_authorized is False
    assert record.production_authorized is False
    for flag in ("release_authorized", "stage17_authorized", "production_authorized"):
        with pytest.raises(ValidationError):
            BuilderCandidateRecord.model_validate({"candidate": "Dyad", flag: True})
