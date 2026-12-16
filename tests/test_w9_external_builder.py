"""W9.6 external-builder and governance tests: bounds, export checks, recovery chain."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from astra_coder.builder_due_diligence import (
    DIMENSIONS,
    BuilderCandidateRecord,
    BuilderDueDiligenceRecord,
    CandidateName,
    DimensionEvidence,
    record_evidence,
    replace_candidate,
)
from astra_coder.builder_governance import (
    BuilderGovernanceError,
    BuilderRecoveryRecord,
    RecoveryTransition,
    advance_recovery,
    evaluate_spend,
    govern_builder_task,
    recovery_ready,
)
from astra_coder.external_builder import (
    ApprovedInput,
    BuilderExportProvenance,
    BuilderTaskEnvelope,
    BuilderUsageRecord,
    validate_export,
)

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
DIGEST_C = "c" * 64
DIGEST_D = "d" * 64


def usage(cost_cents: int = 10) -> BuilderUsageRecord:
    return BuilderUsageRecord(input_tokens=100, output_tokens=50, cost_cents=cost_cents)


def make_envelope(
    candidate: CandidateName = "Dyad", ceiling_cents: int = 100
) -> BuilderTaskEnvelope:
    return BuilderTaskEnvelope(
        task_id="task-1",
        candidate=candidate,
        task="Generate a small CRUD module.",
        inputs=(ApprovedInput(path="src/app.py", sha256=DIGEST_A, size=10),),
        spend_ceiling_cents=ceiling_cents,
        timeout_seconds=60,
        egress_allow_list=("api.example.com",),
    )


def make_export(
    envelope: BuilderTaskEnvelope,
    *,
    cost_cents: int = 10,
    inspectable: bool = True,
    dependencies: tuple[str, ...] = ("fastapi==0.115.6",),
) -> BuilderExportProvenance:
    return BuilderExportProvenance.seal(
        candidate=envelope.candidate,
        source_digest=DIGEST_B,
        dependency_declarations=dependencies,
        inspectable=inspectable,
        usage=usage(cost_cents),
    )


def verified_due_diligence(
    candidate: CandidateName = "Dyad",
) -> BuilderDueDiligenceRecord:
    record = BuilderCandidateRecord(candidate=candidate)
    for dimension in DIMENSIONS:
        record = record_evidence(
            record,
            DimensionEvidence(
                dimension=dimension,
                evidence_digest=DIGEST_C,
                satisfies_requirement=True,
            ),
        )
    return replace_candidate(BuilderDueDiligenceRecord(), record)


def resumed_recovery(
    candidate: CandidateName = "Dyad", task_id: str = "task-1"
) -> BuilderRecoveryRecord:
    record = BuilderRecoveryRecord(candidate=candidate, task_id=task_id)
    record = advance_recovery(record, evidence_digest="1" * 64)
    record = advance_recovery(record, evidence_digest="2" * 64, charges_reconciled=True)
    return advance_recovery(record, evidence_digest="3" * 64, trusted_state_digest=DIGEST_D)


def test_envelope_rejects_unbounded_or_duplicate_inputs() -> None:
    envelope = make_envelope()
    dumped = envelope.model_dump()
    with pytest.raises(ValidationError):
        BuilderTaskEnvelope.model_validate({**dumped, "timeout_seconds": 0})
    with pytest.raises(ValidationError, match="duplicate_egress_host"):
        BuilderTaskEnvelope.model_validate(
            {**dumped, "egress_allow_list": ("api.example.com", "api.example.com")}
        )
    duplicate_input = ApprovedInput(path="src/app.py", sha256=DIGEST_A, size=10)
    with pytest.raises(ValidationError, match="duplicate_input_path"):
        BuilderTaskEnvelope.model_validate({**dumped, "inputs": (duplicate_input, duplicate_input)})


def test_approved_input_rejects_absolute_and_parent_paths() -> None:
    for path in ("/etc/passwd", "../secret", "src\\app.py"):
        with pytest.raises(ValidationError, match="invalid_input_path"):
            ApprovedInput(path=path, sha256=DIGEST_A, size=1)


def test_valid_export_is_accepted_without_authorization() -> None:
    decision = validate_export(make_envelope(), make_export(make_envelope()))
    assert decision.accepted is True
    assert decision.reasons == ()
    assert decision.release_authorized is False
    assert decision.stage17_authorized is False
    assert decision.production_authorized is False


def test_export_not_inspectable_is_rejected() -> None:
    envelope = make_envelope()
    decision = validate_export(envelope, make_export(envelope, inspectable=False))
    assert decision.accepted is False
    assert "export_not_inspectable" in decision.reasons


def test_export_without_dependency_declarations_is_rejected() -> None:
    envelope = make_envelope()
    decision = validate_export(envelope, make_export(envelope, dependencies=()))
    assert decision.accepted is False
    assert "dependency_declarations_missing" in decision.reasons


def test_export_over_spend_ceiling_is_rejected() -> None:
    envelope = make_envelope(ceiling_cents=50)
    decision = validate_export(envelope, make_export(envelope, cost_cents=60))
    assert decision.accepted is False
    assert "spend_ceiling_exceeded" in decision.reasons


def test_export_provenance_digest_mismatch_is_rejected() -> None:
    envelope = make_envelope()
    forged = make_export(envelope).model_copy(update={"provenance_digest": DIGEST_D})
    decision = validate_export(envelope, forged)
    assert decision.accepted is False
    assert "provenance_digest_mismatch" in decision.reasons


def test_export_candidate_mismatch_is_rejected() -> None:
    envelope = make_envelope()
    foreign = make_export(make_envelope(candidate="bolt.diy"))
    decision = validate_export(envelope, foreign)
    assert decision.accepted is False
    assert "candidate_mismatch" in decision.reasons


def test_export_authorization_flags_are_literal_false() -> None:
    export = make_export(make_envelope())
    assert export.release_authorized is False
    assert export.stage17_authorized is False
    assert export.production_authorized is False
    for flag in ("release_authorized", "stage17_authorized", "production_authorized"):
        with pytest.raises(ValidationError):
            BuilderExportProvenance.model_validate({**export.model_dump(), flag: True})


def test_seal_is_deterministic() -> None:
    envelope = make_envelope()
    assert make_export(envelope).provenance_digest == make_export(envelope).provenance_digest


def test_recovery_requires_the_full_sequential_chain() -> None:
    record = BuilderRecoveryRecord(candidate="Dyad", task_id="task-1")
    record = advance_recovery(record, evidence_digest="1" * 64)
    assert record.state == "REVOKED"
    record = advance_recovery(record, evidence_digest="2" * 64, charges_reconciled=True)
    assert record.state == "RECONCILED"
    with pytest.raises(ValidationError, match="resume_requires_trusted_state"):
        advance_recovery(record, evidence_digest="3" * 64)
    record = advance_recovery(record, evidence_digest="3" * 64, trusted_state_digest=DIGEST_D)
    assert record.state == "RESUMED"
    assert recovery_ready(record) is True


def test_recovery_skip_transition_is_rejected() -> None:
    with pytest.raises(ValidationError, match="invalid_recovery_transition"):
        RecoveryTransition(
            from_state="DISCONNECTED",
            to_state="RESUMED",
            evidence_digest=DIGEST_A,
        )


def test_recovery_chain_and_state_must_agree() -> None:
    with pytest.raises(ValidationError, match="recovery_state_mismatch"):
        BuilderRecoveryRecord(candidate="Dyad", task_id="task-1", state="REVOKED")
    with pytest.raises(ValidationError, match="reconciliation_before_state"):
        BuilderRecoveryRecord(candidate="Dyad", task_id="task-1", charges_reconciled=True)


def test_resume_without_reconciliation_is_rejected() -> None:
    record = BuilderRecoveryRecord(candidate="Dyad", task_id="task-1")
    record = advance_recovery(record, evidence_digest="1" * 64)
    record = advance_recovery(record, evidence_digest="2" * 64)
    with pytest.raises(ValidationError, match="resume_requires_reconciliation"):
        advance_recovery(record, evidence_digest="3" * 64, trusted_state_digest=DIGEST_D)


def test_already_resumed_fails_closed() -> None:
    with pytest.raises(BuilderGovernanceError, match="already_resumed"):
        advance_recovery(resumed_recovery(), evidence_digest="4" * 64)


def test_spend_decision_bounds() -> None:
    ceiling = make_envelope(ceiling_cents=100)
    allowed = evaluate_spend(usage(100), ceiling)
    assert allowed.within_ceiling is True
    assert allowed.release_authorized is False
    assert allowed.stage17_authorized is False
    assert allowed.production_authorized is False
    assert evaluate_spend(usage(101), ceiling).within_ceiling is False


def test_governance_rejects_unverified_candidate() -> None:
    envelope = make_envelope()
    decision = govern_builder_task(
        due_diligence=BuilderDueDiligenceRecord(),
        envelope=envelope,
        export=make_export(envelope),
        recovery=BuilderRecoveryRecord(candidate="Dyad", task_id="task-1"),
    )
    assert decision.accepted is False
    assert "candidate_unverified" in decision.reasons


def test_governance_accepts_only_when_all_conditions_hold() -> None:
    envelope = make_envelope()
    decision = govern_builder_task(
        due_diligence=verified_due_diligence(),
        envelope=envelope,
        export=make_export(envelope),
        recovery=resumed_recovery(),
    )
    assert decision.accepted is True
    assert decision.reasons == ()
    assert decision.release_authorized is False
    assert decision.stage17_authorized is False
    assert decision.production_authorized is False


def test_governance_blocks_incomplete_recovery() -> None:
    envelope = make_envelope()
    recovery = BuilderRecoveryRecord(candidate="Dyad", task_id="task-1")
    recovery = advance_recovery(recovery, evidence_digest="1" * 64)
    decision = govern_builder_task(
        due_diligence=verified_due_diligence(),
        envelope=envelope,
        export=make_export(envelope),
        recovery=recovery,
    )
    assert decision.accepted is False
    assert "recovery_not_resumed" in decision.reasons


def test_governance_binds_recovery_to_candidate_and_task() -> None:
    envelope = make_envelope()
    decision = govern_builder_task(
        due_diligence=verified_due_diligence(),
        envelope=envelope,
        export=make_export(envelope),
        recovery=resumed_recovery(task_id="other-task"),
    )
    assert decision.accepted is False
    assert "recovery_task_mismatch" in decision.reasons
