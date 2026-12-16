"""W9.5 rollback execution gate and post-release evidence tests."""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from astra_coder.audit_ledger import AuditLedger
from astra_coder.auth import AuthenticationError
from astra_coder.policy import Actor, PolicyEngine, Role
from astra_coder.release_evidence import (
    GitAnchor,
    PostReleaseEvidenceRecorder,
    ReleaseLedgerEvent,
    RollbackGateResult,
    SmokeCheck,
    build_rollback_planning,
    create_rollback_execution_record,
    evaluate_rollback_gate,
    seal_post_release_smoke,
)
from test_architecture import principal
from w95_fixtures import NOW, make_request, verified_signature

ANCHOR = GitAnchor(
    ref="w7-baseline-safety-snapshot",
    commit="0469fbbbc56ee8e043be34ad36318c13e569ab2d",
)
PREIMAGE = "a" * 64
POSTIMAGE = "b" * 64


def verified_rollback(
    request,
    *,
    status: str = "passed",
    recovered: str = PREIMAGE,
    postimage: str = POSTIMAGE,
):
    execution = create_rollback_execution_record(
        request,
        operation_id="rb-1",
        preimage_sha256=PREIMAGE,
        postimage_sha256=postimage,
        recovered_sha256=recovered,
        executed_at=NOW - timedelta(minutes=5),
        executed_by="ops",
        verifier="auditor",
        verification_status="passed" if status == "passed" else "failed",
    )
    planning = build_rollback_planning(request, snapshot_anchor=ANCHOR)
    return planning, execution, evaluate_rollback_gate(request, planning, execution, now=NOW)


def test_planning_evidence_alone_is_blocked(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    planning = build_rollback_planning(request, snapshot_anchor=ANCHOR)
    gate = evaluate_rollback_gate(request, planning, now=NOW)
    assert gate.status == "blocked"
    assert "rollback_execution_missing" in gate.blocking_reasons
    assert gate.release_authorized is False
    assert gate.stage17_authorized is False
    assert gate.production_authorized is False
    assert gate.execution_binding is None


def test_executed_and_verified_rollback_passes_only_the_rollback_gate(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    planning = build_rollback_planning(request, snapshot_anchor=ANCHOR)
    execution = create_rollback_execution_record(
        request,
        operation_id="rb-1",
        preimage_sha256=PREIMAGE,
        postimage_sha256=POSTIMAGE,
        recovered_sha256=PREIMAGE,
        executed_at=NOW - timedelta(minutes=5),
        executed_by="ops",
        verifier="auditor",
        verification_status="passed",
    )
    gate = evaluate_rollback_gate(request, planning, execution, now=NOW)
    assert gate.status == "verified"
    assert gate.execution_binding == execution.record_digest
    assert gate.blocking_reasons == ()
    assert gate.release_authorized is False


def test_rollback_failures_are_kept_blocked(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    planning = build_rollback_planning(request, snapshot_anchor=ANCHOR)
    failed = create_rollback_execution_record(
        request,
        operation_id="rb-2",
        preimage_sha256=PREIMAGE,
        postimage_sha256=POSTIMAGE,
        recovered_sha256=POSTIMAGE,
        executed_at=NOW - timedelta(minutes=5),
        executed_by="ops",
        verifier="auditor",
        verification_status="failed",
    )
    gate = evaluate_rollback_gate(request, planning, failed, now=NOW)
    assert gate.status == "blocked"
    assert "rollback_execution_failed" in gate.blocking_reasons

    noop = create_rollback_execution_record(
        request,
        operation_id="rb-3",
        preimage_sha256=PREIMAGE,
        postimage_sha256=PREIMAGE,
        recovered_sha256=PREIMAGE,
        executed_at=NOW - timedelta(minutes=5),
        executed_by="ops",
        verifier="auditor",
        verification_status="passed",
    )
    noop_gate = evaluate_rollback_gate(request, planning, noop, now=NOW)
    assert noop_gate.status == "blocked"
    assert "rollback_execution_noop" in noop_gate.blocking_reasons

    with pytest.raises(ValidationError, match="rollback recovery mismatch"):
        create_rollback_execution_record(
            request,
            operation_id="rb-4",
            preimage_sha256=PREIMAGE,
            postimage_sha256=POSTIMAGE,
            recovered_sha256=POSTIMAGE,
            executed_at=NOW,
            executed_by="ops",
            verifier="auditor",
            verification_status="passed",
        )
    with pytest.raises(ValidationError, match="independent verifier"):
        create_rollback_execution_record(
            request,
            operation_id="rb-5",
            preimage_sha256=PREIMAGE,
            postimage_sha256=POSTIMAGE,
            recovered_sha256=PREIMAGE,
            executed_at=NOW,
            executed_by="ops",
            verifier="ops",
            verification_status="passed",
        )


def test_rollback_record_and_planning_tamper_are_blocked(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    planning, execution, gate = verified_rollback(request)
    assert gate.status == "verified"

    forged_execution = execution.model_copy(update={"record_digest": "0" * 64})
    tampered = evaluate_rollback_gate(request, planning, forged_execution, now=NOW)
    assert tampered.status == "blocked"
    assert "rollback_execution_invalid" in tampered.blocking_reasons

    forged_planning = planning.model_copy(update={"planning_binding": "0" * 64})
    tampered_planning = evaluate_rollback_gate(request, forged_planning, execution, now=NOW)
    assert tampered_planning.status == "blocked"
    assert "rollback_planning_invalid" in tampered_planning.blocking_reasons

    other = make_request(tmp_path / "other", prepared_by="coder-2")
    mismatched = evaluate_rollback_gate(other, planning, execution, now=NOW)
    assert mismatched.status == "blocked"
    # The rollback graph is identical across the fixture's requests, so the
    # cross-request mismatch is caught by the execution record's package bind.
    assert "rollback_execution_mismatch" in mismatched.blocking_reasons

    future = create_rollback_execution_record(
        request,
        operation_id="rb-future",
        preimage_sha256=PREIMAGE,
        postimage_sha256=POSTIMAGE,
        recovered_sha256=PREIMAGE,
        executed_at=NOW + timedelta(days=1),
        executed_by="ops",
        verifier="auditor",
        verification_status="passed",
    )
    future_gate = evaluate_rollback_gate(request, planning, future, now=NOW)
    assert future_gate.status == "blocked"
    assert "rollback_timestamp_invalid" in future_gate.blocking_reasons


def smoke_for(request, *, passed: bool = True):
    checks = (
        SmokeCheck(name="healthz", passed=passed, evidence_digest="1" * 64),
        SmokeCheck(name="release-endpoint", passed=True, evidence_digest="2" * 64),
    )
    return seal_post_release_smoke(request, environment="staging", checks=checks, observed_at=NOW)


def test_post_release_event_appends_only_after_every_gate_passes(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    verification, _key, store, _signers = verified_signature(tmp_path, request)
    _planning, _execution, gate = verified_rollback(request)
    smoke = smoke_for(request)
    ledger = AuditLedger(tmp_path / "release.db", Ed25519PrivateKey.generate(), "auditor")
    policy = PolicyEngine()
    recorder = PostReleaseEvidenceRecorder(policy, ledger, owner="owner")
    try:
        result = recorder.record(
            principal(Role.REVIEWER), request, smoke, verification, gate, now=NOW
        )
        assert result.ok, result.error
        event = ReleaseLedgerEvent.model_validate_json(result.output)
        assert event.event_type == "W9_RELEASE"
        assert event.outcome == "released"
        assert event.release_authorized is False
        assert event.stage17_authorized is False
        assert event.production_authorized is False
        assert event.binding_digest == request.binding_digest
        assert event.smoke_result_digest == smoke.result_digest
        assert event.attestation_digest == verification.attestation_digest
        ledger.verify()
        records = ledger.safe_records()
        assert len(records) == 1
        assert records[0]["event_type"] == "W9_RELEASE"
        serialized = str(records)
        assert "def export" not in serialized
        assert "Export monthly attendance" not in serialized
        assert "content" not in serialized
        assert event.event_digest in serialized

        again = recorder.record(
            principal(Role.REVIEWER), request, smoke, verification, gate, now=NOW
        )
        assert again.ok
        assert len(ledger.safe_records()) == 1
    finally:
        ledger.close()
        store.close()


def test_post_release_recorder_fails_closed(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    verification, _key, store, _signers = verified_signature(tmp_path, request)
    planning = build_rollback_planning(request, snapshot_anchor=ANCHOR)
    blocked_gate = evaluate_rollback_gate(request, planning, now=NOW)
    _p, _e, verified_gate = verified_rollback(request)
    smoke = smoke_for(request)
    failed_smoke = smoke_for(request, passed=False)
    ledger = AuditLedger(tmp_path / "release.db", Ed25519PrivateKey.generate(), "auditor")
    policy = PolicyEngine()
    recorder = PostReleaseEvidenceRecorder(policy, ledger, owner="owner")
    try:
        with pytest.raises(AuthenticationError):
            recorder.record(
                Actor(actor_id="ghost", role=Role.ADMIN),
                request,
                smoke,
                verification,
                verified_gate,
            )
        assert not recorder.record(
            principal(Role.VIEWER, "intruder"),
            request,
            smoke,
            verification,
            verified_gate,
        ).ok
        assert (
            recorder.record(
                principal(Role.REVIEWER), request, failed_smoke, verification, verified_gate
            ).error
            == "smoke_failed"
        )
        assert (
            recorder.record(
                principal(Role.REVIEWER), request, smoke, verification, blocked_gate
            ).error
            == "rollback_gate_blocked"
        )
        mismatched = replace(verification, request_digest="0" * 64)
        assert (
            recorder.record(
                principal(Role.REVIEWER), request, smoke, mismatched, verified_gate
            ).error
            == "signature_not_verified"
        )
        foreign = make_request(tmp_path / "foreign", prepared_by="coder-2")
        assert (
            recorder.record(
                principal(Role.REVIEWER), foreign, smoke, verification, verified_gate
            ).error
            == "evidence_mismatch"
        )
        assert recorder.record(
            principal(Role.REVIEWER), request, smoke, verification, verified_gate
        ).ok
        policy.set_kill_switch(principal(Role.ADMIN), True)
        assert (
            recorder.record(
                principal(Role.REVIEWER), request, smoke, verification, verified_gate
            ).error
            == "denied"
        )
        assert len(ledger.safe_records()) == 1
    finally:
        ledger.close()
        store.close()


def test_rollback_gate_result_cannot_claim_verified_without_execution() -> None:
    with pytest.raises(ValidationError, match="rollback gate execution missing"):
        RollbackGateResult(
            status="verified",
            planning_binding="0" * 64,
            evaluated_at="2026-12-16T12:00:00Z",
        )
    with pytest.raises(ValidationError, match="rollback gate status mismatch"):
        RollbackGateResult(
            status="blocked",
            planning_binding="0" * 64,
            evaluated_at="2026-12-16T12:00:00Z",
        )
