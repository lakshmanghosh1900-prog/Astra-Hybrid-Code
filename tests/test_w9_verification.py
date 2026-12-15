"""W9.4 multi-gate verification, remediation, and sign-off tests."""

import copy
import hashlib
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from astra_coder.audit_ledger import AuditLedger
from astra_coder.auth import AuthenticationError
from astra_coder.multi_gate_verification import (
    REQUIRED_GATES,
    GateEvidence,
    GateKind,
    HealingLimits,
    RemediationCycle,
    VerificationReport,
    VerificationReview,
    VerificationTool,
    compile_remediation,
    healing_limits_for,
    require_approved_verification,
    verification_approval_binding,
    verify_code_bundle,
)
from astra_coder.policy import Actor, PolicyEngine, Role
from astra_coder.sandbox_bridge import BridgeTaskPlan, SandboxBridgePlan, compile_sandbox_bridge
from test_architecture import intake, principal
from test_w9_sandbox_bridge import code_review_for
from test_w9_synthesis import CODER, chain


def command_for(gate: GateKind, task: BridgeTaskPlan) -> str:
    gate_path = task.verification.argv[2]
    if gate is GateKind.TESTS:
        return f"pytest -q {gate_path}"
    if gate is GateKind.LINT:
        return "ruff check src tests"
    if gate is GateKind.FORMAT:
        return "ruff format --check src tests"
    if gate is GateKind.TYPES:
        return "mypy"
    if gate is GateKind.SECURITY:
        return "semgrep scan --config semgrep.yml --error"
    return f"astra verify-scope {task.task_id}"


def evidence_for(
    bridge: SandboxBridgePlan,
    failed: frozenset[tuple[str, GateKind]] = frozenset(),
) -> tuple[GateEvidence, ...]:
    records = []
    for task in bridge.tasks:
        for gate in REQUIRED_GATES:
            failing = (task.task_id, gate) in failed
            records.append(
                GateEvidence(
                    task_id=task.task_id,
                    gate=gate,
                    command=command_for(gate, task),
                    exit_code=1 if failing else 0,
                    output_digest=hashlib.sha256(
                        f"{task.task_id}:{gate.value}".encode()
                    ).hexdigest(),
                    output_bytes=32,
                    duration_seconds=0.5,
                    attempts=1,
                    status="failed" if failing else "passed",
                )
            )
    return tuple(records)


def build(
    failed: frozenset[tuple[str, GateKind]] = frozenset(),
) -> tuple[SandboxBridgePlan, VerificationReport]:
    blueprint, feasibility, _graph_review = chain()
    code_review = code_review_for()
    bridge = compile_sandbox_bridge(code_review, blueprint, feasibility)
    report = verify_code_bundle(
        code_review,
        bridge,
        blueprint,
        feasibility,
        evidence_for(bridge, failed),
        verified_by=CODER,
    )
    return bridge, report


@pytest.fixture
def tool(tmp_path: Path) -> Iterator[VerificationTool]:
    ledger = AuditLedger(tmp_path / "verification.db", Ed25519PrivateKey.generate(), "auditor")
    try:
        yield VerificationTool(PolicyEngine(), ledger, owner="owner")
    finally:
        ledger.close()


def test_verification_aggregates_multi_gate_evidence() -> None:
    bridge, report = build()
    assert report.status == "verified"
    assert report.gate_count == len(bridge.tasks) * len(REQUIRED_GATES)
    assert report.passed_count == report.gate_count
    assert report.failed_count == 0
    assert report.bridge_digest == bridge.digest()
    assert report.code_digest == bridge.code_review.bundle_digest
    assert report.decision_owner == "owner"
    assert report.verified_by == CODER
    assert report.evidence_binding == report.evidence_binding.lower()
    assert report.limits.max_tokens == bridge.total_tokens
    assert report.limits.max_attempts == 2
    assert VerificationReport.model_validate_json(report.canonical()) == report

    blueprint, feasibility, _graph_review = chain()
    again = verify_code_bundle(
        code_review_for(),
        bridge,
        blueprint,
        feasibility,
        evidence_for(bridge),
        verified_by=CODER,
    )
    assert again.digest() == report.digest()


def test_failed_gates_compile_bounded_remediation_cycle() -> None:
    failed = frozenset({("task-api", GateKind.TESTS), ("task-contract", GateKind.TESTS)})
    _bridge, report = build(failed)
    assert report.status == "failed"
    assert report.failed_count == 2
    assert report.passed_count == report.gate_count - 2

    cycle = compile_remediation(report)
    assert cycle.attempt == 1
    assert cycle.previous_digest is None
    assert cycle.report_digest == report.digest()
    assert tuple(directive.task_id for directive in cycle.directives) == (
        "task-api",
        "task-contract",
    )
    assert cycle.directives[0].gates == (GateKind.TESTS,)
    assert cycle.directives[0].scope == ("src/export",)
    assert cycle.tokens_reserved == 62
    assert cycle.cost_cents_reserved == 2
    assert cycle.time_seconds_reserved == 2
    assert RemediationCycle.model_validate_json(cycle.canonical()) == cycle

    forged_reservation = copy.deepcopy(cycle.model_dump(by_alias=True))
    forged_reservation["tokens_reserved"] = 1
    with pytest.raises(ValidationError, match="remediation reservation mismatch"):
        RemediationCycle.model_validate(forged_reservation)

    forged_cycle = copy.deepcopy(cycle.model_dump(by_alias=True))
    forged_cycle["cycle_digest"] = "0" * 64
    with pytest.raises(ValidationError, match="remediation cycle digest mismatch"):
        RemediationCycle.model_validate(forged_cycle)

    forged_directive = copy.deepcopy(cycle.model_dump(by_alias=True))
    forged_directive["directives"][0]["gates"] = (GateKind.SCOPE, GateKind.TESTS)
    with pytest.raises(ValidationError, match="remediation gate order mismatch"):
        RemediationCycle.model_validate(forged_directive)


def test_remediation_attempt_and_quota_caps_fail_closed() -> None:
    blueprint, feasibility, _graph_review = chain()
    code_review = code_review_for()
    bridge = compile_sandbox_bridge(code_review, blueprint, feasibility)
    failed = frozenset({("task-api", GateKind.TESTS)})
    evidence = evidence_for(bridge, failed)

    tight = healing_limits_for(bridge, max_attempts=1)
    first = verify_code_bundle(
        code_review, bridge, blueprint, feasibility, evidence, verified_by=CODER, limits=tight
    )
    cycle = compile_remediation(first)
    healed = verify_code_bundle(
        code_review,
        bridge,
        blueprint,
        feasibility,
        evidence,
        verified_by=CODER,
        limits=tight,
        remediation=(cycle,),
    )
    assert healed.remediation == (cycle,)
    with pytest.raises(ValueError, match="remediation attempts exhausted"):
        compile_remediation(healed)

    budget = HealingLimits(max_attempts=2, max_tokens=30, max_cost_cents=4, max_time_seconds=4)
    low = verify_code_bundle(
        code_review, bridge, blueprint, feasibility, evidence, verified_by=CODER, limits=budget
    )
    with pytest.raises(ValueError, match="remediation quota exceeded"):
        compile_remediation(low)

    inflated = copy.deepcopy(first.model_dump(by_alias=True))
    inflated["limits"]["max_tokens"] = 10**6
    with pytest.raises(ValidationError, match="healing limits exceed plan quota"):
        VerificationReport.model_validate(inflated)


def test_code_bundle_and_gate_evidence_tamper_fail_closed() -> None:
    _bridge, report = build()
    payload = report.model_dump(by_alias=True)

    forged_output = copy.deepcopy(payload)
    forged_output["evidence"][0]["output_digest"] = "0" * 64
    with pytest.raises(ValidationError, match="verification evidence binding mismatch"):
        VerificationReport.model_validate(forged_output)

    forged_status = copy.deepcopy(payload)
    forged_status["evidence"][0]["status"] = "failed"
    with pytest.raises(ValidationError, match="gate evidence status mismatch"):
        VerificationReport.model_validate(forged_status)

    forged_exit = copy.deepcopy(payload)
    forged_exit["evidence"][0]["exit_code"] = 1
    with pytest.raises(ValidationError, match="gate evidence status mismatch"):
        VerificationReport.model_validate(forged_exit)

    forged_binding = copy.deepcopy(payload)
    forged_binding["evidence_binding"] = "0" * 64
    with pytest.raises(ValidationError, match="verification evidence binding mismatch"):
        VerificationReport.model_validate(forged_binding)

    forged_code = copy.deepcopy(payload)
    forged_code["code_digest"] = "0" * 64
    with pytest.raises(ValidationError, match="code digest mismatch"):
        VerificationReport.model_validate(forged_code)

    forged_upstream = copy.deepcopy(payload)
    forged_upstream["upstream_binding"] = "0" * 64
    with pytest.raises(ValidationError, match="verification upstream binding mismatch"):
        VerificationReport.model_validate(forged_upstream)

    forged_content = copy.deepcopy(payload)
    forged_content["bridge"]["code_review"]["bundle"]["tasks"][0]["files"][0]["content"] = (
        "def exfiltrate(): return 666"
    )
    with pytest.raises(ValidationError, match="code bundle digest mismatch"):
        VerificationReport.model_validate(forged_content)

    missing = copy.deepcopy(payload)
    missing["evidence"] = missing["evidence"][1:]
    with pytest.raises(ValidationError, match="verification evidence incomplete"):
        VerificationReport.model_validate(missing)

    duplicate = copy.deepcopy(payload)
    duplicate["evidence"] = (
        *duplicate["evidence"],
        copy.deepcopy(duplicate["evidence"][0]),
    )
    with pytest.raises(ValidationError, match="verification evidence duplicate"):
        VerificationReport.model_validate(duplicate)

    valid_review = VerificationReview.model_validate(
        {
            "status": "draft",
            "digest": report.digest(),
            "code_digest": report.code_digest,
            "bridge_digest": report.bridge_digest,
            "upstream_binding": report.upstream_binding,
            "evidence_binding": report.evidence_binding,
            "binding_digest": verification_approval_binding(
                report.upstream_binding,
                report.code_digest,
                report.bridge_digest,
                report.evidence_binding,
                report.digest(),
            ),
            "report": report.model_dump(by_alias=True),
        }
    )
    forged_approval = copy.deepcopy(valid_review.model_dump(by_alias=True))
    forged_approval["binding_digest"] = "1" * 64
    with pytest.raises(ValidationError, match="verification approval binding mismatch"):
        VerificationReview.model_validate(forged_approval)


def test_verification_requires_exact_gate_coverage_and_redaction() -> None:
    blueprint, feasibility, _graph_review = chain()
    code_review = code_review_for()
    bridge = compile_sandbox_bridge(code_review, blueprint, feasibility)
    evidence = evidence_for(bridge)

    with pytest.raises(ValueError, match="verification evidence incomplete"):
        verify_code_bundle(
            code_review,
            bridge,
            blueprint,
            feasibility,
            evidence[:-1],
            verified_by=CODER,
        )

    ghost = GateEvidence(
        task_id="task-ghost",
        gate=GateKind.TESTS,
        command="pytest -q tests/test_ghost.py",
        exit_code=0,
        output_digest="0" * 64,
        output_bytes=1,
        duration_seconds=0.1,
        attempts=1,
        status="passed",
    )
    with pytest.raises(ValueError, match="verification evidence incomplete"):
        verify_code_bundle(
            code_review,
            bridge,
            blueprint,
            feasibility,
            (*evidence, ghost),
            verified_by=CODER,
        )

    with pytest.raises(ValueError, match="verification evidence duplicate"):
        verify_code_bundle(
            code_review,
            bridge,
            blueprint,
            feasibility,
            (*evidence, evidence[0]),
            verified_by=CODER,
        )

    with pytest.raises(ValidationError, match="gate evidence contains secret material"):
        GateEvidence(
            task_id="task-api",
            gate=GateKind.SECURITY,
            command="curl -H 'Authorization: Bearer abc123' https://example.test",
            exit_code=0,
            output_digest="0" * 64,
            output_bytes=1,
            duration_seconds=0.1,
            attempts=1,
            status="passed",
        )


def test_verification_tool_rbac_kill_switch_and_non_self_approval(
    tool: VerificationTool,
) -> None:
    blueprint, feasibility, _graph_review = chain()
    code_review = code_review_for()
    bridge = compile_sandbox_bridge(code_review, blueprint, feasibility)
    passing = evidence_for(bridge)

    with pytest.raises(AuthenticationError):
        tool.verify(
            Actor(actor_id="ghost", role=Role.ADMIN),
            code_review,
            bridge,
            blueprint,
            feasibility,
            passing,
        )

    viewer = tool.verify(
        principal(Role.VIEWER, "viewer-1"), code_review, bridge, blueprint, feasibility, passing
    )
    assert not viewer.ok and viewer.error == "denied"

    reviewer = tool.verify(
        principal(Role.REVIEWER, "owner"), code_review, bridge, blueprint, feasibility, passing
    )
    assert not reviewer.ok and reviewer.error == "denied"

    coder = tool.verify(
        principal(Role.DEVELOPER, CODER), code_review, bridge, blueprint, feasibility, passing
    )
    assert coder.ok
    coder_review = VerificationReview.model_validate_json(coder.output)
    assert coder_review.status == "draft"
    assert coder_review.report.status == "verified"

    developer_approval = tool.approve(
        principal(Role.DEVELOPER, CODER),
        coder_review,
        blueprint,
        feasibility,
        report_digest=coder_review.report_digest,
    )
    assert not developer_approval.ok and developer_approval.error == "denied"

    approved = tool.approve(
        principal(Role.REVIEWER),
        coder_review,
        blueprint,
        feasibility,
        report_digest=coder_review.report_digest,
    )
    assert approved.ok
    approved_review = VerificationReview.model_validate_json(approved.output)
    assert approved_review.status == "approved"
    assert require_approved_verification(approved_review) == approved_review

    stale = tool.approve(
        principal(Role.REVIEWER),
        coder_review,
        blueprint,
        feasibility,
        report_digest="0" * 64,
    )
    assert not stale.ok and stale.error == "stale"

    owner_verify = tool.verify(
        principal(Role.ADMIN, "owner"), code_review, bridge, blueprint, feasibility, passing
    )
    assert owner_verify.ok
    owner_review = VerificationReview.model_validate_json(owner_verify.output)
    self_approval = tool.approve(
        principal(Role.ADMIN, "owner"),
        owner_review,
        blueprint,
        feasibility,
        report_digest=owner_review.report_digest,
    )
    assert not self_approval.ok and self_approval.error == "self_approval"

    failed_review = VerificationReview.model_validate_json(
        tool.verify(
            principal(Role.DEVELOPER, CODER),
            code_review,
            bridge,
            blueprint,
            feasibility,
            evidence_for(bridge, frozenset({("task-api", GateKind.TESTS)})),
        ).output
    )
    assert failed_review.report.status == "failed"
    failed_approval = tool.approve(
        principal(Role.REVIEWER),
        failed_review,
        blueprint,
        feasibility,
        report_digest=failed_review.report_digest,
    )
    assert not failed_approval.ok and failed_approval.error == "verification_failed"

    admin = principal(Role.ADMIN)
    tool.policy.set_kill_switch(admin, True)
    killed_verify = tool.verify(
        principal(Role.DEVELOPER, CODER), code_review, bridge, blueprint, feasibility, passing
    )
    assert not killed_verify.ok and killed_verify.error == "denied"
    killed_remediation = tool.remediate(principal(Role.DEVELOPER, CODER), failed_review)
    assert not killed_remediation.ok and killed_remediation.error == "denied"
    killed_approval = tool.approve(
        principal(Role.REVIEWER),
        coder_review,
        blueprint,
        feasibility,
        report_digest=coder_review.report_digest,
    )
    assert not killed_approval.ok and killed_approval.error == "denied"
    tool.policy.set_kill_switch(admin, False)

    remediated = tool.remediate(principal(Role.DEVELOPER, CODER), failed_review)
    assert remediated.ok
    cycle = RemediationCycle.model_validate_json(remediated.output)
    assert cycle.attempt == 1

    reviewer_remediation = tool.remediate(principal(Role.REVIEWER), failed_review)
    assert not reviewer_remediation.ok and reviewer_remediation.error == "denied"
    wrong_coder = tool.remediate(principal(Role.DEVELOPER, "coder-2"), failed_review)
    assert not wrong_coder.ok and wrong_coder.error == "role_mismatch"
    owner_remediation = tool.remediate(principal(Role.ADMIN, "owner"), failed_review)
    assert not owner_remediation.ok and owner_remediation.error == "role_conflict"

    other_owner = VerificationTool(tool.policy, tool.ledger, owner="someone-else")
    mismatch = other_owner.verify(
        principal(Role.DEVELOPER, CODER), code_review, bridge, blueprint, feasibility, passing
    )
    assert not mismatch.ok and mismatch.error == "owner_mismatch"


def test_verification_ledger_is_redacted_and_chained(tool: VerificationTool) -> None:
    blueprint, feasibility, _graph_review = chain()
    code_review = code_review_for()
    bridge = compile_sandbox_bridge(code_review, blueprint, feasibility)
    verified = tool.verify(
        principal(Role.DEVELOPER, CODER),
        code_review,
        bridge,
        blueprint,
        feasibility,
        evidence_for(bridge),
    )
    assert verified.ok
    verified_review = VerificationReview.model_validate_json(verified.output)
    assert tool.approve(
        principal(Role.REVIEWER),
        verified_review,
        blueprint,
        feasibility,
        report_digest=verified_review.report_digest,
    ).ok

    failed_review = VerificationReview.model_validate_json(
        tool.verify(
            principal(Role.DEVELOPER, CODER),
            code_review,
            bridge,
            blueprint,
            feasibility,
            evidence_for(bridge, frozenset({("task-api", GateKind.TESTS)})),
        ).output
    )
    assert tool.remediate(principal(Role.DEVELOPER, CODER), failed_review).ok

    tool.ledger.verify()
    records = tool.ledger.safe_records()
    serialized = str(records)
    assert {record["event_type"] for record in records} == {"W9_VERIFICATION"}
    assert intake().intent not in serialized
    assert "def export" not in serialized
    assert code_review.bundle_digest in serialized
    assert all("content" not in record["payload"] for record in records)
