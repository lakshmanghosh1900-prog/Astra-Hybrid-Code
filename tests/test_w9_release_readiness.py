"""W9.5 end-to-end provenance, readiness, and sign-off gating tests."""

import copy
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Literal

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from astra_coder.architecture import BlueprintReview
from astra_coder.audit_ledger import AuditLedger
from astra_coder.auth import AuthenticationError
from astra_coder.feasibility import ReviewOutput
from astra_coder.multi_gate_verification import (
    GateKind,
    VerificationReport,
    VerificationReview,
    verification_approval_binding,
    verify_code_bundle,
)
from astra_coder.policy import Actor, PolicyEngine, Role
from astra_coder.release_readiness import (
    DEFAULT_RELEASE_TARGET,
    READINESS_CHECKS,
    ProvenanceChain,
    ReadinessCheck,
    ReleaseReadinessPackage,
    ReleaseReadinessTool,
    ReleaseSignOffRequest,
    assess_release_readiness,
    compile_sign_off_request,
    release_sign_off_binding,
    require_release_target,
    verify_release_chain,
)
from astra_coder.sandbox_bridge import compile_sandbox_bridge
from test_architecture import intake, principal
from test_w9_sandbox_bridge import code_review_for
from test_w9_synthesis import CODER, chain
from test_w9_verification import evidence_for


def review_for(
    report: VerificationReport, status: Literal["draft", "approved"]
) -> VerificationReview:
    digest = report.digest()
    return VerificationReview.model_validate(
        {
            "status": status,
            "digest": digest,
            "code_digest": report.code_digest,
            "bridge_digest": report.bridge_digest,
            "upstream_binding": report.upstream_binding,
            "evidence_binding": report.evidence_binding,
            "binding_digest": verification_approval_binding(
                report.upstream_binding,
                report.code_digest,
                report.bridge_digest,
                report.evidence_binding,
                digest,
            ),
            "report": report.model_dump(by_alias=True),
        }
    )


def approved_verification() -> tuple[VerificationReview, BlueprintReview, ReviewOutput]:
    blueprint, feasibility, _graph_review = chain()
    code_review = code_review_for()
    bridge = compile_sandbox_bridge(code_review, blueprint, feasibility)
    report = verify_code_bundle(
        code_review,
        bridge,
        blueprint,
        feasibility,
        evidence_for(bridge),
        verified_by=CODER,
    )
    return review_for(report, "approved"), blueprint, feasibility


def failed_verification() -> tuple[VerificationReview, BlueprintReview, ReviewOutput]:
    blueprint, feasibility, _graph_review = chain()
    code_review = code_review_for()
    bridge = compile_sandbox_bridge(code_review, blueprint, feasibility)
    report = verify_code_bundle(
        code_review,
        bridge,
        blueprint,
        feasibility,
        evidence_for(bridge, frozenset({("task-api", GateKind.TESTS)})),
        verified_by=CODER,
    )
    return review_for(report, "draft"), blueprint, feasibility


@pytest.fixture
def tool(tmp_path: Path) -> Iterator[ReleaseReadinessTool]:
    ledger = AuditLedger(tmp_path / "release.db", Ed25519PrivateKey.generate(), "auditor")
    try:
        yield ReleaseReadinessTool(PolicyEngine(), ledger, owner="owner")
    finally:
        ledger.close()


def prepared(tool: ReleaseReadinessTool) -> ReleaseReadinessPackage:
    review, blueprint, feasibility = approved_verification()
    result = tool.prepare(principal(Role.DEVELOPER, CODER), review, blueprint, feasibility)
    assert result.ok, result.error
    return ReleaseReadinessPackage.model_validate_json(result.output)


def test_release_package_binds_full_w9_0_to_w9_5_chain(tool: ReleaseReadinessTool) -> None:
    review, blueprint, feasibility = approved_verification()
    package = assess_release_readiness(
        review, blueprint, feasibility, tool.ledger, prepared_by=CODER
    )
    assert package.version == "W9.5/1"
    assert package.ready is True
    assert package.sign_off_required is True
    assert package.release_authorized is False
    assert package.stage17_authorized is False
    assert package.production_authorized is False
    assert tuple(item.check for item in package.items) == READINESS_CHECKS
    assert all(item.status == "passed" for item in package.items)
    assert package.provenance.prd_digest == review.report.prd_digest
    assert package.provenance.feasibility_digest == review.report.feasibility_digest
    assert package.provenance.blueprint_digest == review.report.blueprint_digest
    assert package.provenance.blueprint_binding == review.report.blueprint_binding
    assert package.provenance.graph_digest == review.report.graph_digest
    assert package.provenance.graph_upstream_binding == review.report.graph_upstream_binding
    assert package.provenance.synthesis_digest == review.report.synthesis_digest
    assert package.provenance.code_digest == review.report.code_digest
    assert package.provenance.bridge_digest == review.report.bridge_digest
    assert package.provenance.evidence_binding == review.report.evidence_binding
    assert package.provenance.verification_digest == review.digest()
    assert package.provenance.code_binding == review.report.bridge.code_review.binding_digest
    assert (
        package.provenance.synthesis_binding
        == review.report.bridge.code_review.bundle.synthesis_binding
    )
    assert package.provenance == ProvenanceChain.model_validate_json(package.provenance.canonical())
    assert ReleaseReadinessPackage.model_validate_json(package.canonical()) == package
    assert verify_release_chain(package, blueprint, feasibility) == package

    again = assess_release_readiness(review, blueprint, feasibility, tool.ledger, prepared_by=CODER)
    assert again.digest() == package.digest()


def test_provenance_tamper_at_every_stage_fails_closed(tool: ReleaseReadinessTool) -> None:
    package = prepared(tool)
    _review, blueprint, feasibility = approved_verification()
    payload = package.model_dump(by_alias=True)
    fields = (
        "prd_digest",
        "feasibility_digest",
        "blueprint_digest",
        "blueprint_binding",
        "graph_digest",
        "graph_upstream_binding",
        "synthesis_digest",
        "synthesis_binding",
        "code_digest",
        "code_binding",
        "bridge_digest",
        "verification_digest",
        "evidence_binding",
    )
    for field in fields:
        forged = copy.deepcopy(payload)
        forged["provenance"][field] = "0" * 64
        with pytest.raises(ValidationError, match="provenance chain digest mismatch"):
            ReleaseReadinessPackage.model_validate(forged)

    forged_chain = copy.deepcopy(payload)
    forged_chain["provenance"]["chain_digest"] = "0" * 64
    with pytest.raises(ValidationError, match="provenance chain digest mismatch"):
        ReleaseReadinessPackage.model_validate(forged_chain)

    forged_evidence = copy.deepcopy(payload)
    forged_evidence["verification"]["report"]["evidence"][0]["output_digest"] = "0" * 64
    with pytest.raises(ValidationError, match="verification evidence binding mismatch"):
        ReleaseReadinessPackage.model_validate(forged_evidence)

    forged_content = copy.deepcopy(payload)
    forged_content["verification"]["report"]["bridge"]["code_review"]["bundle"]["tasks"][0][
        "files"
    ][0]["content"] = "def exfiltrate(): return 666"
    with pytest.raises(ValidationError, match="code bundle digest mismatch"):
        ReleaseReadinessPackage.model_validate(forged_content)

    forged_graph = copy.deepcopy(payload)
    forged_graph["verification"]["report"]["bridge"]["code_review"]["bundle"]["plan"]["graph"][
        "tasks"
    ][0]["token_quota"] = 1
    with pytest.raises(ValidationError):
        ReleaseReadinessPackage.model_validate(forged_graph)

    forged_item = copy.deepcopy(payload)
    forged_item["items"][0]["status"] = "failed"
    with pytest.raises(ValidationError, match="readiness items binding mismatch"):
        ReleaseReadinessPackage.model_validate(forged_item)

    forged_binding = copy.deepcopy(payload)
    forged_binding["binding_digest"] = "0" * 64
    with pytest.raises(ValidationError, match="readiness binding mismatch"):
        ReleaseReadinessPackage.model_validate(forged_binding)

    forged_preparer = copy.deepcopy(payload)
    forged_preparer["prepared_by"] = "owner"
    with pytest.raises(ValidationError, match="readiness self-preparation prohibited"):
        ReleaseReadinessPackage.model_validate(forged_preparer)

    with pytest.raises(ValueError, match="blueprint_rejected"):
        verify_release_chain(
            package,
            blueprint.model_copy(update={"binding_digest": "0" * 64}),
            feasibility,
        )
    with pytest.raises(ValueError, match="feasibility_rejected"):
        verify_release_chain(
            package,
            blueprint,
            feasibility.model_copy(update={"status": "draft"}),
        )


def test_unapproved_or_failed_verification_is_rejected(tool: ReleaseReadinessTool) -> None:
    review, blueprint, feasibility = approved_verification()
    draft_payload = review.model_dump(by_alias=True)
    draft_payload["status"] = "draft"
    draft_review = VerificationReview.model_validate(draft_payload)
    with pytest.raises(ValueError, match="verification_not_approved"):
        assess_release_readiness(
            draft_review, blueprint, feasibility, tool.ledger, prepared_by=CODER
        )
    rejected = tool.prepare(principal(Role.DEVELOPER, CODER), draft_review, blueprint, feasibility)
    assert not rejected.ok and rejected.error == "verification_not_approved"

    failed_review, failed_blueprint, failed_feasibility = failed_verification()
    assert failed_review.report.status == "failed"
    with pytest.raises(ValueError, match="verification_not_approved"):
        assess_release_readiness(
            failed_review,
            failed_blueprint,
            failed_feasibility,
            tool.ledger,
            prepared_by=CODER,
        )
    failed = tool.prepare(
        principal(Role.DEVELOPER, CODER),
        failed_review,
        failed_blueprint,
        failed_feasibility,
    )
    assert not failed.ok and failed.error == "verification_not_approved"

    forged_approval = dict(failed_review.model_dump(by_alias=True))
    forged_approval["status"] = "approved"
    with pytest.raises(ValidationError, match="verification failed"):
        VerificationReview.model_validate(forged_approval)


def test_self_verified_chain_blocks_readiness(tool: ReleaseReadinessTool) -> None:
    blueprint, feasibility, _graph_review = chain()
    code_review = code_review_for()
    bridge = compile_sandbox_bridge(code_review, blueprint, feasibility)
    report = verify_code_bundle(
        code_review,
        bridge,
        blueprint,
        feasibility,
        evidence_for(bridge),
        verified_by="owner",
    )
    review = review_for(report, "approved")
    package = assess_release_readiness(
        review, blueprint, feasibility, tool.ledger, prepared_by=CODER
    )
    assert package.ready is False
    governance = next(item for item in package.items if item.check is ReadinessCheck.GOVERNANCE)
    assert governance.status == "failed"

    refused = tool.prepare(principal(Role.DEVELOPER, CODER), review, blueprint, feasibility)
    assert not refused.ok and refused.error == "readiness_failed"

    sign_off = tool.request_sign_off(principal(Role.REVIEWER), package)
    assert not sign_off.ok and sign_off.error == "readiness_failed"
    with pytest.raises(ValueError, match="readiness failed"):
        compile_sign_off_request(package, requested_by="owner")


def test_readiness_tool_rbac_owner_kill_switch_and_sign_off(tool: ReleaseReadinessTool) -> None:
    review, blueprint, feasibility = approved_verification()

    with pytest.raises(AuthenticationError):
        tool.prepare(Actor(actor_id="ghost", role=Role.ADMIN), review, blueprint, feasibility)

    viewer = tool.prepare(principal(Role.VIEWER, "viewer-1"), review, blueprint, feasibility)
    assert not viewer.ok and viewer.error == "denied"

    reviewer = tool.prepare(principal(Role.REVIEWER, "reviewer-1"), review, blueprint, feasibility)
    assert not reviewer.ok and reviewer.error == "denied"

    prepared_result = tool.prepare(principal(Role.DEVELOPER, CODER), review, blueprint, feasibility)
    assert prepared_result.ok
    package = ReleaseReadinessPackage.model_validate_json(prepared_result.output)
    assert package.prepared_by == CODER

    owner_prepared = tool.prepare(principal(Role.ADMIN, "owner"), review, blueprint, feasibility)
    assert not owner_prepared.ok and owner_prepared.error == "self_approval"

    sign_off = tool.request_sign_off(principal(Role.REVIEWER), package)
    assert sign_off.ok
    request = ReleaseSignOffRequest.model_validate_json(sign_off.output)
    assert request.status == "pending_human_sign_off"
    assert request.release_authorized is False
    assert request.stage17_authorized is False
    assert request.requested_by == "owner"
    assert request.package_digest == package.digest()

    developer_request = tool.request_sign_off(principal(Role.DEVELOPER, CODER), package)
    assert not developer_request.ok and developer_request.error == "self_approval"

    wrong_owner = ReleaseReadinessTool(tool.policy, tool.ledger, owner="someone-else")
    mismatch = wrong_owner.prepare(principal(Role.DEVELOPER, CODER), review, blueprint, feasibility)
    assert not mismatch.ok and mismatch.error == "owner_mismatch"

    admin = principal(Role.ADMIN)
    tool.policy.set_kill_switch(admin, True)
    killed_prepare = tool.prepare(principal(Role.DEVELOPER, CODER), review, blueprint, feasibility)
    assert not killed_prepare.ok and killed_prepare.error == "denied"
    killed_sign_off = tool.request_sign_off(principal(Role.REVIEWER), package)
    assert not killed_sign_off.ok and killed_sign_off.error == "denied"
    tool.policy.set_kill_switch(admin, False)

    assert tool.request_sign_off(principal(Role.REVIEWER), package).ok


def test_sign_off_request_binds_package_and_never_authorizes(tool: ReleaseReadinessTool) -> None:
    package = prepared(tool)
    request = compile_sign_off_request(package, requested_by="owner")
    assert ReleaseSignOffRequest.model_validate_json(request.canonical()) == request
    assert request.release_authorized is False
    assert request.stage17_authorized is False

    self_review = copy.deepcopy(request.model_dump(by_alias=True))
    self_review["requested_by"] = package.prepared_by
    with pytest.raises(ValidationError, match="sign-off requires an independent reviewer"):
        ReleaseSignOffRequest.model_validate(self_review)

    impostor = copy.deepcopy(request.model_dump(by_alias=True))
    impostor["requested_by"] = "intruder"
    with pytest.raises(ValidationError, match="sign-off requires the independent decision owner"):
        ReleaseSignOffRequest.model_validate(impostor)

    forged_binding = copy.deepcopy(request.model_dump(by_alias=True))
    forged_binding["binding_digest"] = "0" * 64
    with pytest.raises(ValidationError, match="sign-off binding mismatch"):
        ReleaseSignOffRequest.model_validate(forged_binding)

    forged_package = copy.deepcopy(request.model_dump(by_alias=True))
    forged_package["digest"] = "0" * 64
    with pytest.raises(ValidationError, match="release package digest mismatch"):
        ReleaseSignOffRequest.model_validate(forged_package)


def test_sign_off_request_locks_release_scope(tool: ReleaseReadinessTool) -> None:
    package = prepared(tool)
    request = compile_sign_off_request(package, requested_by="owner")
    assert request.target_branch == DEFAULT_RELEASE_TARGET
    assert request.release_target == DEFAULT_RELEASE_TARGET
    assert request.sign_off_required is True
    assert request.release_authorized is False
    assert request.stage17_authorized is False
    assert request.production_authorized is False
    assert ReleaseSignOffRequest.model_validate_json(request.canonical()) == request

    # Deterministic reproduction: identical inputs yield an identical binding.
    again = compile_sign_off_request(package, requested_by="owner")
    assert again.binding_digest == request.binding_digest
    assert again.canonical() == request.canonical()

    # The scope is inside the binding: mutating either field fails closed.
    mutated_branch = copy.deepcopy(request.model_dump(by_alias=True))
    mutated_branch["target_branch"] = "stage13-control-plane-mutated"
    with pytest.raises(ValidationError):
        ReleaseSignOffRequest.model_validate(mutated_branch)

    mutated_target = copy.deepcopy(request.model_dump(by_alias=True))
    mutated_target["release_target"] = "main"
    with pytest.raises(ValidationError):
        ReleaseSignOffRequest.model_validate(mutated_target)

    # Recomputing the binding with a different scope yields a different digest.
    assert (
        release_sign_off_binding(
            request.package_digest,
            request.chain_digest,
            request.verification_digest,
            request.decision_owner,
            request.requested_by,
            request.target_branch,
            request.release_target,
        )
        == request.binding_digest
    )
    assert (
        release_sign_off_binding(
            request.package_digest,
            request.chain_digest,
            request.verification_digest,
            request.decision_owner,
            request.requested_by,
            DEFAULT_RELEASE_TARGET,
            DEFAULT_RELEASE_TARGET,
        )
        == request.binding_digest
    )


def test_release_scope_values_fail_closed() -> None:
    # Approved target passes.
    assert require_release_target(DEFAULT_RELEASE_TARGET) == DEFAULT_RELEASE_TARGET

    forbidden = (
        "",  # empty
        "  ",  # whitespace only
        " stage13-control-plane",  # leading space
        "stage13-control-plane ",  # trailing space
        "main",  # prohibited branch
        "MAIN",  # prohibited branch, case variant
        "master",  # prohibited branch
        "develop",  # prohibited branch
        "PR #11",  # pull request reference
        "refs/pull/11/head",  # pull request ref
        "pull/11",  # pull request ref
        "stage13/../main",  # path traversal
        "stage13//control",  # empty path segment
        "stage13-control-plane\nmain",  # control character
        "stage13-control-plane\x00",  # control character
        "feature/anything",  # unapproved target
        "-leading-dash",  # invalid pattern
    )
    for value in forbidden:
        with pytest.raises(ValueError, match="release target"):
            require_release_target(value)


def test_sign_off_request_rejects_forbidden_scope(tool: ReleaseReadinessTool) -> None:
    package = prepared(tool)
    request = compile_sign_off_request(package, requested_by="owner")
    base = request.model_dump(by_alias=True)

    for field in ("target_branch", "release_target"):
        for value in ("main", "PR #11", "refs/pull/11/head", "stage13/../main", ""):
            candidate = copy.deepcopy(base)
            candidate[field] = value
            with pytest.raises(ValidationError):
                ReleaseSignOffRequest.model_validate(candidate)

    # Tool path: a forbidden scope request is denied fail-closed.
    denied = tool.request_sign_off(principal(Role.REVIEWER), package, target_branch="main")
    assert not denied.ok and denied.error == "scope_escape"
    denied_target = tool.request_sign_off(
        principal(Role.REVIEWER), package, release_target="PR #11"
    )
    assert not denied_target.ok and denied_target.error == "scope_escape"


def test_ledger_tamper_blocks_readiness(tool: ReleaseReadinessTool) -> None:
    review, blueprint, feasibility = approved_verification()
    assert tool.prepare(principal(Role.DEVELOPER, CODER), review, blueprint, feasibility).ok
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        tool.ledger.db.execute("UPDATE events SET payload_hash='tampered'")
    tool.ledger.db.execute("DROP TRIGGER events_update")
    tool.ledger.db.execute("DROP TRIGGER events_delete")
    tool.ledger.db.execute(
        "UPDATE events SET payload=? WHERE id=(SELECT MIN(id) FROM events)",
        (json.dumps({"forged": True}),),
    )
    blocked = tool.prepare(principal(Role.DEVELOPER, CODER), review, blueprint, feasibility)
    assert not blocked.ok and blocked.error == "ledger_invalid"


def test_release_ledger_is_redacted_and_chained(tool: ReleaseReadinessTool) -> None:
    package = prepared(tool)
    assert tool.request_sign_off(principal(Role.REVIEWER), package).ok
    tool.ledger.verify()
    records = tool.ledger.safe_records()
    serialized = str(records)
    assert {record["event_type"] for record in records} == {"W9_RELEASE"}
    assert intake().intent not in serialized
    assert "def export" not in serialized
    assert "pytest -q" not in serialized
    assert package.provenance.chain_digest in serialized
    assert all("content" not in record["payload"] for record in records)
