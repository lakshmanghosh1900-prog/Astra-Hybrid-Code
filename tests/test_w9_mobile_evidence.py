"""W9.7 mobile evidence tests: completeness blocking, readiness and publication gate."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from astra_coder.mobile_evidence import (
    CONTROL_GATES,
    PLATFORM_EVIDENCE,
    SUITE_EVIDENCE,
    AppStorePublicationGate,
    MobileEvidenceItem,
    MobileEvidenceManifest,
    MobileReadinessDecision,
    evaluate_mobile_readiness,
    publication_gate,
)
from astra_coder.mobile_generation import (
    PLATFORMS,
    BackendContract,
    MobileScopeRecord,
    PlatformParity,
)

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
DIGEST_C = "c" * 64

CONTRACT = BackendContract.seal(
    api_version="v1",
    auth_scheme="bearer+jwt",
    rbac_model="role-capability",
    tenant_model="tenant-header-bound",
)


def make_scope(approved: bool = True) -> MobileScopeRecord:
    platforms = tuple(
        PlatformParity(
            platform=platform,
            bound_contract_digest=CONTRACT.contract_digest,
            api_parity=True,
            auth_parity=True,
            rbac_parity=True,
            tenant_parity=True,
        )
        for platform in PLATFORMS
    )
    return MobileScopeRecord(
        scope_id="mobile-1",
        backend=CONTRACT,
        platforms=platforms,
        scope_approved=approved,
    )


def complete_items() -> tuple[MobileEvidenceItem, ...]:
    items = [
        MobileEvidenceItem(kind=kind, evidence_digest=DIGEST_A, passed=True)
        for kind in SUITE_EVIDENCE
    ]
    for kind in PLATFORM_EVIDENCE:
        for platform in PLATFORMS:
            items.append(
                MobileEvidenceItem(
                    kind=kind,
                    platform=platform,
                    evidence_digest=DIGEST_B,
                    passed=True,
                )
            )
    return tuple(items)


def manifest_for(
    scope: MobileScopeRecord, items: tuple[MobileEvidenceItem, ...] | None = None
) -> MobileEvidenceManifest:
    return MobileEvidenceManifest(
        scope_digest=scope.digest(),
        items=complete_items() if items is None else items,
    )


def test_complete_evidence_is_ready_but_never_authorizes_publication() -> None:
    scope = make_scope()
    decision = evaluate_mobile_readiness(scope, manifest_for(scope))
    assert decision.ready is True
    assert decision.gaps == ()
    assert decision.publication_requires_human_approval is True
    assert decision.publication_authorized is False
    assert decision.release_authorized is False
    assert decision.stage17_authorized is False
    assert decision.production_authorized is False


def test_missing_suite_evidence_blocks() -> None:
    scope = make_scope()
    items = tuple(item for item in complete_items() if item.kind != "notification_routing")
    decision = evaluate_mobile_readiness(scope, manifest_for(scope, items))
    assert decision.ready is False
    assert "notification_routing" in decision.gaps


def test_missing_platform_build_blocks() -> None:
    scope = make_scope()
    items = tuple(
        item
        for item in complete_items()
        if not (item.kind == "automated_builds" and item.platform == "ios")
    )
    decision = evaluate_mobile_readiness(scope, manifest_for(scope, items))
    assert decision.ready is False
    assert "automated_builds:ios" in decision.gaps


def test_failed_evidence_does_not_count() -> None:
    scope = make_scope()
    items = tuple(
        item.model_copy(update={"passed": False})
        if item.kind == "device_simulator_results" and item.platform == "ios"
        else item
        for item in complete_items()
    )
    decision = evaluate_mobile_readiness(scope, manifest_for(scope, items))
    assert decision.ready is False
    assert "device_simulator_results:ios" in decision.gaps


def test_scope_digest_must_match() -> None:
    scope = make_scope()
    manifest = MobileEvidenceManifest(scope_digest=DIGEST_C, items=complete_items())
    decision = evaluate_mobile_readiness(scope, manifest)
    assert decision.ready is False
    assert "scope_binding_mismatch" in decision.gaps


def test_unapproved_scope_blocks() -> None:
    scope = make_scope(approved=False)
    decision = evaluate_mobile_readiness(scope, manifest_for(scope))
    assert decision.ready is False
    assert "mobile_scope_not_approved" in decision.gaps


def test_incomplete_parity_blocks() -> None:
    scope = make_scope()
    failing = scope.platforms[0].model_copy(update={"api_parity": False})
    scope = MobileScopeRecord(
        scope_id=scope.scope_id,
        backend=scope.backend,
        platforms=(failing, scope.platforms[1]),
        scope_approved=True,
    )
    decision = evaluate_mobile_readiness(scope, manifest_for(scope))
    assert decision.ready is False
    assert "platform_parity_incomplete" in decision.gaps


def test_platform_rules_on_items() -> None:
    with pytest.raises(ValidationError, match="platform_required"):
        MobileEvidenceItem(kind="automated_builds", evidence_digest=DIGEST_A, passed=True)
    with pytest.raises(ValidationError, match="platform_not_allowed"):
        MobileEvidenceItem(
            kind="contract_parity",
            platform="android",
            evidence_digest=DIGEST_A,
            passed=True,
        )


def test_duplicate_evidence_is_rejected() -> None:
    item = MobileEvidenceItem(kind="denied_access", evidence_digest=DIGEST_A, passed=True)
    with pytest.raises(ValidationError, match="duplicate_evidence"):
        MobileEvidenceManifest(scope_digest=DIGEST_A, items=(item, item))


def test_publication_gate_requires_separate_human_approval() -> None:
    pending = publication_gate("android")
    assert pending.approved is False
    assert pending.publication_authorized is False
    approved = publication_gate("android", human_approval_digest=DIGEST_A)
    assert approved.approved is True
    assert approved.publication_authorized is False
    assert approved.release_authorized is False
    assert approved.stage17_authorized is False
    assert approved.production_authorized is False
    with pytest.raises(ValidationError, match="publication_approval_missing"):
        AppStorePublicationGate.model_validate(
            {
                "platform": "android",
                "publication_requested": True,
                "approved": True,
            }
        )


def test_control_gate_mapping_matches_checklist() -> None:
    assert CONTROL_GATES == {
        "storage_and_cache": "release_candidate",
        "offline_replay": "offline_recovery",
        "cross_tenant_queue": "denied_access",
        "push_routing": "notification_routing",
    }


def test_authorization_flags_and_kinds_fail_closed() -> None:
    scope = make_scope()
    manifest = manifest_for(scope)
    decision: MobileReadinessDecision = evaluate_mobile_readiness(scope, manifest)
    assert manifest.release_authorized is False
    assert manifest.stage17_authorized is False
    assert manifest.production_authorized is False
    for flag in ("release_authorized", "stage17_authorized", "production_authorized"):
        with pytest.raises(ValidationError):
            MobileEvidenceManifest.model_validate({**manifest.model_dump(), flag: True})
        with pytest.raises(ValidationError):
            MobileReadinessDecision.model_validate({**decision.model_dump(), flag: True})
    with pytest.raises(ValidationError):
        MobileEvidenceItem.model_validate(
            {"kind": "vibes", "evidence_digest": DIGEST_A, "passed": True}
        )
