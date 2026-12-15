import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from astra_coder.architecture import (
    ADR,
    ApiEndpoint,
    ArchitectureBlueprint,
    ArchitectureDesign,
    ArchitectureTool,
    BlueprintIssue,
    BlueprintReview,
    BuildPlan,
    Component,
    DataFlow,
    Decision,
    Dependency,
    Interface,
    MigrationPlan,
    MigrationStep,
    Permission,
    Rollback,
    StorageModel,
    ThreatCheck,
    UiRoute,
    blueprint_binding,
    require_approved_feasibility,
    synthesize_blueprint,
)
from astra_coder.audit_ledger import AuditLedger
from astra_coder.auth import AuthenticationError, StaticPrincipalResolver, authenticated
from astra_coder.discovery import Discovery, Plan, Requirement, Specialist, generate_prd
from astra_coder.feasibility import ReviewOutput, assess
from astra_coder.policy import Actor, PolicyEngine, Role


def intake() -> Discovery:
    return Discovery(
        intent="Export monthly attendance",
        decision_owner="owner",
        users="Payroll staff",
        roles="Payroll reader",
        tenant_boundary="Employer",
        journey="Select month and download CSV",
        sensitivity="Internal",
        integrations=(),
        accessibility="Keyboard navigation",
        performance="Under 2 seconds",
        hosting="Local",
        exclusions=("PDF",),
        assumptions=("Monthly payroll",),
        conflicts=(),
        questions=(),
        requirements=(
            Requirement(
                statement="Export CSV", acceptance="One row per employee", test="test_csv_rows"
            ),
            Requirement(
                statement="Restrict export by tenant",
                acceptance="Cross-tenant requests denied",
                test="test_tenant_boundary",
            ),
        ),
        plan=Plan(
            build_cents=100,
            monthly_cents=10,
            build_limit_cents=100,
            monthly_limit_cents=10,
            required_hours=2,
            available_hours=2,
            provider_available=True,
            legal_clearance=True,
            technical_fit=True,
            portability_plan="CSV archive",
            recovery_plan="Restore backup",
            specialists=(
                Specialist(
                    name="CSV builder",
                    evidence="Review 15",
                    license_compatible=True,
                    stable_api=True,
                    isolated_credentials=True,
                    cost_and_credit_limits=True,
                    source_owned=True,
                    bounded_egress=True,
                    portable_export=True,
                    recovery_verified=True,
                ),
            ),
        ),
    )


def approved(source: Discovery) -> ReviewOutput:
    report = assess(source)
    return ReviewOutput(status="approved", digest=report.digest(), assessment=report)


def draft_review(source: Discovery) -> ReviewOutput:
    report = assess(source)
    return ReviewOutput(status="draft", digest=report.digest(), assessment=report)


def sample_design(source: Discovery) -> ArchitectureDesign:
    prd = generate_prd(source)
    first, second = prd.requirement_ids
    return ArchitectureDesign(
        components=(
            Component(
                name="export-api",
                responsibility="Serve tenant-scoped attendance exports",
                requirement_ids=(first,),
                dependencies=(),
                access_control="Bearer token with payroll reader role",
                verification_gate="tests/test_export_api.py",
            ),
            Component(
                name="web-ui",
                responsibility="Collect month and tenant-safe download action",
                requirement_ids=(second,),
                dependencies=("export-api",),
                access_control="Session role check and tenant binding",
                verification_gate="tests/test_web_ui.py",
            ),
        ),
        interfaces=(
            Interface(
                name="export-contract",
                provider="export-api",
                consumer="web-ui",
                contract="GET /api/export returns CSV metadata",
                authentication="Signed session token",
                requirement_ids=(first, second),
            ),
        ),
        data_flows=(
            DataFlow(
                name="download-request",
                source="web-ui",
                destination="export-api",
                data="Month and tenant identity",
                sensitivity="Internal",
                protection="TLS and tenant-scoped authorization",
            ),
        ),
        decisions=(
            Decision(
                title="Local SQLite storage",
                context="Single tenant local deployment",
                decision="Use parameterized SQLite queries",
                consequences="Simple operations with backup duty",
                status="approved",
                requirement_ids=(first, second),
            ),
        ),
        dependencies=(
            Dependency(
                name="python",
                version="3.12.10",
                license="PSF-2.0",
                authorized=True,
                license_compatible=True,
            ),
        ),
        permissions=(
            Permission(role="Payroll reader", resource="export-api", actions=("read",)),
            Permission(role="Payroll reader", resource="web-ui", actions=("read",)),
        ),
        threats=(
            ThreatCheck(
                boundary="web-ui to export-api",
                threat="Cross-tenant export",
                control="Tenant key enforced in query and audit event",
                verified=True,
            ),
        ),
        ui_routes=(
            UiRoute(
                path="/export",
                component="web-ui",
                access="Payroll reader",
                states=("loading", "empty", "ready", "denied", "error"),
            ),
        ),
        api_endpoints=(
            ApiEndpoint(
                method="GET",
                path="/api/export",
                component="export-api",
                request_schema="ExportRequest",
                response_schema="ExportResponse",
                auth="Bearer session",
            ),
        ),
        storage_models=(
            StorageModel(
                name="attendance",
                component="export-api",
                tenant_key="employer_id",
                fields=("employee_id", "month"),
                encryption="Encrypted volume",
            ),
        ),
        migrations=MigrationPlan(
            steps=(
                MigrationStep(
                    order=1,
                    description="Create export audit table",
                    reversible=True,
                    rollback="Drop export audit table",
                ),
            ),
            rollback=Rollback(
                owner="operations",
                steps=("Restore prior schema snapshot",),
                verification="Run migration verification suite",
            ),
        ),
        build_plan=BuildPlan(
            build_commands=("python -m build",),
            test_commands=("pytest -q",),
            reproducible=True,
        ),
        failure_handling="Fail closed and return a denied response",
        observability="Structured audit events and health endpoint",
        deployment_topology="Single local service with isolated worker",
    )


@pytest.fixture
def tool(tmp_path: Path) -> Iterator[ArchitectureTool]:
    ledger = AuditLedger(tmp_path / "architecture.db", Ed25519PrivateKey.generate(), "auditor")
    try:
        yield ArchitectureTool(PolicyEngine(), ledger, owner="owner")
    finally:
        ledger.close()


def principal(role: str, name: str = "owner") -> Actor:
    return authenticated(StaticPrincipalResolver(Actor(actor_id=name, role=role)), None)


def test_blueprint_is_deterministic_and_hash_bound() -> None:
    source = intake()
    approval = approved(source)
    design = sample_design(source)
    blueprint = synthesize_blueprint(approval, design)
    second = synthesize_blueprint(approved(source), design)
    assert blueprint == second
    assert blueprint.digest() == second.digest()
    assert ArchitectureBlueprint.model_validate_json(blueprint.canonical()) == blueprint
    assert blueprint.prd_digest == approval.assessment.prd.digest()
    assert blueprint.feasibility_digest == approval.assessment_digest
    assert blueprint.requirement_ids == approval.assessment.prd.requirement_ids
    assert [adr.id for adr in blueprint.adrs] == ["ADR-001"]
    assert blueprint.issues == ()
    binding = blueprint_binding(
        blueprint.prd_digest, blueprint.feasibility_digest, blueprint.digest()
    )
    review = BlueprintReview(
        status="approved",
        digest=blueprint.digest(),
        prd_digest=blueprint.prd_digest,
        feasibility_digest=blueprint.feasibility_digest,
        binding_digest=binding,
        blueprint=blueprint,
    )
    assert BlueprintReview.model_validate_json(review.canonical()) == review


def test_approved_feasibility_required_fail_closed() -> None:
    source = intake()
    design = sample_design(source)
    with pytest.raises(ValueError, match="approved feasibility"):
        synthesize_blueprint(draft_review(source), design)
    plan = source.plan.model_copy(update={"legal_clearance": False})
    blocked = assess(source.model_copy(update={"plan": plan}))
    blocked_review = ReviewOutput(status="blocked", digest=blocked.digest(), assessment=blocked)
    with pytest.raises(ValueError, match="approved feasibility"):
        synthesize_blueprint(blocked_review, design)
    good = approved(source)
    tampered = good.model_copy(update={"assessment_digest": "0" * 64})
    with pytest.raises((ValueError, ValidationError)):
        require_approved_feasibility(tampered)


def test_design_requirement_reference_must_exist_in_prd() -> None:
    source = intake()
    design = sample_design(source)
    forged = design.components[0].model_copy(update={"requirement_ids": ("REQ-" + "0" * 64,)})
    changed = design.model_copy(update={"components": (forged, *design.components[1:])})
    with pytest.raises(ValueError, match="outside the approved PRD"):
        synthesize_blueprint(approved(source), changed)


@pytest.mark.parametrize(
    ("change", "issue"),
    [
        ("adr", BlueprintIssue.UNAPPROVED_ADR),
        ("dependency_auth", BlueprintIssue.UNAUTHORIZED_DEPENDENCY),
        ("license", BlueprintIssue.INCOMPATIBLE_LICENSE),
        ("permission", BlueprintIssue.MISSING_ACCESS_CONTROL),
        ("threat", BlueprintIssue.UNVERIFIED_THREAT),
        ("migration", BlueprintIssue.NON_REVERSIBLE_MIGRATION),
        ("build", BlueprintIssue.UNREPRODUCIBLE_BUILD),
        ("mapping", BlueprintIssue.UNMAPPED_REQUIREMENT),
    ],
)
def test_architecture_blockers_are_deterministic(change: str, issue: BlueprintIssue) -> None:
    source = intake()
    design = sample_design(source)
    if change == "adr":
        design = design.model_copy(
            update={"decisions": (design.decisions[0].model_copy(update={"status": "proposed"}),)}
        )
    elif change == "dependency_auth":
        design = design.model_copy(
            update={
                "dependencies": (design.dependencies[0].model_copy(update={"authorized": False}),)
            }
        )
    elif change == "license":
        design = design.model_copy(
            update={
                "dependencies": (
                    design.dependencies[0].model_copy(update={"license_compatible": False}),
                )
            }
        )
    elif change == "permission":
        design = design.model_copy(update={"permissions": design.permissions[:1]})
    elif change == "threat":
        design = design.model_copy(
            update={"threats": (design.threats[0].model_copy(update={"verified": False}),)}
        )
    elif change == "migration":
        step = design.migrations.steps[0].model_copy(update={"reversible": False})
        design = design.model_copy(
            update={"migrations": design.migrations.model_copy(update={"steps": (step,)})}
        )
    elif change == "build":
        design = design.model_copy(
            update={"build_plan": design.build_plan.model_copy(update={"reproducible": False})}
        )
    elif change == "mapping":
        component = design.components[1].model_copy(
            update={"requirement_ids": (design.components[0].requirement_ids[0],)}
        )
        design = design.model_copy(update={"components": (design.components[0], component)})
    blueprint = synthesize_blueprint(approved(source), design)
    assert blueprint.issues == (issue,)
    with pytest.raises(ValidationError):
        ArchitectureBlueprint.model_validate_json(
            json.dumps({**json.loads(blueprint.canonical()), "issues": []})
        )


def test_architecture_validation_boundaries() -> None:
    source = intake()
    design = sample_design(source)
    with pytest.raises(ValidationError):
        Dependency.model_validate(
            {
                "name": "python",
                "version": "latest",
                "license": "PSF-2.0",
                "authorized": True,
                "license_compatible": True,
            }
        )
    with pytest.raises(ValidationError):
        Component.model_validate({**design.components[0].model_dump(), "access_control": " "})
    with pytest.raises(ValidationError):
        ArchitectureDesign.model_validate(
            design.model_dump() | {"components": (design.components[0], design.components[0])}
        )
    with pytest.raises(ValidationError):
        ArchitectureDesign.model_validate(
            design.model_dump()
            | {"interfaces": (design.interfaces[0].model_copy(update={"provider": "missing"}),)}
        )
    with pytest.raises(ValidationError):
        Permission.model_validate(
            {"role": "reader", "resource": "web-ui", "actions": ("read", "read")}
        )


def test_review_policy_rbac_and_audit(tool: ArchitectureTool) -> None:
    source = intake()
    approval = approved(source)
    design = sample_design(source)
    blueprint = synthesize_blueprint(approval, design)
    digest = blueprint.digest()
    with pytest.raises(AuthenticationError):
        tool.review(Actor(actor_id="owner", role=Role.ADMIN), approval, design)
    for actor, error in [
        (principal(Role.VIEWER), "denied"),
        (principal(Role.DEVELOPER), None),
    ]:
        result = tool.review(actor, approval, design)
        if error is None:
            assert result.ok and json.loads(result.output)["status"] == "draft"
        else:
            assert not result.ok and result.error == error and not result.output
    denied = tool.review(principal(Role.DEVELOPER), approval, design, approve_digest=digest)
    assert not denied.ok and denied.error == "denied"
    owner = principal(Role.REVIEWER)
    result = tool.approve(owner, approval, design, blueprint_digest=digest)
    assert result.ok
    output = BlueprintReview.model_validate_json(result.output)
    assert output.status == "approved"
    assert output.blueprint_digest == digest
    assert output.prd_digest == approval.assessment.prd.digest()
    assert output.feasibility_digest == approval.assessment.digest()
    assert output.binding_digest == blueprint_binding(
        output.prd_digest, output.feasibility_digest, digest
    )
    mismatched = tool.review(
        principal(Role.REVIEWER, "other"), approval, design, approve_digest=digest
    )
    assert not mismatched.ok and mismatched.error == "owner_mismatch"
    assert tool.review(owner, approval, design, approve_digest="0" * 64).error == "stale"
    tool.policy.set_kill_switch(principal(Role.ADMIN), True)
    assert (
        tool.review(principal(Role.ADMIN), approval, design, approve_digest=digest).error
        == "denied"
    )
    tool.ledger.verify()
    records = tool.ledger.safe_records()
    serialized = str(records)
    assert source.intent not in serialized
    assert source.requirements[0].statement not in serialized
    assert digest in serialized
    assert all(record["event_type"] == "W9_ARCHITECTURE" for record in records)


def test_tampered_prd_or_feasibility_invalidates_approval(tool: ArchitectureTool) -> None:
    source = intake()
    approval = approved(source)
    design = sample_design(source)
    draft = tool.review(principal(Role.DEVELOPER), approval, design)
    digest = json.loads(draft.output)["digest"]
    approved_result = tool.approve(
        principal(Role.REVIEWER), approval, design, blueprint_digest=digest
    )
    assert approved_result.ok

    changed_prd = source.model_copy(update={"hosting": "Regional"})
    changed_prd_approval = approved(changed_prd)
    stale_prd = tool.review(
        principal(Role.REVIEWER),
        changed_prd_approval,
        design,
        approve_digest=digest,
    )
    assert not stale_prd.ok and stale_prd.error == "stale"

    changed_plan = source.plan.model_copy(update={"build_cents": 99})
    changed_feasibility = approved(source.model_copy(update={"plan": changed_plan}))
    stale_feasibility = tool.review(
        principal(Role.REVIEWER),
        changed_feasibility,
        design,
        approve_digest=digest,
    )
    assert not stale_feasibility.ok and stale_feasibility.error == "stale"

    output = json.loads(approved_result.output)
    for field, value in [
        ("prd_digest", "0" * 64),
        ("feasibility_digest", "0" * 64),
        ("binding_digest", "0" * 64),
        ("digest", "0" * 64),
    ]:
        with pytest.raises(ValidationError):
            BlueprintReview.model_validate_json(json.dumps({**output, field: value}))


def test_blocked_design_does_not_approve(tool: ArchitectureTool) -> None:
    source = intake()
    approval = approved(source)
    design = sample_design(source)
    proposed = design.model_copy(
        update={"decisions": (design.decisions[0].model_copy(update={"status": "proposed"}),)}
    )
    blueprint = synthesize_blueprint(approval, proposed)
    result = tool.review(
        principal(Role.REVIEWER),
        approval,
        proposed,
        approve_digest=blueprint.digest(),
    )
    assert not result.ok and result.error == "blocked"
    output = BlueprintReview.model_validate_json(result.output)
    assert output.status == "blocked"
    assert output.blueprint.issues == (BlueprintIssue.UNAPPROVED_ADR,)
    tool.ledger.verify()


def test_unapproved_feasibility_and_invalid_design_rejected(tool: ArchitectureTool) -> None:
    source = intake()
    design = sample_design(source)
    result = tool.review(principal(Role.DEVELOPER), draft_review(source), design)
    assert not result.ok and result.error == "feasibility_rejected"
    forged = design.components[0].model_copy(update={"requirement_ids": ("REQ-" + "0" * 64,)})
    invalid_design = design.model_copy(update={"components": (forged, *design.components[1:])})
    result = tool.review(principal(Role.DEVELOPER), approved(source), invalid_design)
    assert not result.ok and result.error == "design_rejected"
    tool.ledger.verify()
    assert len(tool.ledger.safe_records()) == 2


def test_blueprint_review_validation() -> None:
    source = intake()
    approval = approved(source)
    blueprint = synthesize_blueprint(approval, sample_design(source))
    digest = blueprint.digest()
    binding = blueprint_binding(blueprint.prd_digest, blueprint.feasibility_digest, digest)
    with pytest.raises(ValidationError):
        BlueprintReview(
            status="blocked",
            digest=digest,
            prd_digest=blueprint.prd_digest,
            feasibility_digest=blueprint.feasibility_digest,
            binding_digest=binding,
            blueprint=blueprint,
        )
    with pytest.raises(ValidationError):
        BlueprintReview(
            status="draft",
            digest=digest,
            prd_digest="0" * 64,
            feasibility_digest=blueprint.feasibility_digest,
            binding_digest=binding,
            blueprint=blueprint,
        )
    with pytest.raises(ValidationError):
        ADR.model_validate({**blueprint.adrs[0].model_dump(), "id": "ADR-9999"})


def test_ledger_failure_propagates(tool: ArchitectureTool) -> None:
    source = intake()
    tool.ledger.close()
    with pytest.raises(sqlite3.ProgrammingError):
        tool.review(principal(Role.DEVELOPER), approved(source), sample_design(source))
