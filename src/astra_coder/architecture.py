"""W9.1 deterministic architecture blueprints, ADRs, and RFC approval binding."""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import uuid4

from pydantic import Field, ValidationError, model_validator

from .audit_ledger import AuditLedger
from .auth import require_authenticated
from .discovery import PRD, Contract, Text
from .feasibility import Assessment, ReviewOutput
from .policy import Action, Actor, PolicyEngine, Role
from .runtime import RiskTier
from .tools import ToolResult

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
RequirementId = Annotated[str, Field(pattern=r"^REQ-[0-9a-f]{64}$")]
AdrId = Annotated[str, Field(pattern=r"^ADR-[0-9]{3}$")]


class Dependency(Contract):
    """A pinned dependency with explicit authorization and license clearance."""

    name: Text
    version: Text
    license: Text
    authorized: bool
    license_compatible: bool

    @model_validator(mode="after")
    def pinned(self) -> Self:
        if not re.fullmatch(r"(?:==)?[0-9][0-9A-Za-z.+-]*", self.version):
            raise ValueError("dependency version must be pinned")
        return self


class Component(Contract):
    name: Text
    responsibility: Text
    requirement_ids: tuple[RequirementId, ...] = Field(min_length=1, max_length=100)
    dependencies: tuple[Text, ...] = Field(default=(), max_length=64)
    access_control: Text
    verification_gate: Text


class Interface(Contract):
    name: Text
    provider: Text
    consumer: Text
    contract: Text
    authentication: Text
    requirement_ids: tuple[RequirementId, ...] = Field(min_length=1, max_length=100)


class DataFlow(Contract):
    name: Text
    source: Text
    destination: Text
    data: Text
    sensitivity: Text
    protection: Text


class Decision(Contract):
    title: Text
    context: Text
    decision: Text
    consequences: Text
    status: Literal["proposed", "approved"]
    requirement_ids: tuple[RequirementId, ...] = Field(min_length=1, max_length=100)


class ADR(Contract):
    id: AdrId
    title: Text
    context: Text
    decision: Text
    consequences: Text
    status: Literal["proposed", "approved"]
    requirement_ids: tuple[RequirementId, ...] = Field(min_length=1, max_length=100)


class Permission(Contract):
    role: Text
    resource: Text
    actions: tuple[Literal["read", "write", "execute", "admin"], ...] = Field(
        min_length=1, max_length=4
    )

    @model_validator(mode="after")
    def unique_actions(self) -> Self:
        if len(set(self.actions)) != len(self.actions):
            raise ValueError("duplicate permission action")
        return self


class ThreatCheck(Contract):
    boundary: Text
    threat: Text
    control: Text
    verified: bool


class UiRoute(Contract):
    path: Text
    component: Text
    access: Text
    states: tuple[Text, ...] = Field(min_length=1, max_length=10)


class ApiEndpoint(Contract):
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: Text
    component: Text
    request_schema: Text
    response_schema: Text
    auth: Text


class StorageModel(Contract):
    name: Text
    component: Text
    tenant_key: Text
    fields: tuple[Text, ...] = Field(min_length=1, max_length=100)
    encryption: Text


class MigrationStep(Contract):
    order: int = Field(ge=1, le=999, strict=True)
    description: Text
    reversible: bool
    rollback: Text


class Rollback(Contract):
    owner: Text
    steps: tuple[Text, ...] = Field(min_length=1, max_length=100)
    verification: Text


class MigrationPlan(Contract):
    steps: tuple[MigrationStep, ...] = Field(min_length=1, max_length=100)
    rollback: Rollback

    @model_validator(mode="after")
    def ordered(self) -> Self:
        orders = [step.order for step in self.steps]
        if orders != sorted(set(orders)):
            raise ValueError("migration order must be strictly increasing")
        return self


class BuildPlan(Contract):
    build_commands: tuple[Text, ...] = Field(min_length=1, max_length=100)
    test_commands: tuple[Text, ...] = Field(min_length=1, max_length=100)
    reproducible: bool


class ArchitectureDesign(Contract):
    components: tuple[Component, ...] = Field(min_length=1, max_length=100)
    interfaces: tuple[Interface, ...] = Field(default=(), max_length=200)
    data_flows: tuple[DataFlow, ...] = Field(min_length=1, max_length=200)
    decisions: tuple[Decision, ...] = Field(min_length=1, max_length=100)
    dependencies: tuple[Dependency, ...] = Field(default=(), max_length=200)
    permissions: tuple[Permission, ...] = Field(min_length=1, max_length=200)
    threats: tuple[ThreatCheck, ...] = Field(min_length=1, max_length=200)
    ui_routes: tuple[UiRoute, ...] = Field(default=(), max_length=100)
    api_endpoints: tuple[ApiEndpoint, ...] = Field(default=(), max_length=200)
    storage_models: tuple[StorageModel, ...] = Field(default=(), max_length=100)
    migrations: MigrationPlan
    build_plan: BuildPlan
    failure_handling: Text
    observability: Text
    deployment_topology: Text

    @model_validator(mode="after")
    def valid_graph(self) -> Self:
        for values in (
            [component.name for component in self.components],
            [interface.name for interface in self.interfaces],
            [decision.title for decision in self.decisions],
            [dependency.name for dependency in self.dependencies],
            [flow.name for flow in self.data_flows],
        ):
            normalized = [" ".join(value.casefold().split()) for value in values]
            if len(set(normalized)) != len(normalized):
                raise ValueError("duplicate architecture identifier")
        names = {component.name for component in self.components}
        for component in self.components:
            if any(name not in names for name in component.dependencies):
                raise ValueError("component references unresolved dependency")
        for interface in self.interfaces:
            if interface.provider not in names or interface.consumer not in names:
                raise ValueError("interface references unknown component")
        for permission in self.permissions:
            if permission.resource not in names:
                raise ValueError("permission references unknown component")
        for route in self.ui_routes:
            if route.component not in names:
                raise ValueError("UI route references unknown component")
        for endpoint in self.api_endpoints:
            if endpoint.component not in names:
                raise ValueError("API endpoint references unknown component")
        for model in self.storage_models:
            if model.component not in names:
                raise ValueError("storage model references unknown component")
        return self


class BlueprintIssue(StrEnum):
    UNAPPROVED_ADR = "Approved ADRs are required before generation."
    UNAUTHORIZED_DEPENDENCY = "Remove unauthorized dependencies or approve them."
    INCOMPATIBLE_LICENSE = "Replace dependencies with compatible licenses."
    UNRESOLVED_DEPENDENCY = "Resolve all component dependency edges."
    UNMAPPED_REQUIREMENT = "Map every approved requirement to a component."
    MISSING_ACCESS_CONTROL = "Define role permissions for every component."
    UNVERIFIED_THREAT = "Verify every trust-boundary threat control."
    NON_REVERSIBLE_MIGRATION = "Provide reversible migration steps and rollback."
    UNREPRODUCIBLE_BUILD = "Provide a reproducible build and test plan."


class ArchitectureBlueprint(Contract):
    version: Literal["W9.1/1"] = "W9.1/1"
    prd_digest: Digest
    feasibility_digest: Digest
    requirement_ids: tuple[RequirementId, ...] = Field(min_length=1, max_length=100)
    adrs: tuple[ADR, ...] = Field(min_length=1, max_length=100)
    components: tuple[Component, ...] = Field(min_length=1, max_length=100)
    interfaces: tuple[Interface, ...] = Field(max_length=200)
    data_flows: tuple[DataFlow, ...] = Field(max_length=200)
    dependencies: tuple[Dependency, ...] = Field(max_length=200)
    permissions: tuple[Permission, ...] = Field(max_length=200)
    threats: tuple[ThreatCheck, ...] = Field(max_length=200)
    ui_routes: tuple[UiRoute, ...] = Field(max_length=100)
    api_endpoints: tuple[ApiEndpoint, ...] = Field(max_length=200)
    storage_models: tuple[StorageModel, ...] = Field(max_length=100)
    migrations: MigrationPlan
    build_plan: BuildPlan
    failure_handling: Text
    observability: Text
    deployment_topology: Text
    issues: tuple[BlueprintIssue, ...]

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.issues != blueprint_issues(self):
            raise ValueError("blueprint issue mismatch")
        known = set(self.requirement_ids)
        referenced = {requirement_id for adr in self.adrs for requirement_id in adr.requirement_ids}
        referenced.update(
            requirement_id
            for component in self.components
            for requirement_id in component.requirement_ids
        )
        referenced.update(
            requirement_id
            for interface in self.interfaces
            for requirement_id in interface.requirement_ids
        )
        if not referenced.issubset(known):
            raise ValueError("blueprint references an unknown requirement")
        names = {component.name for component in self.components}
        if any(
            dependency not in names
            for component in self.components
            for dependency in component.dependencies
        ):
            raise ValueError("blueprint contains an unresolved dependency")
        if any(
            interface.provider not in names or interface.consumer not in names
            for interface in self.interfaces
        ):
            raise ValueError("blueprint interface references unknown component")
        if any(permission.resource not in names for permission in self.permissions):
            raise ValueError("blueprint permission references unknown component")
        return self


def blueprint_issues(blueprint: ArchitectureBlueprint) -> tuple[BlueprintIssue, ...]:
    checks = {
        BlueprintIssue.UNAPPROVED_ADR: any(adr.status != "approved" for adr in blueprint.adrs),
        BlueprintIssue.UNAUTHORIZED_DEPENDENCY: any(
            not dependency.authorized for dependency in blueprint.dependencies
        ),
        BlueprintIssue.INCOMPATIBLE_LICENSE: any(
            not dependency.license_compatible for dependency in blueprint.dependencies
        ),
        BlueprintIssue.UNRESOLVED_DEPENDENCY: any(
            dependency not in {component.name for component in blueprint.components}
            for component in blueprint.components
            for dependency in component.dependencies
        ),
        BlueprintIssue.UNMAPPED_REQUIREMENT: not set(blueprint.requirement_ids).issubset(
            {
                requirement_id
                for component in blueprint.components
                for requirement_id in component.requirement_ids
            }
        ),
        BlueprintIssue.MISSING_ACCESS_CONTROL: any(
            not any(permission.resource == component.name for permission in blueprint.permissions)
            for component in blueprint.components
        ),
        BlueprintIssue.UNVERIFIED_THREAT: any(not threat.verified for threat in blueprint.threats),
        BlueprintIssue.NON_REVERSIBLE_MIGRATION: any(
            not step.reversible for step in blueprint.migrations.steps
        ),
        BlueprintIssue.UNREPRODUCIBLE_BUILD: not blueprint.build_plan.reproducible,
    }
    return tuple(issue for issue, failed in checks.items() if failed)


def require_approved_feasibility(review: ReviewOutput) -> Assessment:
    """Fail closed unless W9.0 review is approved, consistent, and unblocked."""
    validated = ReviewOutput.model_validate(review.model_dump(by_alias=True))
    if validated.status != "approved":
        raise ValueError("approved feasibility decision required")
    assessment = Assessment.model_validate(validated.assessment.model_dump())
    if validated.assessment_digest != assessment.digest():
        raise ValueError("feasibility decision digest mismatch")
    if assessment.issues:
        raise ValueError("blocked feasibility cannot enter architecture planning")
    PRD.model_validate(assessment.prd.model_dump())
    return assessment


def synthesize_blueprint(
    feasibility: ReviewOutput, design: ArchitectureDesign
) -> ArchitectureBlueprint:
    """Deterministically derive a hash-bound blueprint from approved W9.0 artifacts."""
    assessment = require_approved_feasibility(feasibility)
    validated_design = ArchitectureDesign.model_validate(design.model_dump(by_alias=True))
    prd = assessment.prd
    known = set(prd.requirement_ids)
    referenced = {
        requirement_id
        for decision in validated_design.decisions
        for requirement_id in decision.requirement_ids
    }
    referenced.update(
        requirement_id
        for component in validated_design.components
        for requirement_id in component.requirement_ids
    )
    referenced.update(
        requirement_id
        for interface in validated_design.interfaces
        for requirement_id in interface.requirement_ids
    )
    if not referenced.issubset(known):
        raise ValueError("design references a requirement outside the approved PRD")
    adrs = tuple(
        ADR(
            id=f"ADR-{index:03d}",
            title=decision.title,
            context=decision.context,
            decision=decision.decision,
            consequences=decision.consequences,
            status=decision.status,
            requirement_ids=decision.requirement_ids,
        )
        for index, decision in enumerate(validated_design.decisions, start=1)
    )
    raw = ArchitectureBlueprint.model_construct(
        version="W9.1/1",
        prd_digest=prd.digest(),
        feasibility_digest=assessment.digest(),
        requirement_ids=prd.requirement_ids,
        adrs=adrs,
        components=validated_design.components,
        interfaces=validated_design.interfaces,
        data_flows=validated_design.data_flows,
        dependencies=validated_design.dependencies,
        permissions=validated_design.permissions,
        threats=validated_design.threats,
        ui_routes=validated_design.ui_routes,
        api_endpoints=validated_design.api_endpoints,
        storage_models=validated_design.storage_models,
        migrations=validated_design.migrations,
        build_plan=validated_design.build_plan,
        failure_handling=validated_design.failure_handling,
        observability=validated_design.observability,
        deployment_topology=validated_design.deployment_topology,
        issues=(),
    )
    issues = blueprint_issues(raw)
    return ArchitectureBlueprint(
        version=raw.version,
        prd_digest=raw.prd_digest,
        feasibility_digest=raw.feasibility_digest,
        requirement_ids=raw.requirement_ids,
        adrs=raw.adrs,
        components=raw.components,
        interfaces=raw.interfaces,
        data_flows=raw.data_flows,
        dependencies=raw.dependencies,
        permissions=raw.permissions,
        threats=raw.threats,
        ui_routes=raw.ui_routes,
        api_endpoints=raw.api_endpoints,
        storage_models=raw.storage_models,
        migrations=raw.migrations,
        build_plan=raw.build_plan,
        failure_handling=raw.failure_handling,
        observability=raw.observability,
        deployment_topology=raw.deployment_topology,
        issues=issues,
    )


def blueprint_binding(prd_digest: str, feasibility_digest: str, blueprint_digest: str) -> str:
    """SHA-256 binding over the PRD, feasibility decision, and blueprint digests."""
    payload = json.dumps(
        [prd_digest, feasibility_digest, blueprint_digest],
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()


class BlueprintReview(Contract):
    status: Literal["draft", "approved", "blocked"]
    blueprint_digest: Digest = Field(alias="digest")
    prd_digest: Digest
    feasibility_digest: Digest
    binding_digest: Digest
    blueprint: ArchitectureBlueprint

    @model_validator(mode="after")
    def bound(self) -> Self:
        if self.blueprint_digest != self.blueprint.digest():
            raise ValueError("blueprint digest mismatch")
        if self.prd_digest != self.blueprint.prd_digest:
            raise ValueError("PRD digest binding mismatch")
        if self.feasibility_digest != self.blueprint.feasibility_digest:
            raise ValueError("feasibility digest binding mismatch")
        if self.binding_digest != blueprint_binding(
            self.prd_digest, self.feasibility_digest, self.blueprint_digest
        ):
            raise ValueError("blueprint approval binding mismatch")
        if (self.status == "blocked") != bool(self.blueprint.issues):
            raise ValueError("blueprint review status mismatch")
        return self


class ArchitectureTool:
    """Authenticated, policy-checked, audit-logged W9.1 blueprint review."""

    def __init__(self, policy: PolicyEngine, ledger: AuditLedger, *, owner: str) -> None:
        if not owner or owner.strip() != owner:
            raise ValueError("invalid decision owner")
        self.policy = policy
        self.ledger = ledger
        self.owner = owner

    def _record(
        self,
        actor: Actor,
        *,
        prd_digest: str | None,
        feasibility_digest: str | None,
        blueprint_digest: str | None,
        action: str,
        status: str,
        issues: tuple[BlueprintIssue, ...],
    ) -> None:
        payload = json.dumps(
            {
                "actor_hash": hashlib.sha256(actor.actor_id.encode()).hexdigest(),
                "prd_digest": prd_digest,
                "feasibility_digest": feasibility_digest,
                "blueprint_digest": blueprint_digest,
                "action": action,
                "status": status,
                "issues": [issue.name for issue in issues],
            },
            sort_keys=True,
        )
        role = "reviewer" if actor.role in (Role.REVIEWER, Role.ADMIN) else "editor"
        self.ledger.append("w9.1-" + uuid4().hex, "W9_ARCHITECTURE", role, payload)

    def review(
        self,
        actor: Actor,
        feasibility: ReviewOutput,
        design: ArchitectureDesign,
        *,
        approve_digest: str | None = None,
    ) -> ToolResult:
        require_authenticated(actor)
        try:
            assessment = require_approved_feasibility(feasibility)
        except (ValueError, ValidationError):
            self._record(
                actor,
                prd_digest=None,
                feasibility_digest=None,
                blueprint_digest=None,
                action=Action.EDIT,
                status="feasibility_rejected",
                issues=(),
            )
            return ToolResult(ok=False, error="feasibility_rejected")
        try:
            blueprint = synthesize_blueprint(feasibility, design)
        except (ValueError, ValidationError):
            self._record(
                actor,
                prd_digest=assessment.prd.digest(),
                feasibility_digest=assessment.digest(),
                blueprint_digest=None,
                action=Action.EDIT,
                status="design_rejected",
                issues=(),
            )
            return ToolResult(ok=False, error="design_rejected")
        digest = blueprint.digest()
        approval = approve_digest is not None
        action = Action.APPROVE if approval else Action.EDIT
        decision = self.policy.evaluate(
            actor, action, RiskTier.T1, "w9.1-" + digest, spec_hash=digest
        )
        status: Literal["denied", "owner_mismatch", "stale", "blocked", "approved", "draft"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif assessment.prd.discovery.decision_owner != self.owner or (
            approval and actor.actor_id != self.owner
        ):
            status = "owner_mismatch"
        elif approval and approve_digest != digest:
            status = "stale"
        elif blueprint.issues:
            status = "blocked"
        else:
            status = "approved" if approval else "draft"
        self._record(
            actor,
            prd_digest=blueprint.prd_digest,
            feasibility_digest=blueprint.feasibility_digest,
            blueprint_digest=digest,
            action=action,
            status=status,
            issues=blueprint.issues,
        )
        if status == "denied" or status == "owner_mismatch" or status == "stale":
            return ToolResult(ok=False, error=status)
        review_status: Literal["draft", "approved", "blocked"]
        if status == "blocked":
            review_status = "blocked"
        elif status == "approved":
            review_status = "approved"
        else:
            review_status = "draft"
        output = BlueprintReview(
            status=review_status,
            digest=digest,
            prd_digest=blueprint.prd_digest,
            feasibility_digest=blueprint.feasibility_digest,
            binding_digest=blueprint_binding(
                blueprint.prd_digest, blueprint.feasibility_digest, digest
            ),
            blueprint=blueprint,
        )
        return ToolResult(
            ok=status != "blocked",
            error="blocked" if blueprint.issues else None,
            output=output.canonical(),
        )

    def approve(
        self,
        actor: Actor,
        feasibility: ReviewOutput,
        design: ArchitectureDesign,
        *,
        blueprint_digest: str,
    ) -> ToolResult:
        """Explicit approval entry point bound to the reviewed blueprint digest."""
        return self.review(
            actor,
            feasibility,
            design,
            approve_digest=blueprint_digest,
        )
