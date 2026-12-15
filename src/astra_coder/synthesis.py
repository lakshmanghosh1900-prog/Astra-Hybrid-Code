"""W9.3 role-separated multi-agent synthesis and code-generation contracts.

The module is advisory data and deterministic derivation only. It consumes the
approved W9.0/W9.1/W9.2 artifacts, binds every W9.3 artifact to their digests,
and exposes the planner/coder/reviewer separation that a trusted worker must
honor. Approval never executes work, deploys, or spends autonomously.
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum
from typing import Annotated, Literal, Self, cast
from uuid import uuid4

from pydantic import Field, StringConstraints, ValidationError, model_validator

from .architecture import BlueprintReview, require_approved_feasibility
from .audit_ledger import AuditLedger
from .auth import require_authenticated
from .discovery import Contract, Text
from .feasibility import Assessment, ReviewOutput
from .policy import Action, Actor, PolicyEngine, Role
from .runtime import RiskTier
from .scheduler import (
    TaskGraph,
    TaskGraphReview,
    TaskId,
    require_approved_blueprint,
    task_graph_binding,
)
from .tools import ToolResult
from .usage import MAX_TOKENS

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Content = Annotated[str, StringConstraints(min_length=1, max_length=1_000_000)]
AgentId = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]
_UPSTREAM_CODES = frozenset(
    {"feasibility_rejected", "blueprint_rejected", "graph_rejected", "upstream_mismatch"}
)
_ROLE_CODES = frozenset({"role_conflict", "role_mismatch"})


def _require_digest(value: str, label: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError(f"invalid {label}")
    return value


def validate_artifact_path(path: str) -> tuple[str, ...]:
    """Return validated relative POSIX parts for a generated artifact path."""
    if (
        not path
        or path != path.strip()
        or "\\" in path
        or path.startswith("/")
        or ":" in path
        or "\x00" in path
        or any(ord(character) < 32 or ord(character) == 127 for character in path)
    ):
        raise ValueError("invalid artifact path")
    parts = tuple(path.split("/"))
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("invalid artifact path")
    if any(part.casefold().rstrip(" .") == ".git" for part in parts):
        raise ValueError(".git artifacts are prohibited")
    return parts


def _within(path_parts: tuple[str, ...], scope_parts: tuple[str, ...]) -> bool:
    return len(path_parts) >= len(scope_parts) and path_parts[: len(scope_parts)] == scope_parts


def require_file_scope(path: str, scopes: tuple[str, ...]) -> tuple[str, ...]:
    """Reject an artifact that is outside every approved file scope."""
    parts = validate_artifact_path(path)
    for scope in scopes:
        scope_parts = validate_artifact_path(scope)
        if _within(parts, scope_parts):
            return parts
    raise ValueError("file scope escape")


def synthesis_upstream_binding(
    prd_digest: str,
    feasibility_digest: str,
    blueprint_digest: str,
    blueprint_binding_digest: str,
    graph_digest: str,
    graph_upstream_binding: str,
) -> str:
    """SHA-256 binding over every approved W9.0-W9.2 artifact identity."""
    values = (
        _require_digest(prd_digest, "prd digest"),
        _require_digest(feasibility_digest, "feasibility digest"),
        _require_digest(blueprint_digest, "blueprint digest"),
        _require_digest(blueprint_binding_digest, "blueprint binding"),
        _require_digest(graph_digest, "task graph digest"),
        _require_digest(graph_upstream_binding, "task graph upstream binding"),
    )
    payload = json.dumps(list(values), separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def synthesis_approval_binding(upstream_binding: str, synthesis_digest: str) -> str:
    """Bind a synthesis approval to its plan digest and upstream chain."""
    values = (
        _require_digest(upstream_binding, "synthesis upstream binding"),
        _require_digest(synthesis_digest, "synthesis digest"),
    )
    return hashlib.sha256(json.dumps(list(values), separators=(",", ":")).encode()).hexdigest()


def code_approval_binding(synthesis_digest: str, bundle_digest: str, upstream_binding: str) -> str:
    """Bind a code review to the approved synthesis and generated bundle."""
    values = (
        _require_digest(synthesis_digest, "synthesis digest"),
        _require_digest(bundle_digest, "code bundle digest"),
        _require_digest(upstream_binding, "synthesis upstream binding"),
    )
    return hashlib.sha256(json.dumps(list(values), separators=(",", ":")).encode()).hexdigest()


def require_approved_task_graph(review: TaskGraphReview) -> TaskGraph:
    """Fail closed unless the W9.2 review is approved and self-consistent."""
    validated = TaskGraphReview.model_validate(review.model_dump(by_alias=True))
    if validated.status != "approved":
        raise ValueError("approved task graph required")
    graph = TaskGraph.model_validate(validated.graph.model_dump(by_alias=True))
    if validated.graph_digest != graph.digest():
        raise ValueError("task graph digest mismatch")
    expected = task_graph_binding(
        graph.prd_digest,
        graph.feasibility_digest,
        graph.blueprint_digest,
        graph.blueprint_binding,
    )
    if graph.upstream_binding != expected:
        raise ValueError("task graph upstream binding mismatch")
    return graph


def _verify_graph_against_upstream(
    graph: TaskGraph, assessment: Assessment, approved: BlueprintReview
) -> None:
    prd_digest = assessment.prd.digest()
    feasibility_digest = assessment.digest()
    blueprint_digest = approved.blueprint_digest
    blueprint_binding_digest = approved.binding_digest
    expected = task_graph_binding(
        prd_digest, feasibility_digest, blueprint_digest, blueprint_binding_digest
    )
    if (
        graph.prd_digest != prd_digest
        or graph.feasibility_digest != feasibility_digest
        or graph.blueprint_digest != blueprint_digest
        or graph.blueprint_binding != blueprint_binding_digest
        or graph.upstream_binding != expected
    ):
        raise ValueError("upstream_mismatch")
    components = {component.name for component in approved.blueprint.components}
    requirements = set(approved.blueprint.requirement_ids)
    for task in graph.tasks:
        if task.component not in components or not set(task.requirement_ids).issubset(requirements):
            raise ValueError("upstream_mismatch")
    plan = assessment.prd.discovery.plan
    if graph.total_cost_cents > plan.build_limit_cents:
        raise ValueError("upstream_mismatch")
    if graph.total_time_seconds > plan.available_hours * 3600:
        raise ValueError("upstream_mismatch")


def require_approved_chain(
    graph_review: TaskGraphReview,
    blueprint_review: BlueprintReview,
    feasibility_review: ReviewOutput,
) -> tuple[TaskGraph, Assessment, BlueprintReview]:
    """Verify the complete W9.0 -> W9.1 -> W9.2 chain before W9.3 planning."""
    try:
        assessment = require_approved_feasibility(feasibility_review)
    except (ValueError, ValidationError):
        raise ValueError("feasibility_rejected") from None
    try:
        blueprint = require_approved_blueprint(blueprint_review)
    except (ValueError, ValidationError):
        raise ValueError("blueprint_rejected") from None
    try:
        graph = require_approved_task_graph(graph_review)
    except (ValueError, ValidationError):
        raise ValueError("graph_rejected") from None
    _verify_graph_against_upstream(graph, assessment, blueprint)
    return graph, assessment, blueprint


class AgentRole(StrEnum):
    """Functional roles in the W9.3 synthesis pipeline."""

    PLANNER = "planner"
    CODER = "coder"
    REVIEWER = "reviewer"


class AgentAssignment(Contract):
    task_id: TaskId
    wave: int = Field(ge=1, le=999, strict=True)
    planner_id: AgentId
    coder_id: AgentId
    reviewer_id: AgentId

    @model_validator(mode="after")
    def role_separated(self) -> Self:
        if len({self.planner_id, self.coder_id, self.reviewer_id}) != 3:
            raise ValueError("agent roles must be distinct")
        return self


class SynthesisPlan(Contract):
    version: Literal["W9.3/1"] = "W9.3/1"
    prd_digest: Digest
    feasibility_digest: Digest
    blueprint_digest: Digest
    blueprint_binding: Digest
    graph_digest: Digest
    graph_upstream_binding: Digest
    upstream_binding: Digest
    decision_owner: Text
    assignments: tuple[AgentAssignment, ...] = Field(min_length=1, max_length=100)
    waves: tuple[tuple[TaskId, ...], ...] = Field(min_length=1, max_length=100)
    execution_order: tuple[TaskId, ...] = Field(min_length=1, max_length=100)
    graph: TaskGraph

    @model_validator(mode="after")
    def consistent(self) -> Self:
        graph = self.graph
        if self.graph_digest != graph.digest():
            raise ValueError("task graph digest mismatch")
        if self.graph_upstream_binding != graph.upstream_binding:
            raise ValueError("graph upstream binding mismatch")
        if (
            self.prd_digest != graph.prd_digest
            or self.feasibility_digest != graph.feasibility_digest
            or self.blueprint_digest != graph.blueprint_digest
            or self.blueprint_binding != graph.blueprint_binding
        ):
            raise ValueError("upstream digest mismatch")
        expected = synthesis_upstream_binding(
            self.prd_digest,
            self.feasibility_digest,
            self.blueprint_digest,
            self.blueprint_binding,
            self.graph_digest,
            self.graph_upstream_binding,
        )
        if self.upstream_binding != expected:
            raise ValueError("synthesis upstream binding mismatch")
        if self.waves != graph.waves or self.execution_order != graph.execution_order:
            raise ValueError("synthesis schedule mismatch")
        if (
            len(self.assignments) != len(self.execution_order)
            or tuple(assignment.task_id for assignment in self.assignments) != self.execution_order
        ):
            raise ValueError("synthesis task order mismatch")
        index = {task.id: task for task in graph.tasks}
        for assignment in self.assignments:
            task = index[assignment.task_id]
            if task.wave != assignment.wave:
                raise ValueError("synthesis wave mismatch")
            if assignment.reviewer_id != self.decision_owner:
                raise ValueError("reviewer must be the decision owner")
        return self


class SynthesisReview(Contract):
    status: Literal["draft", "approved"]
    synthesis_digest: Digest = Field(alias="digest")
    prd_digest: Digest
    feasibility_digest: Digest
    blueprint_digest: Digest
    blueprint_binding: Digest
    graph_digest: Digest
    graph_upstream_binding: Digest
    upstream_binding: Digest
    binding_digest: Digest
    plan: SynthesisPlan

    @model_validator(mode="after")
    def bound(self) -> Self:
        if self.synthesis_digest != self.plan.digest():
            raise ValueError("synthesis digest mismatch")
        if (
            self.prd_digest != self.plan.prd_digest
            or self.feasibility_digest != self.plan.feasibility_digest
            or self.blueprint_digest != self.plan.blueprint_digest
            or self.blueprint_binding != self.plan.blueprint_binding
            or self.graph_digest != self.plan.graph_digest
            or self.graph_upstream_binding != self.plan.graph_upstream_binding
            or self.upstream_binding != self.plan.upstream_binding
        ):
            raise ValueError("synthesis upstream mismatch")
        expected = synthesis_approval_binding(self.upstream_binding, self.synthesis_digest)
        if self.binding_digest != expected:
            raise ValueError("synthesis approval binding mismatch")
        return self


def synthesize_synthesis_plan(
    graph_review: TaskGraphReview,
    blueprint_review: BlueprintReview,
    feasibility_review: ReviewOutput,
    *,
    planner_id: str,
    coder_id: str,
) -> SynthesisPlan:
    """Derive a role-separated W9.3 plan from the approved W9.2 graph."""
    graph, assessment, blueprint = require_approved_chain(
        graph_review, blueprint_review, feasibility_review
    )
    owner = assessment.prd.discovery.decision_owner
    if not owner or owner != owner.strip() or len(owner) > 256:
        raise ValueError("invalid decision owner")
    if not planner_id or planner_id != planner_id.strip() or len(planner_id) > 256:
        raise ValueError("invalid planner identity")
    if not coder_id or coder_id != coder_id.strip() or len(coder_id) > 256:
        raise ValueError("invalid coder identity")
    if len({owner, planner_id, coder_id}) != 3:
        raise ValueError("agent roles must be distinct and independent")
    assignments = tuple(
        AgentAssignment(
            task_id=task.id,
            wave=task.wave,
            planner_id=planner_id,
            coder_id=coder_id,
            reviewer_id=owner,
        )
        for task in graph.tasks
    )
    return SynthesisPlan(
        prd_digest=assessment.prd.digest(),
        feasibility_digest=assessment.digest(),
        blueprint_digest=blueprint.blueprint_digest,
        blueprint_binding=blueprint.binding_digest,
        graph_digest=graph.digest(),
        graph_upstream_binding=graph.upstream_binding,
        upstream_binding=synthesis_upstream_binding(
            assessment.prd.digest(),
            assessment.digest(),
            blueprint.blueprint_digest,
            blueprint.binding_digest,
            graph.digest(),
            graph.upstream_binding,
        ),
        decision_owner=owner,
        assignments=assignments,
        waves=graph.waves,
        execution_order=graph.execution_order,
        graph=graph,
    )


def require_approved_synthesis(review: SynthesisReview) -> SynthesisReview:
    """Fail closed unless the W9.3 synthesis review is approved and bound."""
    validated = SynthesisReview.model_validate(review.model_dump(by_alias=True))
    if validated.status != "approved":
        raise ValueError("approved synthesis required")
    return validated


def verify_synthesis_plan_chain(
    plan: SynthesisPlan, blueprint_review: BlueprintReview, feasibility_review: ReviewOutput
) -> tuple[SynthesisPlan, Assessment, BlueprintReview]:
    """Re-verify an approved synthesis plan against the original W9.0/W9.1 chain."""
    try:
        validated = SynthesisPlan.model_validate(plan.model_dump(by_alias=True))
    except (ValueError, ValidationError):
        raise ValueError("synthesis_rejected") from None
    try:
        assessment = require_approved_feasibility(feasibility_review)
    except (ValueError, ValidationError):
        raise ValueError("feasibility_rejected") from None
    try:
        blueprint = require_approved_blueprint(blueprint_review)
    except (ValueError, ValidationError):
        raise ValueError("blueprint_rejected") from None
    if (
        validated.prd_digest != assessment.prd.digest()
        or validated.feasibility_digest != assessment.digest()
        or validated.blueprint_digest != blueprint.blueprint_digest
        or validated.blueprint_binding != blueprint.binding_digest
        or validated.graph_digest != validated.graph.digest()
        or validated.graph_upstream_binding != validated.graph.upstream_binding
    ):
        raise ValueError("upstream_mismatch")
    _verify_graph_against_upstream(validated.graph, assessment, blueprint)
    if validated.decision_owner != assessment.prd.discovery.decision_owner:
        raise ValueError("upstream_mismatch")
    return validated, assessment, blueprint


class GeneratedFile(Contract):
    path: Text
    content: Content

    @model_validator(mode="after")
    def safe(self) -> Self:
        validate_artifact_path(self.path)
        if "\x00" in self.content:
            raise ValueError("artifact content must be NUL-free")
        return self

    def sha256(self) -> str:
        return hashlib.sha256(self.content.encode()).hexdigest()


class TaskCodeSubmission(Contract):
    task_id: TaskId
    author_id: AgentId
    files: tuple[GeneratedFile, ...] = Field(min_length=1, max_length=100)
    estimated_tokens: int = Field(gt=0, le=MAX_TOKENS, strict=True)
    estimated_cost_cents: int = Field(ge=0, le=10**12, strict=True)
    estimated_time_seconds: int = Field(gt=0, le=10**9, strict=True)

    @model_validator(mode="after")
    def unique_paths(self) -> Self:
        paths = [file.path for file in self.files]
        if len(set(paths)) != len(paths):
            raise ValueError("duplicate artifact path")
        return self


class SynthesizedTask(Contract):
    task_id: TaskId
    wave: int = Field(ge=1, le=999, strict=True)
    planner_id: AgentId
    coder_id: AgentId
    reviewer_id: AgentId
    files: tuple[GeneratedFile, ...] = Field(min_length=1, max_length=100)
    estimated_tokens: int = Field(gt=0, le=MAX_TOKENS, strict=True)
    estimated_cost_cents: int = Field(ge=0, le=10**12, strict=True)
    estimated_time_seconds: int = Field(gt=0, le=10**9, strict=True)

    @model_validator(mode="after")
    def role_separated(self) -> Self:
        if len({self.planner_id, self.coder_id, self.reviewer_id}) != 3:
            raise ValueError("agent roles must be distinct")
        return self


class CodeBundle(Contract):
    version: Literal["W9.3/1"] = "W9.3/1"
    synthesis_digest: Digest
    synthesis_binding: Digest
    prd_digest: Digest
    feasibility_digest: Digest
    blueprint_digest: Digest
    blueprint_binding: Digest
    graph_digest: Digest
    graph_upstream_binding: Digest
    upstream_binding: Digest
    tasks: tuple[SynthesizedTask, ...] = Field(min_length=1, max_length=100)
    execution_order: tuple[TaskId, ...] = Field(min_length=1, max_length=100)
    waves: tuple[tuple[TaskId, ...], ...] = Field(min_length=1, max_length=100)
    total_tokens: int = Field(gt=0, le=MAX_TOKENS, strict=True)
    total_cost_cents: int = Field(ge=0, le=10**12, strict=True)
    total_time_seconds: int = Field(gt=0, le=10**9, strict=True)
    plan: SynthesisPlan
    synthesis_review: SynthesisReview

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.synthesis_review.status != "approved":
            raise ValueError("approved synthesis required")
        if self.synthesis_review.plan.digest() != self.plan.digest():
            raise ValueError("synthesis plan mismatch")
        if self.synthesis_digest != self.plan.digest():
            raise ValueError("synthesis digest mismatch")
        if self.synthesis_binding != self.synthesis_review.binding_digest:
            raise ValueError("synthesis approval binding mismatch")
        if (
            self.prd_digest != self.plan.prd_digest
            or self.feasibility_digest != self.plan.feasibility_digest
            or self.blueprint_digest != self.plan.blueprint_digest
            or self.blueprint_binding != self.plan.blueprint_binding
            or self.graph_digest != self.plan.graph_digest
            or self.graph_upstream_binding != self.plan.graph_upstream_binding
            or self.upstream_binding != self.plan.upstream_binding
        ):
            raise ValueError("synthesis upstream mismatch")
        if self.execution_order != self.plan.execution_order or self.waves != self.plan.waves:
            raise ValueError("synthesis schedule mismatch")
        if (
            len(self.tasks) != len(self.execution_order)
            or tuple(task.task_id for task in self.tasks) != self.execution_order
        ):
            raise ValueError("code task order mismatch")
        graph_index = {task.id: task for task in self.plan.graph.tasks}
        assignment_index = {assignment.task_id: assignment for assignment in self.plan.assignments}
        for task in self.tasks:
            spec = graph_index[task.task_id]
            assignment = assignment_index[task.task_id]
            if task.wave != spec.wave:
                raise ValueError("code task wave mismatch")
            if (
                task.planner_id != assignment.planner_id
                or task.coder_id != assignment.coder_id
                or task.reviewer_id != assignment.reviewer_id
            ):
                raise ValueError("code role assignment mismatch")
            for file in task.files:
                require_file_scope(file.path, spec.file_scopes)
            if task.estimated_tokens > spec.token_quota:
                raise ValueError("task token quota exceeded")
            if task.estimated_cost_cents > spec.cost_quota_cents:
                raise ValueError("task cost quota exceeded")
            if task.estimated_time_seconds > spec.time_quota_seconds:
                raise ValueError("task time quota exceeded")
        if (
            self.total_tokens != sum(task.estimated_tokens for task in self.tasks)
            or self.total_cost_cents != sum(task.estimated_cost_cents for task in self.tasks)
            or self.total_time_seconds != sum(task.estimated_time_seconds for task in self.tasks)
        ):
            raise ValueError("code total mismatch")
        if (
            self.total_tokens > self.plan.graph.total_tokens
            or self.total_cost_cents > self.plan.graph.total_cost_cents
            or self.total_time_seconds > self.plan.graph.total_time_seconds
        ):
            raise ValueError("synthesis quota exceeded")
        paths = [file.path for task in self.tasks for file in task.files]
        if len(set(paths)) != len(paths):
            raise ValueError("duplicate artifact path across tasks")
        return self


def generate_code_bundle(
    review: SynthesisReview, submissions: tuple[TaskCodeSubmission, ...]
) -> CodeBundle:
    """Validate wave-ordered coder output and compile a hash-bound code bundle."""
    approved = require_approved_synthesis(review)
    plan = approved.plan
    index: dict[str, TaskCodeSubmission] = {}
    ordered: list[TaskCodeSubmission] = []
    for submission in submissions:
        try:
            validated = TaskCodeSubmission.model_validate(submission.model_dump(by_alias=True))
        except (ValueError, ValidationError):
            raise ValueError("invalid synthesis submission") from None
        if validated.task_id in index:
            raise ValueError("duplicate synthesis task")
        index[validated.task_id] = validated
        ordered.append(validated)
    if not ordered:
        raise ValueError("incomplete synthesis wave")
    graph_index = {task.id: task for task in plan.graph.tasks}
    for task_id in index:
        if task_id not in graph_index:
            raise ValueError("unknown synthesis task")
        for dependency in graph_index[task_id].depends_on:
            if dependency not in index:
                raise ValueError("unmet task dependency")
    missing = [task_id for task_id in plan.execution_order if task_id not in index]
    if missing:
        raise ValueError("incomplete synthesis wave")
    if tuple(submission.task_id for submission in ordered) != plan.execution_order:
        raise ValueError("wave ordering violation")
    assignment_index = {assignment.task_id: assignment for assignment in plan.assignments}
    tasks: list[SynthesizedTask] = []
    for task_id in plan.execution_order:
        spec = graph_index[task_id]
        submission = index[task_id]
        assignment = assignment_index[task_id]
        if submission.author_id != assignment.coder_id:
            raise ValueError("code submission author mismatch")
        for file in submission.files:
            require_file_scope(file.path, spec.file_scopes)
        if submission.estimated_tokens > spec.token_quota:
            raise ValueError("task token quota exceeded")
        if submission.estimated_cost_cents > spec.cost_quota_cents:
            raise ValueError("task cost quota exceeded")
        if submission.estimated_time_seconds > spec.time_quota_seconds:
            raise ValueError("task time quota exceeded")
        tasks.append(
            SynthesizedTask(
                task_id=task_id,
                wave=spec.wave,
                planner_id=assignment.planner_id,
                coder_id=assignment.coder_id,
                reviewer_id=assignment.reviewer_id,
                files=submission.files,
                estimated_tokens=submission.estimated_tokens,
                estimated_cost_cents=submission.estimated_cost_cents,
                estimated_time_seconds=submission.estimated_time_seconds,
            )
        )
    total_tokens = sum(task.estimated_tokens for task in tasks)
    total_cost_cents = sum(task.estimated_cost_cents for task in tasks)
    total_time_seconds = sum(task.estimated_time_seconds for task in tasks)
    if total_tokens > plan.graph.total_tokens:
        raise ValueError("synthesis quota exceeded")
    if total_cost_cents > plan.graph.total_cost_cents:
        raise ValueError("synthesis quota exceeded")
    if total_time_seconds > plan.graph.total_time_seconds:
        raise ValueError("synthesis quota exceeded")
    return CodeBundle(
        synthesis_digest=plan.digest(),
        synthesis_binding=approved.binding_digest,
        prd_digest=plan.prd_digest,
        feasibility_digest=plan.feasibility_digest,
        blueprint_digest=plan.blueprint_digest,
        blueprint_binding=plan.blueprint_binding,
        graph_digest=plan.graph_digest,
        graph_upstream_binding=plan.graph_upstream_binding,
        upstream_binding=plan.upstream_binding,
        tasks=tuple(tasks),
        execution_order=plan.execution_order,
        waves=plan.waves,
        total_tokens=total_tokens,
        total_cost_cents=total_cost_cents,
        total_time_seconds=total_time_seconds,
        plan=plan,
        # Pydantic re-validates nested Contract instances by field name; the
        # alias-bearing review must be supplied through its serialized mapping.
        synthesis_review=cast(SynthesisReview, approved.model_dump(by_alias=True)),
    )


class CodeReview(Contract):
    status: Literal["draft", "approved"]
    bundle_digest: Digest = Field(alias="digest")
    synthesis_digest: Digest
    upstream_binding: Digest
    binding_digest: Digest
    bundle: CodeBundle

    @model_validator(mode="after")
    def bound(self) -> Self:
        if self.bundle_digest != self.bundle.digest():
            raise ValueError("code bundle digest mismatch")
        if self.synthesis_digest != self.bundle.synthesis_digest:
            raise ValueError("synthesis digest mismatch")
        if self.upstream_binding != self.bundle.upstream_binding:
            raise ValueError("upstream binding mismatch")
        expected = code_approval_binding(
            self.synthesis_digest, self.bundle_digest, self.upstream_binding
        )
        if self.binding_digest != expected:
            raise ValueError("code approval binding mismatch")
        return self


def require_approved_code(review: CodeReview) -> CodeReview:
    """Fail closed unless the W9.3 code review is approved and bound."""
    validated = CodeReview.model_validate(review.model_dump(by_alias=True))
    if validated.status != "approved":
        raise ValueError("approved code review required")
    if validated.bundle.synthesis_review.status != "approved":
        raise ValueError("approved synthesis required")
    return validated


def _failure_code(error: Exception) -> str:
    message = str(error)
    if message in _UPSTREAM_CODES or message in _ROLE_CODES:
        return message
    if "scope" in message:
        return "scope_escape"
    if "quota" in message:
        return "quota_exceeded"
    if "wave" in message or "dependency" in message:
        return "dependency_rejected"
    if "approval" in message or "digest" in message or "binding" in message:
        return "synthesis_rejected"
    return "synthesis_rejected"


class SynthesisTool:
    """Authenticated, policy-checked, audit-logged W9.3 synthesis review."""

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
        kind: str,
        action: str,
        status: str,
        prd_digest: str | None = None,
        feasibility_digest: str | None = None,
        blueprint_digest: str | None = None,
        blueprint_binding_digest: str | None = None,
        graph_digest: str | None = None,
        graph_upstream_binding: str | None = None,
        upstream_binding: str | None = None,
        synthesis_digest: str | None = None,
        synthesis_binding: str | None = None,
        code_digest: str | None = None,
        task_count: int = 0,
        file_count: int = 0,
    ) -> None:
        payload = json.dumps(
            {
                "actor_hash": hashlib.sha256(actor.actor_id.encode()).hexdigest(),
                "kind": kind,
                "action": action,
                "status": status,
                "prd_digest": prd_digest,
                "feasibility_digest": feasibility_digest,
                "blueprint_digest": blueprint_digest,
                "blueprint_binding": blueprint_binding_digest,
                "graph_digest": graph_digest,
                "graph_upstream_binding": graph_upstream_binding,
                "upstream_binding": upstream_binding,
                "synthesis_digest": synthesis_digest,
                "synthesis_binding": synthesis_binding,
                "code_digest": code_digest,
                "task_count": task_count,
                "file_count": file_count,
            },
            sort_keys=True,
        )
        role = "reviewer" if actor.role in (Role.REVIEWER, Role.ADMIN) else "editor"
        self.ledger.append("w9.3-" + uuid4().hex, "W9_SYNTHESIS", role, payload)

    @staticmethod
    def _plan_digest(plan: SynthesisPlan) -> tuple[str, ...]:
        return (
            plan.prd_digest,
            plan.feasibility_digest,
            plan.blueprint_digest,
            plan.blueprint_binding,
            plan.graph_digest,
            plan.graph_upstream_binding,
            plan.upstream_binding,
        )

    def plan(
        self,
        actor: Actor,
        graph_review: TaskGraphReview,
        blueprint_review: BlueprintReview,
        feasibility_review: ReviewOutput,
        *,
        coder_id: str,
    ) -> ToolResult:
        require_authenticated(actor)
        try:
            graph, assessment, blueprint = require_approved_chain(
                graph_review, blueprint_review, feasibility_review
            )
        except ValueError as error:
            code = _failure_code(error)
            self._record(
                actor,
                kind="plan",
                action=Action.EDIT,
                status=code,
                task_count=len(graph_review.graph.tasks),
            )
            return ToolResult(ok=False, error=code)
        if assessment.prd.discovery.decision_owner != self.owner:
            self._record(
                actor,
                kind="plan",
                action=Action.EDIT,
                status="owner_mismatch",
                prd_digest=graph.prd_digest,
                feasibility_digest=graph.feasibility_digest,
                blueprint_digest=graph.blueprint_digest,
                blueprint_binding_digest=graph.blueprint_binding,
                graph_digest=graph.digest(),
                graph_upstream_binding=graph.upstream_binding,
                task_count=len(graph.tasks),
            )
            return ToolResult(ok=False, error="owner_mismatch")
        try:
            plan = synthesize_synthesis_plan(
                graph_review,
                blueprint_review,
                feasibility_review,
                planner_id=actor.actor_id,
                coder_id=coder_id,
            )
        except ValueError as error:
            code = _failure_code(error)
            self._record(
                actor,
                kind="plan",
                action=Action.EDIT,
                status=code,
                prd_digest=graph.prd_digest,
                feasibility_digest=graph.feasibility_digest,
                blueprint_digest=graph.blueprint_digest,
                blueprint_binding_digest=graph.blueprint_binding,
                graph_digest=graph.digest(),
                graph_upstream_binding=graph.upstream_binding,
                task_count=len(graph.tasks),
            )
            return ToolResult(ok=False, error=code)
        digest = plan.digest()
        decision = self.policy.evaluate(
            actor,
            Action.EDIT,
            RiskTier.T1,
            "w9.3-plan-" + digest,
            spec_hash=digest,
            estimated_tokens=plan.graph.total_tokens,
            estimated_cost=plan.graph.total_cost_cents / 100,
            touched_paths=tuple(scope for task in plan.graph.tasks for scope in task.file_scopes),
        )
        status: Literal["denied", "owner_mismatch", "draft"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif plan.decision_owner != self.owner:
            status = "owner_mismatch"
        else:
            status = "draft"
        (
            prd_digest,
            feasibility_digest,
            blueprint_digest,
            blueprint_binding_digest,
            graph_digest,
            graph_upstream_binding,
            upstream_binding,
        ) = self._plan_digest(plan)
        self._record(
            actor,
            kind="plan",
            action=Action.EDIT,
            status=status,
            prd_digest=prd_digest,
            feasibility_digest=feasibility_digest,
            blueprint_digest=blueprint_digest,
            blueprint_binding_digest=blueprint_binding_digest,
            graph_digest=graph_digest,
            graph_upstream_binding=graph_upstream_binding,
            upstream_binding=upstream_binding,
            synthesis_digest=digest,
            task_count=len(plan.graph.tasks),
        )
        if status == "denied" or status == "owner_mismatch":
            return ToolResult(ok=False, error=status)
        output = SynthesisReview(
            status="draft",
            digest=digest,
            prd_digest=plan.prd_digest,
            feasibility_digest=plan.feasibility_digest,
            blueprint_digest=plan.blueprint_digest,
            blueprint_binding=plan.blueprint_binding,
            graph_digest=plan.graph_digest,
            graph_upstream_binding=plan.graph_upstream_binding,
            upstream_binding=plan.upstream_binding,
            binding_digest=synthesis_approval_binding(plan.upstream_binding, digest),
            plan=plan,
        )
        return ToolResult(ok=True, output=output.canonical())

    def approve_plan(
        self,
        actor: Actor,
        review: SynthesisReview,
        blueprint_review: BlueprintReview,
        feasibility_review: ReviewOutput,
        *,
        plan_digest: str,
    ) -> ToolResult:
        require_authenticated(actor)
        try:
            validated = SynthesisReview.model_validate(review.model_dump(by_alias=True))
            plan, _, _ = verify_synthesis_plan_chain(
                validated.plan, blueprint_review, feasibility_review
            )
        except (ValueError, ValidationError) as error:
            code = _failure_code(error)
            self._record(
                actor,
                kind="plan_approval",
                action=Action.APPROVE,
                status=code,
                synthesis_digest=review.synthesis_digest,
            )
            return ToolResult(ok=False, error=code)
        digest = plan.digest()
        decision = self.policy.evaluate(
            actor,
            Action.APPROVE,
            RiskTier.T1,
            "w9.3-plan-" + digest,
            spec_hash=digest,
        )
        status: Literal["denied", "owner_mismatch", "stale", "approved"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif plan.decision_owner != self.owner or actor.actor_id != plan.decision_owner:
            status = "owner_mismatch"
        elif plan_digest != digest:
            status = "stale"
        else:
            status = "approved"
        self._record(
            actor,
            kind="plan_approval",
            action=Action.APPROVE,
            status=status,
            prd_digest=plan.prd_digest,
            feasibility_digest=plan.feasibility_digest,
            blueprint_digest=plan.blueprint_digest,
            blueprint_binding_digest=plan.blueprint_binding,
            graph_digest=plan.graph_digest,
            graph_upstream_binding=plan.graph_upstream_binding,
            upstream_binding=plan.upstream_binding,
            synthesis_digest=digest,
            synthesis_binding=synthesis_approval_binding(plan.upstream_binding, digest),
            task_count=len(plan.graph.tasks),
        )
        if status != "approved":
            return ToolResult(ok=False, error=status)
        output = SynthesisReview(
            status="approved",
            digest=digest,
            prd_digest=plan.prd_digest,
            feasibility_digest=plan.feasibility_digest,
            blueprint_digest=plan.blueprint_digest,
            blueprint_binding=plan.blueprint_binding,
            graph_digest=plan.graph_digest,
            graph_upstream_binding=plan.graph_upstream_binding,
            upstream_binding=plan.upstream_binding,
            binding_digest=synthesis_approval_binding(plan.upstream_binding, digest),
            plan=plan,
        )
        return ToolResult(ok=True, output=output.canonical())

    def generate_code(
        self,
        actor: Actor,
        review: SynthesisReview,
        blueprint_review: BlueprintReview,
        feasibility_review: ReviewOutput,
        submissions: tuple[TaskCodeSubmission, ...],
    ) -> ToolResult:
        require_authenticated(actor)
        try:
            approved = require_approved_synthesis(review)
            plan, _, _ = verify_synthesis_plan_chain(
                approved.plan, blueprint_review, feasibility_review
            )
        except (ValueError, ValidationError) as error:
            code = _failure_code(error)
            self._record(
                actor,
                kind="code",
                action=Action.EDIT,
                status=code,
                synthesis_digest=review.synthesis_digest,
            )
            return ToolResult(ok=False, error=code)
        digest = plan.digest()
        decision = self.policy.evaluate(
            actor,
            Action.EDIT,
            RiskTier.T1,
            "w9.3-code-" + digest,
            spec_hash=digest,
            estimated_tokens=plan.graph.total_tokens,
            estimated_cost=plan.graph.total_cost_cents / 100,
            touched_paths=tuple(scope for task in plan.graph.tasks for scope in task.file_scopes),
        )
        status: Literal["denied", "role_conflict", "role_mismatch", "rejected", "draft"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif actor.actor_id == plan.decision_owner:
            status = "role_conflict"
        elif any(assignment.coder_id != actor.actor_id for assignment in plan.assignments):
            status = "role_mismatch"
        else:
            status = "draft"
        if status != "draft":
            self._record(
                actor,
                kind="code",
                action=Action.EDIT,
                status=status,
                prd_digest=plan.prd_digest,
                feasibility_digest=plan.feasibility_digest,
                blueprint_digest=plan.blueprint_digest,
                blueprint_binding_digest=plan.blueprint_binding,
                graph_digest=plan.graph_digest,
                graph_upstream_binding=plan.graph_upstream_binding,
                upstream_binding=plan.upstream_binding,
                synthesis_digest=digest,
                task_count=len(plan.graph.tasks),
            )
            return ToolResult(ok=False, error=status)
        try:
            bundle = generate_code_bundle(approved, submissions)
        except (ValueError, ValidationError) as error:
            code = _failure_code(error)
            self._record(
                actor,
                kind="code",
                action=Action.EDIT,
                status=code,
                prd_digest=plan.prd_digest,
                feasibility_digest=plan.feasibility_digest,
                blueprint_digest=plan.blueprint_digest,
                blueprint_binding_digest=plan.blueprint_binding,
                graph_digest=plan.graph_digest,
                graph_upstream_binding=plan.graph_upstream_binding,
                upstream_binding=plan.upstream_binding,
                synthesis_digest=digest,
                task_count=len(plan.graph.tasks),
            )
            return ToolResult(ok=False, error=code)
        bundle_digest = bundle.digest()
        file_count = sum(len(task.files) for task in bundle.tasks)
        self._record(
            actor,
            kind="code",
            action=Action.EDIT,
            status="draft",
            prd_digest=plan.prd_digest,
            feasibility_digest=plan.feasibility_digest,
            blueprint_digest=plan.blueprint_digest,
            blueprint_binding_digest=plan.blueprint_binding,
            graph_digest=plan.graph_digest,
            graph_upstream_binding=plan.graph_upstream_binding,
            upstream_binding=plan.upstream_binding,
            synthesis_digest=digest,
            synthesis_binding=bundle.synthesis_binding,
            code_digest=bundle_digest,
            task_count=len(bundle.tasks),
            file_count=file_count,
        )
        output = CodeReview(
            status="draft",
            digest=bundle_digest,
            synthesis_digest=digest,
            upstream_binding=plan.upstream_binding,
            binding_digest=code_approval_binding(digest, bundle_digest, plan.upstream_binding),
            bundle=cast(CodeBundle, bundle.model_dump(by_alias=True)),
        )
        return ToolResult(ok=True, output=output.canonical())

    def approve_code(
        self,
        actor: Actor,
        review: CodeReview,
        blueprint_review: BlueprintReview,
        feasibility_review: ReviewOutput,
        *,
        bundle_digest: str,
    ) -> ToolResult:
        require_authenticated(actor)
        try:
            validated = CodeReview.model_validate(review.model_dump(by_alias=True))
            bundle = validated.bundle
            plan, _, _ = verify_synthesis_plan_chain(
                bundle.plan, blueprint_review, feasibility_review
            )
        except (ValueError, ValidationError) as error:
            code = _failure_code(error)
            self._record(
                actor,
                kind="code_approval",
                action=Action.APPROVE,
                status=code,
                code_digest=review.bundle_digest,
            )
            return ToolResult(ok=False, error=code)
        digest = bundle.digest()
        decision = self.policy.evaluate(
            actor,
            Action.APPROVE,
            RiskTier.T1,
            "w9.3-code-" + digest,
            spec_hash=digest,
        )
        status: Literal["denied", "owner_mismatch", "stale", "approved"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif plan.decision_owner != self.owner or actor.actor_id != plan.decision_owner:
            status = "owner_mismatch"
        elif bundle_digest != digest:
            status = "stale"
        else:
            status = "approved"
        self._record(
            actor,
            kind="code_approval",
            action=Action.APPROVE,
            status=status,
            prd_digest=plan.prd_digest,
            feasibility_digest=plan.feasibility_digest,
            blueprint_digest=plan.blueprint_digest,
            blueprint_binding_digest=plan.blueprint_binding,
            graph_digest=plan.graph_digest,
            graph_upstream_binding=plan.graph_upstream_binding,
            upstream_binding=plan.upstream_binding,
            synthesis_digest=plan.digest(),
            synthesis_binding=bundle.synthesis_binding,
            code_digest=digest,
            task_count=len(bundle.tasks),
            file_count=sum(len(task.files) for task in bundle.tasks),
        )
        if status != "approved":
            return ToolResult(ok=False, error=status)
        output = CodeReview(
            status="approved",
            digest=digest,
            synthesis_digest=plan.digest(),
            upstream_binding=plan.upstream_binding,
            binding_digest=code_approval_binding(plan.digest(), digest, plan.upstream_binding),
            bundle=cast(CodeBundle, bundle.model_dump(by_alias=True)),
        )
        return ToolResult(ok=True, output=output.canonical())
