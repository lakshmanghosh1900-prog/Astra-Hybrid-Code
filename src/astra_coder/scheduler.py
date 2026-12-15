"""W9.2 deterministic sprint decomposition, DAG scheduling, and quota isolation."""

from __future__ import annotations

import hashlib
import heapq
import json
from collections.abc import Mapping
from typing import Annotated, Literal, Self
from uuid import uuid4

from pydantic import Field, StringConstraints, ValidationError, model_validator

from .architecture import (
    BlueprintReview,
    blueprint_binding,
    require_approved_feasibility,
)
from .audit_ledger import AuditLedger
from .auth import require_authenticated
from .discovery import Contract, Text
from .feasibility import Assessment, ReviewOutput
from .policy import Action, Actor, PolicyEngine, Role
from .runtime import RiskTier
from .tools import ToolResult
from .usage import MAX_TOKENS

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
RequirementId = Annotated[str, Field(pattern=r"^REQ-[0-9a-f]{64}$")]
TaskId = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=64,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$",
    ),
]

_UPSTREAM_CODES = frozenset({"feasibility_rejected", "blueprint_rejected", "upstream_mismatch"})


def _scope_parts(scope: str) -> tuple[str, ...]:
    if (
        not scope
        or scope != scope.strip()
        or "\\" in scope
        or scope.startswith("/")
        or ":" in scope
    ):
        raise ValueError("invalid file scope")
    parts = tuple(scope.split("/"))
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("invalid file scope")
    return parts


def _overlaps(left: tuple[str, ...], right: tuple[str, ...]) -> bool:
    shorter, longer = (left, right) if len(left) <= len(right) else (right, left)
    return longer[: len(shorter)] == shorter


class TaskSpec(Contract):
    id: TaskId
    component: Text
    title: Text
    requirement_ids: tuple[RequirementId, ...] = Field(min_length=1, max_length=100)
    depends_on: tuple[TaskId, ...] = Field(default=(), max_length=64)
    file_scopes: tuple[Text, ...] = Field(min_length=1, max_length=64)
    token_quota: int = Field(gt=0, le=MAX_TOKENS, strict=True)
    cost_quota_cents: int = Field(ge=0, le=10**12, strict=True)
    time_quota_seconds: int = Field(gt=0, le=10**9, strict=True)
    rollback_checkpoint: Text
    verification_gate: Text

    @model_validator(mode="after")
    def isolated(self) -> Self:
        if len(set(self.depends_on)) != len(self.depends_on):
            raise ValueError("duplicate task dependency")
        if any(dependency == self.id for dependency in self.depends_on):
            raise ValueError("task cannot depend on itself")
        if len(set(self.requirement_ids)) != len(self.requirement_ids):
            raise ValueError("duplicate requirement binding")
        scopes = [_scope_parts(scope) for scope in self.file_scopes]
        if len(set(scopes)) != len(scopes):
            raise ValueError("duplicate file scope")
        return self


class SprintPlan(Contract):
    tasks: tuple[TaskSpec, ...] = Field(min_length=1, max_length=100)
    token_budget: int = Field(gt=0, le=MAX_TOKENS, strict=True)
    cost_budget_cents: int = Field(ge=0, le=10**12, strict=True)
    time_budget_seconds: int = Field(gt=0, le=10**9, strict=True)

    @model_validator(mode="after")
    def valid_plan(self) -> Self:
        ids = [task.id.casefold() for task in self.tasks]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate task id")
        known = set(ids)
        if any(
            dependency.casefold() not in known
            for task in self.tasks
            for dependency in task.depends_on
        ):
            raise ValueError("unknown task dependency")
        _topological_order({task.id: task for task in self.tasks})
        for index, task in enumerate(self.tasks):
            for other in self.tasks[index + 1 :]:
                for left in task.file_scopes:
                    for right in other.file_scopes:
                        if _overlaps(_scope_parts(left), _scope_parts(right)):
                            raise ValueError("file scope overlap between tasks")
        if sum(task.token_quota for task in self.tasks) > self.token_budget:
            raise ValueError("task token quota exceeds sprint budget")
        if sum(task.cost_quota_cents for task in self.tasks) > self.cost_budget_cents:
            raise ValueError("task cost quota exceeds sprint budget")
        if sum(task.time_quota_seconds for task in self.tasks) > self.time_budget_seconds:
            raise ValueError("task time quota exceeds sprint budget")
        return self


def _topological_order(index: Mapping[str, TaskSpec]) -> tuple[str, ...]:
    remaining = {task.id: len(task.depends_on) for task in index.values()}
    dependents: dict[str, list[str]] = {task.id: [] for task in index.values()}
    for task in index.values():
        for dependency in task.depends_on:
            dependents[dependency].append(task.id)
    ready = [task_id for task_id, count in remaining.items() if count == 0]
    heapq.heapify(ready)
    order: list[str] = []
    while ready:
        task_id = heapq.heappop(ready)
        order.append(task_id)
        for dependent in sorted(dependents[task_id]):
            remaining[dependent] -= 1
            if remaining[dependent] == 0:
                heapq.heappush(ready, dependent)
    if len(order) != len(index):
        raise ValueError("task dependency cycle")
    return tuple(order)


def _wave_assignment(index: Mapping[str, TaskSpec], order: tuple[str, ...]) -> dict[str, int]:
    waves: dict[str, int] = {}
    for task_id in order:
        dependencies = index[task_id].depends_on
        waves[task_id] = (
            1 if not dependencies else 1 + max(waves[dependency] for dependency in dependencies)
        )
    return waves


def _critical_path(index: Mapping[str, TaskSpec], order: tuple[str, ...]) -> tuple[str, ...]:
    durations: dict[str, int] = {}
    predecessors: dict[str, str | None] = {}
    for task_id in order:
        dependencies = index[task_id].depends_on
        if not dependencies:
            durations[task_id] = index[task_id].time_quota_seconds
            predecessors[task_id] = None
        else:
            best = min(dependencies, key=lambda item: (-durations[item], item))
            durations[task_id] = durations[best] + index[task_id].time_quota_seconds
            predecessors[task_id] = best
    end = min(order, key=lambda item: (-durations[item], item))
    path: list[str] = []
    cursor: str | None = end
    while cursor is not None:
        path.append(cursor)
        cursor = predecessors[cursor]
    return tuple(reversed(path))


class ScheduledTask(TaskSpec):
    wave: int = Field(ge=1, le=999, strict=True)
    critical_path: bool


class RollbackCheckpoint(Contract):
    task_id: TaskId
    wave: int = Field(ge=1, le=999, strict=True)
    checkpoint: Text
    owner: Text
    verification: Text


def task_graph_binding(
    prd_digest: str, feasibility_digest: str, blueprint_digest: str, blueprint_binding_digest: str
) -> str:
    """SHA-256 binding over every approved upstream artifact hash."""
    payload = json.dumps(
        [prd_digest, feasibility_digest, blueprint_digest, blueprint_binding_digest],
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()


class TaskGraph(Contract):
    version: Literal["W9.2/1"] = "W9.2/1"
    prd_digest: Digest
    feasibility_digest: Digest
    blueprint_digest: Digest
    blueprint_binding: Digest
    upstream_binding: Digest
    tasks: tuple[ScheduledTask, ...] = Field(min_length=1, max_length=100)
    waves: tuple[tuple[TaskId, ...], ...] = Field(min_length=1, max_length=100)
    execution_order: tuple[TaskId, ...] = Field(min_length=1, max_length=100)
    critical_path: tuple[TaskId, ...] = Field(min_length=1, max_length=100)
    critical_path_time_seconds: int = Field(ge=1, le=10**9, strict=True)
    total_tokens: int = Field(ge=1, le=MAX_TOKENS, strict=True)
    total_cost_cents: int = Field(ge=0, le=10**12, strict=True)
    total_time_seconds: int = Field(ge=1, le=10**9, strict=True)
    rollback_owner: Text
    rollback_verification: Text
    rollback_checkpoints: tuple[RollbackCheckpoint, ...] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.upstream_binding != task_graph_binding(
            self.prd_digest,
            self.feasibility_digest,
            self.blueprint_digest,
            self.blueprint_binding,
        ):
            raise ValueError("task graph upstream binding mismatch")
        index: dict[str, TaskSpec] = {}
        for task in self.tasks:
            if task.id in index:
                raise ValueError("duplicate scheduled task")
            index[task.id] = task
        order = _topological_order(index)
        wave_map = _wave_assignment(index, order)
        expected_waves = tuple(
            tuple(sorted(task.id for task in self.tasks if wave_map[task.id] == wave))
            for wave in range(1, max(wave_map.values()) + 1)
        )
        if self.waves != expected_waves:
            raise ValueError("execution wave mismatch")
        expected_order = tuple(task_id for wave in expected_waves for task_id in wave)
        if self.execution_order != expected_order:
            raise ValueError("execution order mismatch")
        if tuple(task.id for task in self.tasks) != expected_order:
            raise ValueError("scheduled task order mismatch")
        critical = _critical_path(index, order)
        if self.critical_path != critical:
            raise ValueError("critical path mismatch")
        if self.critical_path_time_seconds != sum(
            index[task_id].time_quota_seconds for task_id in critical
        ):
            raise ValueError("critical path duration mismatch")
        critical_ids = set(critical)
        if set(task.id for task in self.tasks if task.critical_path) != critical_ids:
            raise ValueError("critical path task marker mismatch")
        for task in self.tasks:
            if task.wave != wave_map[task.id]:
                raise ValueError("scheduled task wave mismatch")
        if self.total_tokens != sum(task.token_quota for task in self.tasks):
            raise ValueError("total token mismatch")
        if self.total_cost_cents != sum(task.cost_quota_cents for task in self.tasks):
            raise ValueError("total cost mismatch")
        if self.total_time_seconds != sum(task.time_quota_seconds for task in self.tasks):
            raise ValueError("total time mismatch")
        expected_checkpoints = tuple(
            RollbackCheckpoint(
                task_id=task.id,
                wave=task.wave,
                checkpoint=task.rollback_checkpoint,
                owner=self.rollback_owner,
                verification=self.rollback_verification,
            )
            for task in self.tasks
        )
        if self.rollback_checkpoints != expected_checkpoints:
            raise ValueError("rollback checkpoint mismatch")
        return self


class TaskGraphReview(Contract):
    status: Literal["draft", "approved"]
    graph_digest: Digest = Field(alias="digest")
    prd_digest: Digest
    feasibility_digest: Digest
    blueprint_digest: Digest
    blueprint_binding: Digest
    upstream_binding: Digest
    graph: TaskGraph

    @model_validator(mode="after")
    def bound(self) -> Self:
        if self.graph_digest != self.graph.digest():
            raise ValueError("task graph digest mismatch")
        if self.prd_digest != self.graph.prd_digest:
            raise ValueError("PRD digest binding mismatch")
        if self.feasibility_digest != self.graph.feasibility_digest:
            raise ValueError("feasibility digest binding mismatch")
        if self.blueprint_digest != self.graph.blueprint_digest:
            raise ValueError("blueprint digest binding mismatch")
        if self.blueprint_binding != self.graph.blueprint_binding:
            raise ValueError("blueprint binding mismatch")
        if self.upstream_binding != self.graph.upstream_binding:
            raise ValueError("upstream binding mismatch")
        if self.upstream_binding != task_graph_binding(
            self.prd_digest,
            self.feasibility_digest,
            self.blueprint_digest,
            self.blueprint_binding,
        ):
            raise ValueError("upstream binding recompute mismatch")
        return self


def require_approved_blueprint(review: BlueprintReview) -> BlueprintReview:
    """Fail closed unless W9.1 review is approved, consistent, and unblocked."""
    validated = BlueprintReview.model_validate(review.model_dump(by_alias=True))
    if validated.status != "approved":
        raise ValueError("approved blueprint required")
    if validated.blueprint.issues:
        raise ValueError("blocked blueprint cannot be scheduled")
    expected = blueprint_binding(
        validated.prd_digest, validated.feasibility_digest, validated.blueprint_digest
    )
    if validated.binding_digest != expected:
        raise ValueError("blueprint approval binding mismatch")
    return validated


def _require_upstream(
    blueprint: BlueprintReview, feasibility: ReviewOutput
) -> tuple[BlueprintReview, Assessment]:
    try:
        assessment = require_approved_feasibility(feasibility)
    except (ValueError, ValidationError):
        raise ValueError("feasibility_rejected") from None
    try:
        approved = require_approved_blueprint(blueprint)
    except (ValueError, ValidationError):
        raise ValueError("blueprint_rejected") from None
    prd_digest = assessment.prd.digest()
    feasibility_digest = assessment.digest()
    if (
        approved.prd_digest != prd_digest
        or approved.feasibility_digest != feasibility_digest
        or approved.blueprint.prd_digest != prd_digest
        or approved.blueprint.feasibility_digest != feasibility_digest
        or approved.blueprint_digest != approved.blueprint.digest()
        or approved.binding_digest
        != blueprint_binding(prd_digest, feasibility_digest, approved.blueprint_digest)
    ):
        raise ValueError("upstream_mismatch")
    return approved, assessment


def _build_task_graph(
    approved: BlueprintReview, assessment: Assessment, sprint: SprintPlan
) -> TaskGraph:
    blueprint = approved.blueprint
    validated_sprint = SprintPlan.model_validate(sprint.model_dump(by_alias=True))
    plan = assessment.prd.discovery.plan
    if validated_sprint.cost_budget_cents > plan.build_limit_cents:
        raise ValueError("cost budget exceeds approved feasibility limit")
    if validated_sprint.time_budget_seconds > plan.available_hours * 3600:
        raise ValueError("time budget exceeds approved feasibility capacity")
    components = {component.name for component in blueprint.components}
    requirements = set(blueprint.requirement_ids)
    for task in validated_sprint.tasks:
        if task.component not in components:
            raise ValueError("unknown blueprint component")
        if not set(task.requirement_ids).issubset(requirements):
            raise ValueError("unknown blueprint requirement")
    if {task.component for task in validated_sprint.tasks} != components:
        raise ValueError("unassigned blueprint component")
    covered = {
        requirement_id for task in validated_sprint.tasks for requirement_id in task.requirement_ids
    }
    if covered != requirements:
        raise ValueError("unassigned blueprint requirement")
    index = {task.id: task for task in validated_sprint.tasks}
    order = _topological_order(index)
    wave_map = _wave_assignment(index, order)
    critical = set(_critical_path(index, order))
    scheduled = tuple(
        ScheduledTask(
            **task.model_dump(),
            wave=wave_map[task.id],
            critical_path=task.id in critical,
        )
        for task in sorted(validated_sprint.tasks, key=lambda item: (wave_map[item.id], item.id))
    )
    waves = tuple(
        tuple(sorted(task.id for task in scheduled if task.wave == wave))
        for wave in range(1, max(wave_map.values()) + 1)
    )
    execution_order = tuple(task_id for wave in waves for task_id in wave)
    checkpoints = tuple(
        RollbackCheckpoint(
            task_id=task.id,
            wave=task.wave,
            checkpoint=task.rollback_checkpoint,
            owner=blueprint.migrations.rollback.owner,
            verification=blueprint.migrations.rollback.verification,
        )
        for task in scheduled
    )
    return TaskGraph(
        prd_digest=assessment.prd.digest(),
        feasibility_digest=assessment.digest(),
        blueprint_digest=blueprint.digest(),
        blueprint_binding=approved.binding_digest,
        upstream_binding=task_graph_binding(
            assessment.prd.digest(),
            assessment.digest(),
            blueprint.digest(),
            approved.binding_digest,
        ),
        tasks=scheduled,
        waves=waves,
        execution_order=execution_order,
        critical_path=_critical_path(index, order),
        critical_path_time_seconds=sum(
            index[task_id].time_quota_seconds for task_id in _critical_path(index, order)
        ),
        total_tokens=sum(task.token_quota for task in scheduled),
        total_cost_cents=sum(task.cost_quota_cents for task in scheduled),
        total_time_seconds=sum(task.time_quota_seconds for task in scheduled),
        rollback_owner=blueprint.migrations.rollback.owner,
        rollback_verification=blueprint.migrations.rollback.verification,
        rollback_checkpoints=checkpoints,
    )


def synthesize_task_graph(
    blueprint: BlueprintReview, feasibility: ReviewOutput, sprint: SprintPlan
) -> TaskGraph:
    """Deterministically derive a cycle-free, quota-bounded execution DAG."""
    approved, assessment = _require_upstream(blueprint, feasibility)
    return _build_task_graph(approved, assessment, sprint)


class TaskGraphTool:
    """Authenticated, policy-checked, audit-logged W9.2 scheduling review."""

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
        blueprint_binding_digest: str | None,
        graph_digest: str | None,
        upstream_binding: str | None,
        action: str,
        status: str,
        task_count: int = 0,
        wave_count: int = 0,
    ) -> None:
        payload = json.dumps(
            {
                "actor_hash": hashlib.sha256(actor.actor_id.encode()).hexdigest(),
                "prd_digest": prd_digest,
                "feasibility_digest": feasibility_digest,
                "blueprint_digest": blueprint_digest,
                "blueprint_binding": blueprint_binding_digest,
                "graph_digest": graph_digest,
                "upstream_binding": upstream_binding,
                "action": action,
                "status": status,
                "task_count": task_count,
                "wave_count": wave_count,
            },
            sort_keys=True,
        )
        role = "reviewer" if actor.role in (Role.REVIEWER, Role.ADMIN) else "editor"
        self.ledger.append("w9.2-" + uuid4().hex, "W9_SCHEDULE", role, payload)

    def review(
        self,
        actor: Actor,
        blueprint: BlueprintReview,
        feasibility: ReviewOutput,
        sprint: SprintPlan,
        *,
        approve_digest: str | None = None,
    ) -> ToolResult:
        require_authenticated(actor)
        try:
            approved, assessment = _require_upstream(blueprint, feasibility)
        except ValueError as exc:
            code = str(exc) if str(exc) in _UPSTREAM_CODES else "blueprint_rejected"
            self._record(
                actor,
                prd_digest=None,
                feasibility_digest=None,
                blueprint_digest=None,
                blueprint_binding_digest=None,
                graph_digest=None,
                upstream_binding=None,
                action=Action.EDIT,
                status=code,
            )
            return ToolResult(ok=False, error=code)
        try:
            graph = _build_task_graph(approved, assessment, sprint)
        except (ValueError, ValidationError):
            self._record(
                actor,
                prd_digest=assessment.prd.digest(),
                feasibility_digest=assessment.digest(),
                blueprint_digest=approved.blueprint_digest,
                blueprint_binding_digest=approved.binding_digest,
                graph_digest=None,
                upstream_binding=None,
                action=Action.EDIT,
                status="graph_rejected",
            )
            return ToolResult(ok=False, error="graph_rejected")
        digest = graph.digest()
        approval = approve_digest is not None
        action = Action.APPROVE if approval else Action.EDIT
        decision = self.policy.evaluate(
            actor,
            action,
            RiskTier.T1,
            "w9.2-" + digest,
            spec_hash=digest,
            estimated_tokens=graph.total_tokens,
            estimated_cost=graph.total_cost_cents / 100,
        )
        status: Literal["denied", "owner_mismatch", "stale", "approved", "draft"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif assessment.prd.discovery.decision_owner != self.owner or (
            approval and actor.actor_id != self.owner
        ):
            status = "owner_mismatch"
        elif approval and approve_digest != digest:
            status = "stale"
        else:
            status = "approved" if approval else "draft"
        self._record(
            actor,
            prd_digest=graph.prd_digest,
            feasibility_digest=graph.feasibility_digest,
            blueprint_digest=graph.blueprint_digest,
            blueprint_binding_digest=graph.blueprint_binding,
            graph_digest=digest,
            upstream_binding=graph.upstream_binding,
            action=action,
            status=status,
            task_count=len(graph.tasks),
            wave_count=len(graph.waves),
        )
        if status == "denied" or status == "owner_mismatch" or status == "stale":
            return ToolResult(ok=False, error=status)
        output = TaskGraphReview(
            status=status,
            digest=digest,
            prd_digest=graph.prd_digest,
            feasibility_digest=graph.feasibility_digest,
            blueprint_digest=graph.blueprint_digest,
            blueprint_binding=graph.blueprint_binding,
            upstream_binding=graph.upstream_binding,
            graph=graph,
        )
        return ToolResult(ok=True, output=output.canonical())

    def approve(
        self,
        actor: Actor,
        blueprint: BlueprintReview,
        feasibility: ReviewOutput,
        sprint: SprintPlan,
        *,
        graph_digest: str,
    ) -> ToolResult:
        """Explicit approval entry point bound to the reviewed task graph digest."""
        return self.review(
            actor,
            blueprint,
            feasibility,
            sprint,
            approve_digest=graph_digest,
        )
