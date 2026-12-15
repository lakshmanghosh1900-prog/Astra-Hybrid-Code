"""W9.3 typed, file-scope-bounded execution/sandbox bridge compilation.

This module only *compiles* data plans. It never executes a command, launches
Docker, deploys, or charges budgets. The resulting plan is bound to the approved
W9.0-W9.3 chain and is explicitly marked as not execution-authorized; the
existing worker/sandbox policy gates remain the only execution authority.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Annotated, Literal, Self, cast

from pydantic import Field, StringConstraints, ValidationError, model_validator

from .architecture import BlueprintReview
from .audit_ledger import AuditLedger
from .auth import require_authenticated
from .discovery import Contract, Text
from .feasibility import ReviewOutput
from .policy import Action, Actor, PolicyEngine, Role
from .runtime import RiskTier
from .sandbox import SandboxLimits, SandboxRequest
from .sandbox_tools import SandboxToolCall
from .scheduler import TaskId
from .synthesis import (
    CodeBundle,
    CodeReview,
    Digest,
    require_approved_code,
    validate_artifact_path,
    verify_synthesis_plan_chain,
)
from .tools import ToolResult

ArtifactContent = Annotated[str, StringConstraints(min_length=1, max_length=1_000_000)]
_IMAGE_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._/@:-]*$"


class BridgeWrite(Contract):
    """One typed ``write_patch`` call that stays inside the task file scope."""

    path: Text
    content: ArtifactContent
    content_digest: Digest

    @model_validator(mode="after")
    def bound(self) -> Self:
        validate_artifact_path(self.path)
        if "\x00" in self.content:
            raise ValueError("artifact content must be NUL-free")
        expected = hashlib.sha256(self.content.encode()).hexdigest()
        if self.content_digest != expected:
            raise ValueError("artifact content digest mismatch")
        return self

    def tool_call(self) -> SandboxToolCall:
        from .tools import WritePatchInput

        payload = WritePatchInput(path=self.path, content=self.content).model_dump()
        return SandboxToolCall(tool="write_patch", arguments=payload)


class BridgeVerification(Contract):
    """One typed ``run_tests`` call compiled from the task verification gate."""

    tool: Literal["run_tests"] = "run_tests"
    argv: tuple[Text, ...] = Field(min_length=1, max_length=32)
    cwd: Text = "."
    timeout_seconds: float = Field(gt=0.0, le=600.0, strict=True)

    @model_validator(mode="after")
    def typed(self) -> Self:
        from .tools import RunCommandInput

        if self.argv[0] != "pytest" or any(
            part.startswith("-") and part != "-q" for part in self.argv[1:]
        ):
            raise ValueError("invalid verification command")
        RunCommandInput(argv=list(self.argv), cwd=self.cwd, timeout_seconds=self.timeout_seconds)
        return self

    def tool_call(self) -> SandboxToolCall:
        from .tools import RunCommandInput

        payload = RunCommandInput(
            argv=list(self.argv), cwd=self.cwd, timeout_seconds=self.timeout_seconds
        ).model_dump()
        return SandboxToolCall(tool=self.tool, arguments=payload)


class WorktreeBinding(Contract):
    """Bind a bridge task to the existing ``GitSafety`` task-worktree contract."""

    task_id: TaskId
    worktree_name: TaskId

    @model_validator(mode="after")
    def bound(self) -> Self:
        if self.worktree_name != self.task_id:
            raise ValueError("worktree task binding mismatch")
        return self


class BridgeTaskPlan(Contract):
    task_id: TaskId
    wave: int = Field(ge=1, le=999, strict=True)
    worktree: WorktreeBinding
    writes: tuple[BridgeWrite, ...] = Field(min_length=1, max_length=100)
    verification: BridgeVerification

    @model_validator(mode="after")
    def bound(self) -> Self:
        if self.worktree.task_id != self.task_id:
            raise ValueError("worktree task binding mismatch")
        return self

    def tool_calls(self) -> tuple[SandboxToolCall, ...]:
        return tuple(write.tool_call() for write in self.writes) + (self.verification.tool_call(),)


class SandboxBridgePlan(Contract):
    """A compiled, non-executing plan for the existing sandbox/tool contracts."""

    version: Literal["W9.3/1"] = "W9.3/1"
    image: Annotated[str, Field(min_length=1, max_length=256, pattern=_IMAGE_PATTERN)]
    code_review: CodeReview
    synthesis_digest: Digest
    upstream_binding: Digest
    prd_digest: Digest
    feasibility_digest: Digest
    blueprint_digest: Digest
    blueprint_binding: Digest
    graph_digest: Digest
    graph_upstream_binding: Digest
    execution_order: tuple[TaskId, ...] = Field(min_length=1, max_length=100)
    waves: tuple[tuple[TaskId, ...], ...] = Field(min_length=1, max_length=100)
    tasks: tuple[BridgeTaskPlan, ...] = Field(min_length=1, max_length=100)
    total_tokens: int = Field(gt=0, le=2**31 - 1, strict=True)
    total_cost_cents: int = Field(ge=0, le=10**12, strict=True)
    total_time_seconds: int = Field(gt=0, le=10**9, strict=True)
    limits: SandboxLimits = Field(default_factory=SandboxLimits)
    execution_authorized: Literal[False] = False

    @model_validator(mode="after")
    def bound(self) -> Self:
        approved = require_approved_code(self.code_review)
        bundle: CodeBundle = approved.bundle
        if (
            self.synthesis_digest != bundle.synthesis_digest
            or self.upstream_binding != bundle.upstream_binding
            or self.prd_digest != bundle.prd_digest
            or self.feasibility_digest != bundle.feasibility_digest
            or self.blueprint_digest != bundle.blueprint_digest
            or self.blueprint_binding != bundle.blueprint_binding
            or self.graph_digest != bundle.graph_digest
            or self.graph_upstream_binding != bundle.graph_upstream_binding
        ):
            raise ValueError("bridge upstream binding mismatch")
        if self.execution_order != bundle.execution_order or self.waves != bundle.waves:
            raise ValueError("bridge schedule mismatch")
        if (
            len(self.tasks) != len(bundle.tasks)
            or tuple(task.task_id for task in self.tasks) != self.execution_order
        ):
            raise ValueError("bridge task order mismatch")
        graph_index = {task.id: task for task in bundle.plan.graph.tasks}
        assignment_index = {
            assignment.task_id: assignment for assignment in bundle.plan.assignments
        }
        for bridge_task, code_task in zip(self.tasks, bundle.tasks, strict=True):
            spec = graph_index[bridge_task.task_id]
            assignment = assignment_index[bridge_task.task_id]
            if bridge_task.task_id != code_task.task_id or bridge_task.wave != code_task.wave:
                raise ValueError("bridge task wave mismatch")
            if (
                assignment.planner_id != code_task.planner_id
                or assignment.coder_id != code_task.coder_id
                or assignment.reviewer_id != code_task.reviewer_id
            ):
                raise ValueError("bridge role assignment mismatch")
            if len(bridge_task.writes) != len(code_task.files):
                raise ValueError("bridge write set mismatch")
            for write, file in zip(bridge_task.writes, code_task.files, strict=True):
                if (
                    write.path != file.path
                    or write.content != file.content
                    or write.content_digest != file.sha256()
                ):
                    raise ValueError("bridge write mismatch")
                validate_artifact_path(write.path)
                if not any(_scope_contains(write.path, scope) for scope in spec.file_scopes):
                    raise ValueError("file scope escape")
            expected_argv = ("pytest", "-q", spec.verification_gate)
            if bridge_task.verification.argv != expected_argv:
                raise ValueError("verification gate mismatch")
            if bridge_task.verification.timeout_seconds > spec.time_quota_seconds:
                raise ValueError("verification timeout exceeds task quota")
        if (
            self.total_tokens != bundle.total_tokens
            or self.total_cost_cents != bundle.total_cost_cents
            or self.total_time_seconds != bundle.total_time_seconds
        ):
            raise ValueError("bridge quota mismatch")
        return self

    def tool_calls(self, task_id: str) -> tuple[SandboxToolCall, ...]:
        task = next((item for item in self.tasks if item.task_id == task_id), None)
        if task is None:
            raise ValueError("unknown bridge task")
        return task.tool_calls()

    def sandbox_request(
        self,
        workspace: Path,
        task_id: str,
        call_index: int,
        *,
        workspace_volume: str | None = None,
        volume_subpath: str | None = None,
        git_metadata_subpath: str | None = None,
    ) -> SandboxRequest:
        """Compile a typed ``SandboxRequest`` without running anything."""
        calls = self.tool_calls(task_id)
        if call_index < 0 or call_index >= len(calls):
            raise ValueError("bridge call index out of range")
        task = next(item for item in self.tasks if item.task_id == task_id)
        return SandboxRequest(
            image=self.image,
            argv=["python", "-I", "-m", "astra_coder.sandbox_tools"],
            workspace=workspace,
            stdin=calls[call_index].model_dump_json(),
            workspace_volume=workspace_volume,
            volume_subpath=volume_subpath,
            git_metadata_subpath=git_metadata_subpath,
            read_only_workspace=False,
            timeout_seconds=min(float(task.verification.timeout_seconds), 3600.0),
            limits=self.limits,
        )


def _scope_contains(path: str, scope: str) -> bool:
    path_parts = validate_artifact_path(path)
    scope_parts = validate_artifact_path(scope)
    return len(path_parts) >= len(scope_parts) and path_parts[: len(scope_parts)] == scope_parts


def compile_sandbox_bridge(
    code_review: CodeReview,
    blueprint_review: BlueprintReview,
    feasibility_review: ReviewOutput,
    *,
    image: str = "astracoder-api:local",
) -> SandboxBridgePlan:
    """Compile a typed, file-scope-bounded bridge plan from approved artifacts."""
    approved = require_approved_code(code_review)
    plan, _, _ = verify_synthesis_plan_chain(
        approved.bundle.plan, blueprint_review, feasibility_review
    )
    bundle = approved.bundle
    bridge_tasks = []
    for task in bundle.tasks:
        spec = next(item for item in plan.graph.tasks if item.id == task.task_id)
        writes = tuple(
            BridgeWrite(path=file.path, content=file.content, content_digest=file.sha256())
            for file in task.files
        )
        verification = BridgeVerification(
            argv=("pytest", "-q", spec.verification_gate),
            cwd=".",
            timeout_seconds=float(min(spec.time_quota_seconds, 600)),
        )
        bridge_tasks.append(
            BridgeTaskPlan(
                task_id=task.task_id,
                wave=task.wave,
                worktree=WorktreeBinding(task_id=task.task_id, worktree_name=task.task_id),
                writes=writes,
                verification=verification,
            )
        )
    return SandboxBridgePlan(
        image=image,
        code_review=cast(CodeReview, approved.model_dump(by_alias=True)),
        synthesis_digest=bundle.synthesis_digest,
        upstream_binding=bundle.upstream_binding,
        prd_digest=bundle.prd_digest,
        feasibility_digest=bundle.feasibility_digest,
        blueprint_digest=bundle.blueprint_digest,
        blueprint_binding=bundle.blueprint_binding,
        graph_digest=bundle.graph_digest,
        graph_upstream_binding=bundle.graph_upstream_binding,
        execution_order=bundle.execution_order,
        waves=bundle.waves,
        tasks=tuple(bridge_tasks),
        total_tokens=bundle.total_tokens,
        total_cost_cents=bundle.total_cost_cents,
        total_time_seconds=bundle.total_time_seconds,
        limits=SandboxLimits(),
        execution_authorized=False,
    )


class SandboxBridgeTool:
    """Authenticated, policy-checked, audit-logged bridge compilation.

    Compilation is an ``EDIT``-class planning action. It never invokes
    ``DockerSandbox.run``, ``ToolMesh.run_command``, or any spending API.
    """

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
        code_digest: str | None = None,
        bridge_digest: str | None = None,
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
                "code_digest": code_digest,
                "bridge_digest": bridge_digest,
                "task_count": task_count,
                "file_count": file_count,
            },
            sort_keys=True,
        )
        role = "reviewer" if actor.role in (Role.REVIEWER, Role.ADMIN) else "editor"
        self.ledger.append("w9.3-bridge-" + uuid.uuid4().hex, "W9_BRIDGE", role, payload)

    def compile(
        self,
        actor: Actor,
        code_review: CodeReview,
        blueprint_review: BlueprintReview,
        feasibility_review: ReviewOutput,
        *,
        image: str = "astracoder-api:local",
    ) -> ToolResult:
        require_authenticated(actor)
        try:
            bridge = compile_sandbox_bridge(
                code_review, blueprint_review, feasibility_review, image=image
            )
        except (ValueError, ValidationError) as error:
            message = str(error)
            if "approved" in message or "binding" in message or "digest" in message:
                code = "bridge_rejected"
            elif "scope" in message:
                code = "scope_escape"
            else:
                code = "bridge_rejected"
            self._record(
                actor,
                kind="compile",
                action=Action.EDIT,
                status=code,
                code_digest=code_review.bundle_digest,
            )
            return ToolResult(ok=False, error=code)
        digest = bridge.digest()
        decision = self.policy.evaluate(
            actor,
            Action.EDIT,
            RiskTier.T1,
            "w9.3-bridge-" + digest,
            spec_hash=digest,
            estimated_tokens=bridge.total_tokens,
            estimated_cost=bridge.total_cost_cents / 100,
            touched_paths=tuple(write.path for task in bridge.tasks for write in task.writes),
        )
        status: Literal["denied", "owner_mismatch", "compiled"]
        if not decision.allowed or self.policy.kill_switch_enabled:
            status = "denied"
        elif bridge.code_review.bundle.plan.decision_owner != self.owner:
            status = "owner_mismatch"
        else:
            status = "compiled"
        self._record(
            actor,
            kind="compile",
            action=Action.EDIT,
            status=status,
            prd_digest=bridge.prd_digest,
            feasibility_digest=bridge.feasibility_digest,
            blueprint_digest=bridge.blueprint_digest,
            blueprint_binding_digest=bridge.blueprint_binding,
            graph_digest=bridge.graph_digest,
            graph_upstream_binding=bridge.graph_upstream_binding,
            upstream_binding=bridge.upstream_binding,
            synthesis_digest=bridge.synthesis_digest,
            code_digest=bridge.code_review.bundle_digest,
            bridge_digest=digest,
            task_count=len(bridge.tasks),
            file_count=sum(len(task.writes) for task in bridge.tasks),
        )
        if status != "compiled":
            return ToolResult(ok=False, error=status)
        return ToolResult(ok=True, output=bridge.canonical())
