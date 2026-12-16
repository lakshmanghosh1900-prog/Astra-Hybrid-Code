"""Authenticated Stage 13 v1 API surfaces."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from .. import __version__
from ..agents import Plan
from ..config import Settings
from ..control_plane import (
    AuditEventSummary,
    AuditReport,
    ControlPlaneError,
    ControlPlaneNotFound,
    CostReport,
    Stage13ControlPlane,
    TaskPlan,
    TaskView,
)
from ..git_safety import GitSafety, GitSafetyError
from ..mobile_generation import BackendContract
from ..policy import Actor
from ..runtime import RiskTier


class DashboardAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(default="", max_length=2000)
    approver_id: str | None = Field(default=None, max_length=256)


class CreateTaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1, max_length=100_000)
    repo_path: str = Field(min_length=1, max_length=4_096)
    risk: RiskTier = RiskTier.T1
    plan: Plan | None = None
    approver_id: str | None = Field(default=None, max_length=256)


def _http_error(exc: ControlPlaneError) -> HTTPException:
    if isinstance(exc, ControlPlaneNotFound):
        status = 404
    else:
        message = str(exc).lower()
        status = 401 if "authentication" in message or "unauthorized" in message else 403
    return HTTPException(status_code=status, detail=str(exc))


def add_v1_routes(
    api: FastAPI,
    get_control_plane: Callable[[], Stage13ControlPlane],
    actor_from_authorization: Callable[[str | None], Actor],
    settings: Settings,
) -> None:
    backend_contract = BackendContract.seal(
        api_version="v1",
        auth_scheme="bearer+jwt",
        rbac_model="role-capability",
        tenant_model="authenticated-actor-tenant",
    )

    @api.get("/api/v1/session")
    def dashboard_session(authorization: str | None = Header(default=None)) -> dict[str, str]:
        actor = actor_from_authorization(authorization)
        return {
            "actor_id": actor.actor_id,
            "identity_id": actor.actor_id,
            "tenant_id": actor.tenant_id,
            "role": actor.role,
            "api_version": backend_contract.api_version,
            "auth_scheme": backend_contract.auth_scheme,
            "rbac_model": backend_contract.rbac_model,
            "tenant_model": backend_contract.tenant_model,
            "contract_digest": backend_contract.contract_digest,
        }

    @api.get("/api/v1/health")
    def v1_health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @api.post("/api/v1/tasks", response_model=TaskView, status_code=201)
    def create_task(
        request: CreateTaskRequest,
        authorization: str | None = Header(default=None),
    ) -> TaskView:
        actor = actor_from_authorization(authorization)
        control = get_control_plane()
        plan = TaskPlan(
            prompt=request.prompt,
            repo_path=request.repo_path,
            risk=request.risk,
            plan=request.plan,
            approver_id=request.approver_id,
        )
        try:
            task = control.create_task(actor, plan, settings.repo_root)
        except ControlPlaneError as exc:
            raise _http_error(exc) from exc
        return TaskView.from_task(task, settings.default_model)

    @api.get("/api/v1/tasks", response_model=list[TaskView])
    def list_tasks(authorization: str | None = Header(default=None)) -> list[TaskView]:
        actor = actor_from_authorization(authorization)
        try:
            tasks = get_control_plane().list_tasks(actor, settings.repo_root)
        except ControlPlaneError as exc:
            raise _http_error(exc) from exc
        return [get_control_plane().task_view(task, settings.default_model) for task in tasks]

    @api.get("/api/v1/tasks/{task_id}", response_model=TaskView)
    def task_status(task_id: UUID, authorization: str | None = Header(default=None)) -> TaskView:
        actor = actor_from_authorization(authorization)
        try:
            plane = get_control_plane()
            task = plane.get_task(actor, task_id, settings.repo_root)
        except ControlPlaneError as exc:
            raise _http_error(exc) from exc
        return plane.task_view(task, settings.default_model)

    @api.post("/api/v1/tasks/{task_id}/{operation}")
    def dashboard_action(
        task_id: UUID,
        operation: Literal["approve", "deny", "cancel"],
        request: DashboardAction,
        authorization: str | None = Header(default=None),
    ) -> TaskView:
        actor = actor_from_authorization(authorization)
        try:
            task = get_control_plane().dashboard_action(
                actor, task_id, operation, request.reason, request.approver_id
            )
        except ControlPlaneError as exc:
            raise _http_error(exc) from exc
        return TaskView.from_task(task, settings.default_model)

    @api.get("/api/v1/tasks/{task_id}/diff")
    def task_diff(
        task_id: UUID, authorization: str | None = Header(default=None)
    ) -> dict[str, str]:
        actor = actor_from_authorization(authorization)
        control = get_control_plane()
        try:
            task = control.get_task(actor, task_id)
            scope = control.service.store.get_scope(task_id)
            if scope is None:
                raise HTTPException(404, "No recorded task scope")
            diff = GitSafety(task.repo_path).task_diff(str(task_id), scope.base_revision)
        except ControlPlaneError as exc:
            raise _http_error(exc) from exc
        except (GitSafetyError, OSError, RuntimeError) as exc:
            raise HTTPException(404, "Task worktree unavailable") from exc
        return {"task_id": str(task_id), "diff": diff}

    @api.get("/api/v1/tasks/{task_id}/result")
    def task_result(
        task_id: UUID, authorization: str | None = Header(default=None)
    ) -> dict[str, object]:
        actor = actor_from_authorization(authorization)
        control = get_control_plane()
        try:
            task = control.get_task(actor, task_id)
        except ControlPlaneError as exc:
            raise _http_error(exc) from exc
        store = control.service.store
        execution = store.get_execution_request(task_id)
        result = store.get_execution_result(task_id) or {}
        plan = next(
            (
                event.metadata
                for event in control.service.audit.events(str(task_id))
                if event.action == "plan_generated"
            ),
            None,
        )
        generated = result.get("plan")
        if isinstance(generated, dict):
            plan = {
                "goal": generated.get("goal"),
                "tools": [
                    step.get("tool")
                    for step in generated.get("steps", [])
                    if isinstance(step, dict)
                ],
            }
        return {
            "plan": plan,
            "state": task.state,
            "steps": task.steps,
            "repairs": task.repairs,
            "execution": execution.status if execution else "Not queued",
            "result_recorded": bool(result),
        }

    @api.get("/api/v1/tasks/{task_id}/events")
    async def task_events(
        task_id: UUID,
        request: Request,
        after: int = Query(default=0, ge=0),
        last_event_id: int | None = Header(default=None, alias="Last-Event-ID", ge=0),
        authorization: str | None = Header(default=None),
    ) -> StreamingResponse:
        actor = actor_from_authorization(authorization)
        control = get_control_plane()
        try:
            control.guard_stream(actor, task_id, settings.repo_root)
        except ControlPlaneError as exc:
            raise _http_error(exc) from exc

        async def disconnected() -> bool:
            return await request.is_disconnected()

        def on_disconnect() -> None:
            control.record_stream_disconnect(actor, task_id)

        async def stream() -> AsyncIterator[str]:
            async for frame in control.stream(
                actor,
                task_id,
                disconnected,
                on_disconnect,
                after=max(after, last_event_id or 0),
            ):
                yield frame

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @api.get("/api/v1/audit/events", response_model=list[AuditEventSummary])
    def audit_events(authorization: str | None = Header(default=None)) -> list[AuditEventSummary]:
        actor = actor_from_authorization(authorization)
        try:
            return get_control_plane().audit_event_summaries(actor, settings.repo_root)
        except ControlPlaneError as exc:
            raise _http_error(exc) from exc

    @api.get("/api/v1/audit/verify", response_model=AuditReport)
    def audit_verify(authorization: str | None = Header(default=None)) -> AuditReport:
        actor = actor_from_authorization(authorization)
        try:
            return get_control_plane().verify_audit(actor, settings.repo_root)
        except ControlPlaneError as exc:
            raise _http_error(exc) from exc

    @api.get("/api/v1/cost/report", response_model=CostReport)
    def cost_report(authorization: str | None = Header(default=None)) -> CostReport:
        actor = actor_from_authorization(authorization)
        try:
            return get_control_plane().cost_report(actor, settings.repo_root)
        except ControlPlaneError as exc:
            raise _http_error(exc) from exc
