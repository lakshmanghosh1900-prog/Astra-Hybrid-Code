"""Authenticated Stage 13 v1 API surfaces."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from uuid import UUID

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from .. import __version__
from ..agents import Plan
from ..config import Settings
from ..control_plane import (
    AuditReport,
    ControlPlaneError,
    ControlPlaneNotFound,
    CostReport,
    Stage13ControlPlane,
    TaskPlan,
    TaskView,
)
from ..policy import Actor
from ..runtime import RiskTier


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
        return TaskView.from_task(task)

    @api.get("/api/v1/tasks/{task_id}", response_model=TaskView)
    def task_status(task_id: UUID, authorization: str | None = Header(default=None)) -> TaskView:
        actor = actor_from_authorization(authorization)
        try:
            task = get_control_plane().get_task(actor, task_id, settings.repo_root)
        except ControlPlaneError as exc:
            raise _http_error(exc) from exc
        return TaskView.from_task(task)

    @api.get("/api/v1/tasks/{task_id}/events")
    async def task_events(
        task_id: UUID,
        request: Request,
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
            async for frame in control.stream(actor, task_id, disconnected, on_disconnect):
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
