"""Typer CLI for task intake and control."""

from __future__ import annotations

import inspect
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import cast
from uuid import UUID

import click
import typer

from . import __version__
from .auth import AuthenticationError, authenticated, load_principal_resolver
from .config import load_settings
from .control_plane import (
    AuditReport,
    ControlPlaneError,
    CostReport,
    Stage13ControlPlane,
    TaskPlan,
    TaskView,
    build_stage13_control_plane,
    load_task_plan,
)
from .persistence import AuditLog, StateStore
from .policy import Actor
from .rea.enforcement import require_stage05b_execution
from .runtime import RiskTier, Task
from .service import ServiceError, SubmitRequest, TaskService


def _patch_click_metavar() -> None:
    """Keep pinned Typer 0.15.1 compatible with Click 8.2+ help rendering."""
    original = click.Parameter.make_metavar
    if "ctx" not in inspect.signature(original).parameters:
        return

    def make_metavar(self: click.Parameter, ctx: click.Context | None = None) -> str:
        render = cast(Callable[[click.Parameter, click.Context], str], original)
        return render(self, ctx or click.Context(click.Command("astra")))

    click.Parameter.make_metavar = make_metavar  # type: ignore[method-assign]


_patch_click_metavar()

app = typer.Typer(help="Evidence-first autonomous coding agent.")
task_app = typer.Typer(help="Stage 13 task intake and status commands.")
audit_app = typer.Typer(help="Stage 13 signed audit verification commands.")
cost_app = typer.Typer(help="Stage 13 cost evidence commands.")
app.add_typer(task_app, name="task")
app.add_typer(audit_app, name="audit")
app.add_typer(cost_app, name="cost")


def service() -> TaskService:
    return stage13_control_plane().service


def stage13_control_plane() -> Stage13ControlPlane:
    """Build the Stage 13 façade; tests replace this factory deterministically."""
    return build_stage13_control_plane(load_settings())


def _control_error(exc: ControlPlaneError) -> typer.BadParameter:
    return typer.BadParameter(str(exc))


def actor(role: str | None = None) -> Actor:
    """Resolve the same configured authority as the API; never accept role claims."""
    if role is not None:
        raise typer.BadParameter("caller-selected roles are prohibited")
    try:
        return authenticated(
            load_principal_resolver(load_settings()), os.environ.get("ASTRA_AUTHORIZATION")
        )
    except AuthenticationError as exc:
        raise typer.BadParameter(str(exc)) from exc


def output(value: Task, as_json: bool) -> None:
    if as_json:
        typer.echo(value.model_dump_json())
    else:
        typer.echo(f"{value.id} {value.state.value} risk={value.risk.value}")


def output_view(value: TaskView, as_json: bool) -> None:
    if as_json:
        typer.echo(value.model_dump_json())
    else:
        typer.echo(
            f"{value.id} {value.state} risk={value.risk} "
            f"verification={value.verification_status} provenance={value.provenance_sha256 or '-'}"
        )


@app.command()
def recover(confirm_stopped: bool = typer.Option(False, "--confirm-stopped")) -> None:
    """Fail interrupted standalone runs after their executor has stopped.

    Never run alongside a live standalone executor. Worker recovery remains
    owned by the dedicated worker startup lifecycle.
    """
    principal = actor()
    if principal.role not in {"operator", "admin"}:
        raise typer.BadParameter("recovery requires an operator or admin")
    if not confirm_stopped:
        raise typer.BadParameter("confirm standalone executors are stopped with --confirm-stopped")
    settings = load_settings()
    store = StateStore(settings.database_url)
    recovered = store.recover_after_restart(
        AuditLog(store), actor=principal.actor_id, confirm_stopped=True
    )
    typer.echo(f"Recovered {len(recovered)} interrupted standalone task(s)")


@app.command()
def doctor() -> None:
    """Print safe local configuration diagnostics."""
    settings = load_settings()
    typer.echo(f"astra {__version__}")
    typer.echo(f"bind={settings.bind_host}:{settings.bind_port}")
    typer.echo(f"database={settings.database_url}")
    typer.echo(f"default_model={settings.default_model}")
    typer.echo(f"remote_provider={'configured' if settings.openai_api_key else 'not configured'}")


@app.command()
def submit(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),  # noqa: B008
    task: str = typer.Option(..., "--task"),
    risk: RiskTier = typer.Option(RiskTier.T1, "--risk"),  # noqa: B008
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Submit a bounded task to the local control plane."""
    try:
        result = service().submit(
            actor(), SubmitRequest(prompt=task, repo_path=str(repo), risk=risk)
        )
    except ServiceError as exc:
        raise typer.BadParameter(str(exc)) from exc
    output(result, as_json)


@app.command()
def status(task_id: UUID, as_json: bool = typer.Option(False, "--json")) -> None:
    """Show durable task state."""
    try:
        output(service().get(actor(), task_id), as_json)
    except ServiceError as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command(name="diff")
def show_diff(task_id: UUID) -> None:
    """Show task diff/status evidence."""
    try:
        typer.echo(service().diff(actor(), task_id))
    except ServiceError as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command()
def approve(task_id: UUID) -> None:
    """Approve an approval-gated task."""
    try:
        current = service()
        principal = actor()
        output(
            current.approve(
                principal, task_id, binding=current.binding(principal, task_id, "approve")
            ),
            False,
        )
    except ServiceError as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command()
def execute(task_id: UUID) -> None:
    """Authorize and queue a task for the dedicated worker."""
    try:
        current = service()
        principal = actor()
        output(
            current.request_execution(
                principal, task_id, binding=current.binding(principal, task_id, "request_execution")
            ),
            False,
        )
    except ServiceError as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command()
def deny(task_id: UUID, reason: str = typer.Option(..., "--reason")) -> None:
    """Deny an approval-gated task."""
    try:
        current = service()
        principal = actor()
        output(
            current.deny(
                principal, task_id, reason, binding=current.binding(principal, task_id, "deny")
            ),
            False,
        )
    except ServiceError as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command()
def cancel(task_id: UUID) -> None:
    """Cancel a task without touching repository files."""
    try:
        current = service()
        principal = actor()
        output(
            current.cancel(
                principal, task_id, binding=current.binding(principal, task_id, "cancel")
            ),
            False,
        )
    except ServiceError as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command(name="rea-gate")
def rea_gate(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),  # noqa: B008
    actor_id: str = typer.Option(..., "--actor-id"),
    role: str = typer.Option(..., "--role"),
    approver_id: str | None = typer.Option(None, "--approver-id"),
    action: str = typer.Option("RUN_REA_EXECUTION", "--action"),
    audit_log: Path | None = typer.Option(None, "--audit-log"),  # noqa: B008
) -> None:
    """Evaluate the Stage 05b REA gate and record a fail-closed audit event."""
    result = require_stage05b_execution(
        repo_root=repo,
        actor_id=actor_id,
        role=role,
        action=action,
        approver_id=approver_id,
        audit_log_path=audit_log,
    )
    typer.echo(
        json.dumps(
            {
                "allowed": result.allowed,
                "stage": result.stage,
                "checks": result.checks,
                "blocking_reasons": result.blocking_reasons,
                "evaluated_at_utc": result.evaluated_at_utc,
            },
            sort_keys=True,
        )
    )
    if not result.allowed:
        raise typer.Exit(code=1)


@task_app.command("create")
def task_create(
    repo: Path | None = typer.Option(None, "--repo", exists=True, file_okay=False),  # noqa: B008
    prompt: str | None = typer.Option(None, "--task"),
    plan_file: Path | None = typer.Option(None, "--plan", exists=True, dir_okay=False),  # noqa: B008
    risk: RiskTier = typer.Option(RiskTier.T1, "--risk"),  # noqa: B008
    rea_root: Path | None = typer.Option(None, "--rea-root"),  # noqa: B008
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Create a task through authenticated RBAC and the R1/R2/R3 REA gate."""
    if plan_file is not None:
        try:
            plan = load_task_plan(plan_file)
        except ValueError as exc:
            raise typer.BadParameter(str(exc)) from exc
    else:
        if repo is None or prompt is None:
            raise typer.BadParameter("--repo and --task are required without --plan")
        plan = TaskPlan(prompt=prompt, repo_path=str(repo), risk=risk)
    try:
        created = stage13_control_plane().create_task(actor(), plan, rea_root)
    except ControlPlaneError as exc:
        raise _control_error(exc) from exc
    output_view(TaskView.from_task(created), as_json)


@task_app.command("status")
def task_status(
    task_id: UUID,
    rea_root: Path | None = typer.Option(None, "--rea-root"),  # noqa: B008
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Read a task only after authentication, RBAC, and REA inspection approval."""
    try:
        plane = stage13_control_plane()
        current = plane.get_task(actor(), task_id, rea_root)
    except ControlPlaneError as exc:
        raise _control_error(exc) from exc
    output_view(plane.task_view(current), as_json)


@audit_app.command("verify")
def audit_verify(
    rea_root: Path | None = typer.Option(None, "--rea-root"),  # noqa: B008
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Verify both the hash-chained audit log and the signed Ed25519 ledger."""
    try:
        report: AuditReport = stage13_control_plane().verify_audit(actor(), rea_root)
    except ControlPlaneError as exc:
        raise _control_error(exc) from exc
    if as_json:
        typer.echo(report.model_dump_json())
    else:
        typer.echo(
            f"verified={report.verified} ledger_events={report.ledger_events} "
            f"audit_events={report.audit_events}"
        )


@cost_app.command("report")
def cost_report(
    rea_root: Path | None = typer.Option(None, "--rea-root"),  # noqa: B008
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Aggregate signed COST events without exposing signatures or API keys."""
    try:
        report: CostReport = stage13_control_plane().cost_report(actor(), rea_root)
    except ControlPlaneError as exc:
        raise _control_error(exc) from exc
    if as_json:
        typer.echo(report.model_dump_json())
    else:
        typer.echo(
            f"records={report.records} prompt_tokens={report.prompt_tokens} "
            f"completion_tokens={report.completion_tokens} "
            f"total_tokens={report.total_tokens} estimated_cost={report.estimated_cost}"
        )


if __name__ == "__main__":
    app()
