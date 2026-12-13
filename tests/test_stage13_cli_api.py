"""Stage 13 end-to-end CLI, API, RBAC/REA, ledger, cost, and SSE proofs."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path
from unittest.mock import Mock
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from astra_coder import cli, worker_main
from astra_coder.api import create_app
from astra_coder.audit_bridge import LedgerTransitionBridge, ledger_key_path
from astra_coder.audit_ledger import AuditLedger, load_or_create_ledger_key
from astra_coder.audit_routing import capture
from astra_coder.config import Settings
from astra_coder.control_plane import (
    ControlPlaneError,
    Stage13ControlPlane,
    TaskPlan,
    build_stage13_control_plane,
)
from astra_coder.persistence import AuditLog, StateStore
from astra_coder.policy import PolicyConfig, PolicyEngine
from astra_coder.runtime import Task, TaskState
from astra_coder.service import TaskService
from astra_coder.worker import TaskWorker
from r04_clients import principal
from stage13_fixtures import build_stage13_fixture
from test_orchestrator import orchestrator


def _service(settings: Settings) -> TaskService:
    store = StateStore(settings.database_url)
    audit = AuditLog(store)
    policy = PolicyEngine(PolicyConfig(repo_root=settings.repo_root))
    return TaskService(store, policy, audit)


def _control(settings: Settings) -> Stage13ControlPlane:
    return Stage13ControlPlane(settings, _service(settings))


def _json_line(output: str) -> dict[str, object]:
    return json.loads(output.strip().splitlines()[-1])


def test_cli_task_create_status_audit_and_cost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, rea_root, repo_root = build_stage13_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    recovery = Mock()
    monkeypatch.setattr(StateStore, "recover_after_restart", recovery)
    runner = CliRunner()

    monkeypatch.setenv("ASTRA_AUTHORIZATION", "Bearer admin-token")
    created = runner.invoke(
        cli.app,
        [
            "task",
            "create",
            "--repo",
            str(repo_root),
            "--task",
            "implement the bounded change",
            "--rea-root",
            str(rea_root),
            "--json",
        ],
    )
    assert created.exit_code == 0, created.output
    created_view = _json_line(created.stdout)
    task_id = created_view["id"]
    assert created_view["state"] == "policy_checked"

    monkeypatch.setenv("ASTRA_AUTHORIZATION", "Bearer viewer-token")
    status = runner.invoke(
        cli.app,
        ["task", "status", str(task_id), "--rea-root", str(rea_root), "--json"],
    )
    assert status.exit_code == 0, status.output
    assert _json_line(status.stdout)["id"] == task_id

    monkeypatch.setenv("ASTRA_AUTHORIZATION", "Bearer reviewer-token")
    audited = runner.invoke(cli.app, ["audit", "verify", "--rea-root", str(rea_root), "--json"])
    assert audited.exit_code == 0, audited.output
    audit_view = _json_line(audited.stdout)
    assert audit_view["verified"] is True
    assert int(str(audit_view["ledger_events"])) >= 1

    costs = runner.invoke(cli.app, ["cost", "report", "--rea-root", str(rea_root), "--json"])
    assert costs.exit_code == 0, costs.output
    assert int(str(_json_line(costs.stdout)["records"])) == 0
    recovery.assert_not_called()


def test_stage13_cli_preserves_existing_task_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, _, repo_root = build_stage13_fixture(tmp_path, monkeypatch)
    store = StateStore(settings.database_url)
    task = Task(prompt="active edit", repo_path=str(repo_root), state=TaskState.EDITING)
    store.save_task(task)
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    monkeypatch.setenv("ASTRA_AUTHORIZATION", "Bearer viewer-token")

    result = CliRunner().invoke(cli.app, ["task", "status", str(task.id), "--json"])

    assert result.exit_code == 0, result.output
    assert _json_line(result.stdout)["state"] == TaskState.EDITING.value
    assert store.get_task(task.id) == task
    assert AuditLog(store).events(str(task.id)) == ()


def test_stage13_startup_recovery_requires_opt_in(tmp_path: Path) -> None:
    settings = Settings(database_url=f"sqlite:///{tmp_path / 'state.db'}")
    store = StateStore(settings.database_url)
    task = Task(prompt="interrupted edit", repo_path=str(tmp_path), state=TaskState.EDITING)
    store.save_task(task)

    build_stage13_control_plane(settings)
    assert store.get_task(task.id) == task
    build_stage13_control_plane(settings, recover_on_start=True)
    recovered = store.get_task(task.id)
    assert recovered is not None and recovered.state is TaskState.FAILED
    assert [event.action for event in AuditLog(store).events(str(task.id))] == ["restart_recovery"]


def test_worker_completion_writes_signed_ledger_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, rea_root, repo_root = build_stage13_fixture(tmp_path, monkeypatch)
    control = _control(settings)
    admin = principal(actor_id="admin", role="admin")
    task = control.create_task(
        admin, TaskPlan(prompt="worker proof", repo_path=str(repo_root)), rea_root
    )
    service = control.service
    service.request_execution(
        admin, task.id, binding=service.binding(admin, task.id, "request_execution")
    )
    assert control.bridge.verify() == 3

    store = worker_main.build_worker_store(settings)
    worker = TaskWorker(
        lambda _: orchestrator(), lambda _: repo_root, store=store, audit=AuditLog(store)
    )
    result = worker.run_next(lambda _: "worker proof")

    assert result is not None and result.task.state is TaskState.SUCCEEDED
    assert control.bridge.verify() == 4
    events = [
        record["payload"] for record in control.bridge.records() if record["event_type"] == "TASK"
    ]
    assert events == [
        [str(task.id), state] for state in ("Pending", "Approved", "Running", "Completed")
    ]


def test_cli_rejects_unauthenticated_and_plan_extra_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, rea_root, repo_root = build_stage13_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    runner = CliRunner()
    monkeypatch.delenv("ASTRA_AUTHORIZATION", raising=False)
    denied = runner.invoke(
        cli.app,
        ["task", "create", "--repo", str(repo_root), "--task", "x", "--rea-root", str(rea_root)],
    )
    assert denied.exit_code != 0

    bad_plan = tmp_path / "bad-plan.json"
    bad_plan.write_text(
        json.dumps({"prompt": "x", "repo_path": str(repo_root), "shell": "rm -rf /"}),
        encoding="utf-8",
    )
    monkeypatch.setenv("ASTRA_AUTHORIZATION", "Bearer admin-token")
    rejected = runner.invoke(
        cli.app, ["task", "create", "--plan", str(bad_plan), "--rea-root", str(rea_root)]
    )
    assert rejected.exit_code != 0


def test_cli_help_renders_root_and_nested_groups() -> None:
    runner = CliRunner()
    for args in (
        ["--help"],
        ["task", "--help"],
        ["task", "create", "--help"],
        ["audit", "--help"],
        ["cost", "--help"],
    ):
        result = runner.invoke(cli.app, args)
        assert result.exit_code == 0, result.output
        assert "Usage:" in result.output


def test_api_v1_create_status_sse_audit_and_cost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, rea_root, repo_root = build_stage13_fixture(tmp_path, monkeypatch)
    service = _service(settings)
    control = Stage13ControlPlane(settings, service)
    client = TestClient(create_app(service=service, settings=settings, control_plane=control))
    admin = {"Authorization": "Bearer admin-token"}
    viewer = {"Authorization": "Bearer viewer-token"}
    reviewer = {"Authorization": "Bearer reviewer-token"}

    created = client.post(
        "/api/v1/tasks",
        json={"prompt": "bounded API task", "repo_path": str(repo_root)},
        headers=admin,
    )
    assert created.status_code == 201, created.text
    payload = created.json()
    task_id = payload["id"]
    assert payload["state"] == "policy_checked"
    assert "prompt" in payload

    status = client.get(f"/api/v1/tasks/{task_id}", headers=viewer)
    assert status.status_code == 200, status.text
    assert status.json()["id"] == task_id

    admin_actor = principal(actor_id="admin", role="admin")
    service.cancel(
        admin_actor,
        UUID(str(task_id)),
        binding=service.binding(admin_actor, UUID(str(task_id)), "cancel"),
    )

    streamed = client.get(f"/api/v1/tasks/{task_id}/events", headers=viewer)
    assert streamed.status_code == 200, streamed.text
    assert "text/event-stream" in streamed.headers["content-type"]
    assert "event: task_created" in streamed.text
    assert "event: task_failed" in streamed.text

    audited = client.get("/api/v1/audit/verify", headers=reviewer)
    assert audited.status_code == 200, audited.text
    assert audited.json()["verified"] is True

    costs = client.get("/api/v1/cost/report", headers=reviewer)
    assert costs.status_code == 200, costs.text
    assert costs.json()["records"] == 0


def test_api_v1_rbac_and_rea_denials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, rea_root, repo_root = build_stage13_fixture(tmp_path, monkeypatch)
    service = _service(settings)
    control = Stage13ControlPlane(settings, service)
    client = TestClient(create_app(service=service, settings=settings, control_plane=control))
    body = {"prompt": "bounded request", "repo_path": str(repo_root)}

    viewer = client.post(
        "/api/v1/tasks", json=body, headers={"Authorization": "Bearer viewer-token"}
    )
    assert viewer.status_code == 403

    operator_missing_approval = client.post(
        "/api/v1/tasks",
        json=body,
        headers={"Authorization": "Bearer operator-token"},
    )
    assert operator_missing_approval.status_code == 403

    operator_approved = client.post(
        "/api/v1/tasks",
        json={**body, "approver_id": "ops-1"},
        headers={"Authorization": "Bearer operator-token"},
    )
    assert operator_approved.status_code == 201, operator_approved.text

    missing = client.get(
        "/api/v1/tasks/00000000-0000-0000-0000-000000000000",
        headers={"Authorization": "Bearer viewer-token"},
    )
    assert missing.status_code == 404


def test_stream_replays_events_and_records_disconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, rea_root, repo_root = build_stage13_fixture(tmp_path, monkeypatch)
    control = _control(settings)
    admin = principal(actor_id="admin", role="admin")
    viewer = principal(actor_id="viewer", role="viewer")
    task = control.create_task(
        admin, TaskPlan(prompt="stream proof", repo_path=str(repo_root)), rea_root
    )

    async def scenario() -> tuple[list[str], int]:
        disconnects = [False, True]
        cancellations = [0]

        async def is_disconnected() -> bool:
            return disconnects.pop(0) if disconnects else True

        def on_disconnect() -> None:
            cancellations[0] += 1

        frames: list[str] = []
        stream = control.stream(
            viewer,
            task.id,
            is_disconnected,
            on_disconnect,
            poll_interval=0.0,
            max_seconds=5.0,
        )
        while len(frames) < 20:
            try:
                frames.append(await anext(stream))
            except StopAsyncIteration:
                break
        return frames, cancellations[0]

    frames, cancellations = asyncio.run(scenario())
    assert len(frames) >= 1
    assert "event: task_created" in frames[0]
    assert cancellations == 1


def test_cost_report_aggregates_signed_cost_events_without_signatures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, rea_root, _ = build_stage13_fixture(tmp_path, monkeypatch)
    control = _control(settings)
    assert settings.audit_ledger_path is not None
    ledger = AuditLedger(
        settings.audit_ledger_path,
        load_or_create_ledger_key(ledger_key_path(settings.audit_ledger_path)),
        "sovereign",
    )
    try:
        ledger.append(
            "cost:local:1",
            "COST",
            "sovereign",
            json.dumps(
                {
                    "model": "qwen2.5-coder",
                    "prompt_tokens": 10,
                    "completion_tokens": 5,
                    "estimated_cost": "0.0010",
                    "signature": "must-not-leak",
                }
            ),
        )
        ledger.append(
            "cost:local:2",
            "COST_LIMIT_HIT",
            "sovereign",
            json.dumps(
                {
                    "model": "qwen2.5-coder",
                    "prompt_tokens": 4,
                    "completion_tokens": 6,
                    "estimated_cost": "0.0005",
                }
            ),
        )
    finally:
        ledger.close()

    reviewer = principal(actor_id="reviewer", role="reviewer")
    report = control.cost_report(reviewer, rea_root)
    assert report.records == 2
    assert report.prompt_tokens == 14
    assert report.completion_tokens == 11
    assert report.total_tokens == 25
    assert report.estimated_cost == "0.0015"
    assert report.models[0].model == "qwen2.5-coder"
    assert "signature" not in report.model_dump_json()
    assert "must-not-leak" not in report.model_dump_json()


def test_cost_report_reads_stage11_capture_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, rea_root, _ = build_stage13_fixture(tmp_path, monkeypatch)
    assert settings.cost_audit_path is not None
    capture(
        settings.cost_audit_path,
        {
            "id": "cost-event-1",
            "event_type": "STAGE11_COST",
            "decision": "APPROVED",
            "idempotency_key": "cost-event-1",
            "evidence_reference": json.dumps(
                {
                    "model": "local-free",
                    "prompt_tokens": 7,
                    "completion_tokens": 3,
                    "estimated_cost": "0.0002",
                    "signature": "must-not-leak",
                },
                sort_keys=True,
            ),
        },
    )

    reviewer = principal(actor_id="reviewer", role="reviewer")
    report = _control(settings).cost_report(reviewer, rea_root)
    assert report.records == 1
    assert report.total_tokens == 10
    assert report.estimated_cost == "0.0002"
    assert "must-not-leak" not in report.model_dump_json()


def test_audit_verify_detects_ledger_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, rea_root, repo_root = build_stage13_fixture(tmp_path, monkeypatch)
    control = _control(settings)
    admin = principal(actor_id="admin", role="admin")
    control.create_task(admin, TaskPlan(prompt="audit proof", repo_path=str(repo_root)), rea_root)
    assert settings.audit_ledger_path is not None

    connection = sqlite3.connect(settings.audit_ledger_path)
    try:
        connection.execute("DROP TRIGGER IF EXISTS events_update")
        connection.execute(
            "UPDATE events SET payload=? WHERE id=(SELECT MAX(id) FROM events)",
            ('["tampered","Completed"]',),
        )
        connection.commit()
    finally:
        connection.close()

    reviewer = principal(actor_id="reviewer", role="reviewer")
    with pytest.raises(ControlPlaneError):
        control.verify_audit(reviewer, rea_root)


def test_transition_bridge_is_idempotent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, _, _ = build_stage13_fixture(tmp_path, monkeypatch)
    assert settings.audit_ledger_path is not None
    bridge = LedgerTransitionBridge(settings.audit_ledger_path)
    bridge.record("task-1", "Running")
    bridge.record("task-1", "Running")
    records = bridge.records()
    states = [record["payload"][1] for record in records if record["event_type"] == "TASK"]
    assert states == ["Pending", "Approved", "Running"]
