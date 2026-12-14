"""R-02: ordinary CLI construction must never perform restart recovery."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from astra_coder import cli
from astra_coder.apply_journal import ApplyCoordinator
from astra_coder.config import load_settings
from astra_coder.persistence import ApplyJournalRecord, AuditLog, PersistenceError, StateStore
from astra_coder.runtime import Task, TaskState
from astra_coder.tools import WritePatchInput


@pytest.mark.parametrize(
    "scenario", ["crash", "timeout", "corrupt", "unauthorized", "kill", "drift"]
)
def test_interrupted_apply(
    durable_store: StateStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    task = Task(prompt="edit", repo_path=str(tmp_path), state=TaskState.CONTEXT_BUILT)
    durable_store.save_task(task)
    first, second = tmp_path / "first", tmp_path / "second"
    first.write_text("old")
    control = StateStore(f"sqlite:///{tmp_path / 'state.db'}")

    def interrupt(phase: str) -> None:
        if phase != "replaced":
            return
        assert first.read_text() == "new" and not second.exists()
        if scenario == "kill":
            control.set_kill_switch(True)
            return
        if scenario == "timeout":
            raise TimeoutError
        raise SystemExit(91)

    error = {"kill": PersistenceError, "timeout": TimeoutError}.get(scenario, SystemExit)
    with pytest.raises(error):
        ApplyCoordinator(durable_store, "standalone", interrupt).apply(
            task,
            tmp_path,
            [WritePatchInput(path=name, content="new") for name in ("first", "second")],
            expected_generation=0,
        )
    if scenario == "corrupt":
        with control.sessions.begin() as session:
            journal = session.get(ApplyJournalRecord, str(task.id))
            assert journal is not None
            journal.entries = journal.entries[:1]
    if scenario == "drift":
        second.write_text("operator change")
    if scenario == "unauthorized":
        monkeypatch.setenv("ASTRA_AUTHORIZATION", "Bearer developer")
    if scenario in {"corrupt", "unauthorized", "drift"}:
        result = CliRunner().invoke(cli.app, ["recover", "--confirm-stopped"])
        assert result.exit_code != 0
        assert first.read_text() == "new"
        assert control.get_task(task.id).state is TaskState.EDITING
        with control.sessions() as session:
            assert session.get(ApplyJournalRecord, str(task.id)) is not None
        return
    if scenario == "crash":
        assert CliRunner().invoke(cli.app, ["recover", "--confirm-stopped"]).exit_code == 0
    assert first.read_text() == "old" and not second.exists()
    assert not list(tmp_path.glob(".astra-*.tmp"))
    assert control.get_task(task.id).state is TaskState.CONTEXT_BUILT
    assert control.get_kill_switch() is (scenario == "kill")
    assert [event.action for event in AuditLog(control).events(str(task.id))] == ["apply_rollback"]


@pytest.fixture()
def durable_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> StateStore:
    settings = load_settings(
        {
            "ASTRA_DATABASE_URL": f"sqlite:///{tmp_path / 'state.db'}",
            "ASTRA_AUTH_MODE": "tokens",
            "ASTRA_AUTH_TOKENS": json.dumps(
                {
                    role: {"actor_id": "recovery-reviewer", "role": role}
                    for role in ("operator", "developer", "reviewer")
                }
            ),
        }
    )
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    monkeypatch.setenv("ASTRA_AUTHORIZATION", "Bearer operator")
    return StateStore(settings.database_url)


@pytest.mark.parametrize("state", list(TaskState))
def test_status_after_reopen_preserves_every_state(
    durable_store: StateStore, state: TaskState
) -> None:
    task = Task(prompt="preserve", repo_path="/repo", state=state)
    durable_store.save_task(task)
    result = CliRunner().invoke(cli.app, ["status", str(task.id), "--json"])
    assert result.exit_code == 0
    loaded = durable_store.get_task(task.id)
    assert loaded is not None and loaded.state is state
    assert AuditLog(durable_store).events(str(task.id)) == ()


@pytest.mark.parametrize("state", list(TaskState))
def test_explicit_recovery_targets_execution_only(
    durable_store: StateStore, state: TaskState
) -> None:
    task = Task(prompt="recover", repo_path="/repo", state=state)
    durable_store.save_task(task)
    durable_store.save_approval(task.id, "reviewer", "", "a" * 64, "b" * 64, "1")
    result = CliRunner().invoke(cli.app, ["recover", "--confirm-stopped"])
    assert result.exit_code == 0
    interrupted = state in {
        TaskState.EDITING,
        TaskState.OBSERVING,
        TaskState.VERIFYING,
        TaskState.REVIEWING,
        TaskState.REPAIRING,
    }
    loaded = durable_store.get_task(task.id)
    assert loaded is not None
    assert loaded.state is (TaskState.FAILED if interrupted else state)
    approval = durable_store.get_approval(task.id)
    assert approval is not None and approval.active is not interrupted
    events = AuditLog(durable_store).events(str(task.id))
    assert len(events) == int(interrupted)
    assert CliRunner().invoke(cli.app, ["recover", "--confirm-stopped"]).exit_code == 0
    assert len(AuditLog(durable_store).events(str(task.id))) == len(events)


@pytest.mark.parametrize(
    "args", [["--help"], ["recover"], ["approve", "--help"], ["execute", "--help"]]
)
def test_nonexecuting_commands_never_recover(durable_store: StateStore, args: list[str]) -> None:
    task = Task(prompt="intact", repo_path="/repo", state=TaskState.EDITING)
    durable_store.save_task(task)
    CliRunner().invoke(cli.app, args)
    loaded = durable_store.get_task(task.id)
    assert loaded is not None and loaded.state is TaskState.EDITING


def test_unauthorized_recovery_is_nonmutating(
    durable_store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    task = Task(prompt="intact", repo_path="/repo", state=TaskState.EDITING)
    durable_store.save_task(task)
    monkeypatch.setenv("ASTRA_AUTHORIZATION", "Bearer developer")
    result = CliRunner().invoke(cli.app, ["recover", "--confirm-stopped"])
    assert result.exit_code != 0
    loaded = durable_store.get_task(task.id)
    assert loaded is not None and loaded.state is TaskState.EDITING


def test_recovery_preserves_worker_owned_run(durable_store: StateStore) -> None:
    task = Task(prompt="worker", repo_path="/repo", state=TaskState.EDITING)
    durable_store.save_task(task)
    durable_store.enqueue_execution(task.id, "developer")
    durable_store.claim_next_execution("worker-1")
    result = CliRunner().invoke(cli.app, ["recover", "--confirm-stopped"])
    assert result.exit_code == 0
    loaded = durable_store.get_task(task.id)
    assert loaded is not None and loaded.state is TaskState.EDITING


def test_approve_after_reopen_preserves_pending_task(
    durable_store: StateStore, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from datetime import UTC, datetime

    from astra_coder.persistence import TaskScope
    from astra_coder.runtime import RiskTier
    from astra_coder.service import TaskService

    task = Task(
        prompt="await approval",
        repo_path=str(tmp_path),
        state=TaskState.AWAITING_APPROVAL,
        risk=RiskTier.T2,
    )
    durable_store.save_task(task)
    scope = TaskScope(
        task_id=task.id,
        spec_hash="a" * 64,
        scope_hash="b" * 64,
        repo_path=str(tmp_path),
        base_revision="c" * 40,
        risk=task.risk,
        created_at=datetime.now(UTC),
    )
    durable_store.save_scope(scope)
    AuditLog(durable_store).append("submitter", "submit", str(task.id), "accepted")
    # Isolate Git scope validation; exercise real reopened CLI/service/approval persistence.
    monkeypatch.setattr(TaskService, "_validated_scope", lambda self, value: scope)
    monkeypatch.setenv("ASTRA_AUTHORIZATION", "Bearer reviewer")
    result = CliRunner().invoke(cli.app, ["approve", str(task.id)])
    assert result.exit_code == 0
    loaded = durable_store.get_task(task.id)
    assert loaded is not None and loaded.state is TaskState.CONTEXT_BUILT
    approval = durable_store.get_approval(task.id)
    assert approval is not None and approval.active
    assert not any(e.action == "restart_recovery" for e in AuditLog(durable_store).events())


def test_recovery_rechecks_durable_state_before_mutation(
    durable_store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    task = Task(prompt="state changed", repo_path="/repo", state=TaskState.EDITING)
    durable_store.save_task(task)

    def stale_snapshot() -> tuple[Task, ...]:
        stale = task.model_copy()
        task.state = TaskState.AWAITING_APPROVAL
        durable_store.save_task(task)
        return (stale,)

    monkeypatch.setattr(durable_store, "incomplete_tasks", stale_snapshot)
    assert durable_store.recover_after_restart(AuditLog(durable_store)) == ()
    loaded = durable_store.get_task(task.id)
    assert loaded is not None and loaded.state is TaskState.AWAITING_APPROVAL
