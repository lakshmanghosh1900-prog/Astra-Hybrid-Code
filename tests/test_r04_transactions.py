"""Raw service boundaries and durable file/state commit failure injection."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import pytest

from astra_coder import cli
from astra_coder.apply_journal import ApplyCoordinator
from astra_coder.auth import StaticPrincipalResolver, authenticated
from astra_coder.config import load_settings
from astra_coder.persistence import ApplyJournalRecord, AuditLog, PersistenceError, StateStore
from astra_coder.policy import Actor, PolicyEngine
from astra_coder.runtime import RiskTier, Task, TaskState
from astra_coder.service import ServiceError, SubmitRequest, TaskService
from astra_coder.tools import WritePatchInput
from r04_clients import principal
from test_git_safety import make_repo


def service_fixture(tmp_path: Path):
    store = StateStore(f"sqlite:///{tmp_path / 'state.db'}")
    service = TaskService(store, PolicyEngine())
    developer = principal(actor_id="developer", role="developer")
    reviewer = principal(actor_id="reviewer", role="reviewer")
    task = service.submit(
        developer,
        SubmitRequest(prompt="bounded edits", repo_path=str(make_repo(tmp_path)), risk=RiskTier.T2),
    )
    return store, service, developer, reviewer, task


@pytest.mark.parametrize("attack", ["missing", "spoof", "role", "task", "operation", "stale"])
def test_service_binding_rejections_are_nonmutating(tmp_path: Path, attack: str) -> None:
    store, service, _, reviewer, task = service_fixture(tmp_path)
    binding = service.binding(reviewer, task.id, "approve")
    actor, task_id = reviewer, task.id
    if attack == "missing":
        binding = None
    elif attack == "spoof":
        actor = Actor(actor_id=reviewer.actor_id, role=reviewer.role)
    elif attack == "role":
        actor = reviewer.model_copy(update={"role": "admin"})
    elif attack == "task":
        other = Task(prompt="other", repo_path=task.repo_path, state=task.state)
        store.save_task(other)
        task_id = other.id
    elif attack == "operation":
        binding = service.binding(reviewer, task.id, "cancel")
    else:
        store.consume_generation(task.id, 0)
    before = store.get_task(task.id)
    generation = store.generation(task.id)
    events = service.audit.events()
    with pytest.raises(ServiceError):
        service.approve(actor, task_id, binding=binding)
    assert store.get_task(task.id) == before
    assert store.generation(task.id) == generation
    assert store.get_approval(task.id) is None
    assert service.audit.events() == events


def test_approval_transaction_replay_and_rollback(tmp_path: Path, monkeypatch) -> None:
    store, service, _, reviewer, task = service_fixture(tmp_path)
    binding = service.binding(reviewer, task.id, "approve")
    original = service.audit.append

    def failure(*args, **kwargs):
        raise RuntimeError("simulated audit write failure")

    monkeypatch.setattr(service.audit, "append", failure)
    with pytest.raises(RuntimeError, match="simulated"):
        service.approve(reviewer, task.id, binding=binding)
    assert store.generation(task.id) == 0
    assert store.get_approval(task.id) is None
    assert store.get_task(task.id).state is TaskState.AWAITING_APPROVAL
    monkeypatch.setattr(service.audit, "append", original)
    result = service.approve(reviewer, task.id, binding=binding)
    assert result.state is TaskState.CONTEXT_BUILT
    assert store.generation(task.id) == 1
    with pytest.raises(ServiceError, match="binding"):
        service.approve(reviewer, task.id, binding=binding)
    assert service.audit.verify_chain()


def apply_fixture(tmp_path: Path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "a").write_bytes(b"original")
    store = StateStore(f"sqlite:///{tmp_path / 'journal.db'}")
    task = Task(prompt="edits", repo_path=str(root), state=TaskState.CONTEXT_BUILT)
    store.save_task(task)
    store.save_approval(task.id, "reviewer", "", "a" * 64, "b" * 64, "1")
    writes = [WritePatchInput(path="a", content="new"), WritePatchInput(path="b", content="added")]
    return root, store, task, writes


def assert_clean(store: StateStore, task: Task) -> None:
    with store.sessions() as session:
        assert session.get(ApplyJournalRecord, str(task.id)) is None
    assert not list(Path(task.repo_path).glob(".astra-*.tmp"))


@pytest.mark.parametrize("point", ["intent", "staged", "replaced", "before_commit", "committed"])
def test_process_crash_reopen_recovery(tmp_path: Path, point: str) -> None:
    root, store, task, writes = apply_fixture(tmp_path)

    def crash(phase: str) -> None:
        if phase == point:
            raise SystemExit(91)

    with pytest.raises(SystemExit):
        ApplyCoordinator(store, "standalone", crash).apply(
            task, root, writes, expected_generation=0
        )
    reopened = StateStore(f"sqlite:///{tmp_path / 'journal.db'}")
    reopened.recover_after_restart(AuditLog(reopened), confirm_stopped=True)
    if point == "committed":
        assert (root / "a").read_bytes() == b"new"
        assert (root / "b").read_bytes() == b"added"
        assert reopened.get_task(task.id).state is TaskState.FAILED
    else:
        assert (root / "a").read_bytes() == b"original"
        assert not (root / "b").exists()
        assert reopened.get_task(task.id).state is TaskState.CONTEXT_BUILT
        assert reopened.get_approval(task.id).active
    assert reopened.generation(task.id) == 1
    assert_clean(reopened, task)
    reopened.recover_after_restart(AuditLog(reopened), confirm_stopped=True)
    assert_clean(reopened, task)


def test_successful_apply_and_replay(tmp_path: Path) -> None:
    root, store, task, writes = apply_fixture(tmp_path)
    coordinator = ApplyCoordinator(store, "standalone")
    coordinator.apply(task, root, writes, expected_generation=0)
    assert (root / "a").read_bytes() == b"new"
    assert (root / "b").read_bytes() == b"added"
    assert store.get_task(task.id).state is TaskState.OBSERVING
    with pytest.raises(PersistenceError, match="generation"):
        coordinator.apply(task, root, writes, expected_generation=0)
    assert (root / "a").read_bytes() == b"new"
    assert_clean(store, task)


def test_apply_exception_rolls_back_before_return(tmp_path: Path) -> None:
    root, store, task, writes = apply_fixture(tmp_path)

    def failure(point: str) -> None:
        if point == "replaced":
            raise OSError("simulated disk error")

    with pytest.raises(OSError):
        ApplyCoordinator(store, "standalone", failure).apply(
            task, root, writes, expected_generation=0
        )
    assert (root / "a").read_bytes() == b"original"
    assert not (root / "b").exists()
    assert store.get_task(task.id).state is TaskState.CONTEXT_BUILT
    assert store.get_approval(task.id).active
    assert_clean(store, task)


@pytest.mark.parametrize("attack", ["task", "state", "workspace", "owner"])
def test_apply_authority_fail_closed(tmp_path: Path, attack: str) -> None:
    root, store, task, writes = apply_fixture(tmp_path)
    if attack == "task":
        task = task.model_copy(update={"id": uuid4()})
    elif attack == "state":
        task.state = TaskState.SUCCEEDED
        store.save_task(task)
    elif attack == "workspace":
        task = task.model_copy(update={"repo_path": str(tmp_path)})
    else:
        store.enqueue_execution(task.id, "developer")
        store.claim_next_execution("other-worker")
    with pytest.raises(PersistenceError):
        ApplyCoordinator(store, "standalone").apply(task, root, writes, expected_generation=0)
    assert (root / "a").read_bytes() == b"original"
    assert not (root / "b").exists()


def test_explicit_cli_journal_recovery_preserves_pending_approval(
    tmp_path: Path, monkeypatch
) -> None:
    from typer.testing import CliRunner

    root, store, task, writes = apply_fixture(tmp_path)

    def crash(point: str) -> None:
        if point == "replaced":
            raise SystemExit(9)

    with pytest.raises(SystemExit):
        ApplyCoordinator(store, "standalone", crash).apply(
            task, root, writes, expected_generation=0
        )
    settings = load_settings({"ASTRA_DATABASE_URL": str(store.engine.url)})
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    operator = authenticated(StaticPrincipalResolver(Actor(actor_id="ops", role="operator")), None)
    monkeypatch.setattr(cli, "actor", lambda: operator)
    result = CliRunner().invoke(cli.app, ["recover", "--confirm-stopped"])
    assert result.exit_code == 0
    assert (root / "a").read_bytes() == b"original"
    assert not (root / "b").exists()
    assert store.get_task(task.id).state is TaskState.CONTEXT_BUILT
    assert store.get_approval(task.id).active
    assert_clean(store, task)


def test_concurrent_replay_has_one_durable_winner(tmp_path: Path) -> None:
    store, service, _, reviewer, task = service_fixture(tmp_path)
    binding = service.binding(reviewer, task.id, "approve")
    barrier = Barrier(2)

    def attempt() -> bool:
        barrier.wait(timeout=10)
        try:
            service.approve(reviewer, task.id, binding=binding)
            return True
        except ServiceError:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt(), range(2)))
    assert sorted(results) == [False, True]
    assert store.generation(task.id) == 1
    assert len([e for e in service.audit.events() if e.action == "approve"]) == 1
    assert service.audit.verify_chain()


def test_worker_recovery_respects_owner_and_completed_tasks(tmp_path: Path) -> None:
    root, store, task, writes = apply_fixture(tmp_path)
    store.enqueue_execution(task.id, "developer")
    store.claim_next_execution("worker-a")

    def crash(point: str) -> None:
        if point == "replaced":
            raise SystemExit(9)

    with pytest.raises(SystemExit):
        ApplyCoordinator(store, "worker-a", crash).apply(task, root, writes, expected_generation=0)
    store.recover_after_restart(AuditLog(store))
    assert (root / "a").read_bytes() == b"new"
    store.recover_worker_after_restart(AuditLog(store), "worker-b")
    assert (root / "a").read_bytes() == b"new"
    completed = Task(prompt="done", repo_path=str(root), state=TaskState.SUCCEEDED)
    pending = Task(prompt="pending", repo_path=str(root), state=TaskState.AWAITING_APPROVAL)
    store.save_task(completed)
    store.save_task(pending)
    store.save_approval(pending.id, "reviewer", "", "a" * 64, "b" * 64, "1")
    store.recover_worker_after_restart(AuditLog(store), "worker-a")
    assert (root / "a").read_bytes() == b"original"
    assert not (root / "b").exists()
    assert store.get_task(completed.id).state is TaskState.SUCCEEDED
    assert store.get_task(pending.id).state is TaskState.AWAITING_APPROVAL
    assert store.get_approval(pending.id).active
    assert_clean(store, task)


def test_committed_journal_never_rolls_back_completed_task(tmp_path: Path) -> None:
    root, store, task, writes = apply_fixture(tmp_path)

    def crash(point: str) -> None:
        if point == "committed":
            raise SystemExit(9)

    with pytest.raises(SystemExit):
        ApplyCoordinator(store, "standalone", crash).apply(
            task, root, writes, expected_generation=0
        )
    complete = store.get_task(task.id)
    complete.state = TaskState.SUCCEEDED
    store.save_task(complete)
    store.recover_after_restart(AuditLog(store), confirm_stopped=True)
    assert (root / "a").read_bytes() == b"new"
    assert (root / "b").read_bytes() == b"added"
    assert store.get_task(task.id).state is TaskState.SUCCEEDED
    assert_clean(store, task)


def test_worker_integrated_multifile_commit(tmp_path: Path) -> None:
    from astra_coder.agents import ArchitectAgent, Plan, PlanAction
    from astra_coder.worker import TaskWorker
    from test_orchestrator import orchestrator

    root, store, task, _ = apply_fixture(tmp_path)
    store.enqueue_execution(task.id, "developer")

    def factory(workspace):
        result = orchestrator()
        result.architect = ArchitectAgent(
            lambda _task, _context: Plan(
                goal="multi-file fixture",
                steps=(
                    PlanAction(tool="write_patch", payload={"path": "a", "content": "new"}),
                    PlanAction(tool="write_patch", payload={"path": "b", "content": "added"}),
                ),
            )
        )
        return result

    result = TaskWorker(
        factory, lambda _: root, store=store, audit=AuditLog(store), worker_id="fixture-worker"
    ).run_next(lambda _: "safe context")
    assert result is not None and result.task.state is TaskState.SUCCEEDED
    assert store.get_task(task.id).state is TaskState.SUCCEEDED
    assert store.get_execution_request(task.id).status == "succeeded"
    assert (root / "a").read_bytes() == b"new"
    assert (root / "b").read_bytes() == b"added"
    assert_clean(store, task)


def test_implicit_recovery_does_not_touch_live_journal(tmp_path: Path) -> None:
    root, store, task, writes = apply_fixture(tmp_path)

    def crash(point: str) -> None:
        if point == "replaced":
            raise SystemExit(9)

    with pytest.raises(SystemExit):
        ApplyCoordinator(store, "standalone", crash).apply(
            task, root, writes, expected_generation=0
        )
    assert store.recover_after_restart(AuditLog(store)) == ()
    assert (root / "a").read_bytes() == b"new"
    assert store.get_task(task.id).state is TaskState.EDITING
    store.recover_after_restart(AuditLog(store), confirm_stopped=True)
    assert (root / "a").read_bytes() == b"original"
    assert store.get_task(task.id).state is TaskState.CONTEXT_BUILT


def test_overlapping_task_cannot_edit_pending_workspace(tmp_path: Path) -> None:
    root, store, task, writes = apply_fixture(tmp_path)

    def crash(point: str) -> None:
        if point == "intent":
            raise SystemExit(9)

    with pytest.raises(SystemExit):
        ApplyCoordinator(store, "standalone", crash).apply(
            task, root, writes, expected_generation=0
        )
    other = Task(prompt="other task", repo_path=str(root), state=TaskState.CONTEXT_BUILT)
    store.save_task(other)
    with pytest.raises(PersistenceError, match="workspace"):
        ApplyCoordinator(store, "standalone").apply(other, root, writes, expected_generation=0)
    assert store.generation(other.id) == 0
    assert store.get_task(other.id).state is TaskState.CONTEXT_BUILT
    assert (root / "a").read_bytes() == b"original"
