"""Isolated coordinator evidence; legacy integration is separately required."""

from pathlib import Path

import pytest

from astra_coder.atomic_apply import AtomicApplyCoordinator
from astra_coder.persistence import StateStore
from astra_coder.policy import Actor, Role
from astra_coder.runtime import Task, TaskState


def setup(tmp_path: Path) -> tuple[StateStore, Task, Actor, AtomicApplyCoordinator]:
    store = StateStore(f"sqlite:///{tmp_path / 'state.db'}")
    task = Task(prompt="bounded", repo_path=str(tmp_path), state=TaskState.EDITING)
    store.save_task(task)
    actor = Actor(actor_id="verified", role=Role.OPERATOR)
    return store, task, actor, AtomicApplyCoordinator(store, lambda _: actor)


def test_apply_commit(tmp_path: Path) -> None:
    store, task, actor, coordinator = setup(tmp_path)
    (tmp_path / "a").write_bytes(b"old")
    coordinator.apply(
        None, actor, str(task.id), 0, TaskState.EDITING, {"a": b"new", "b": b"created"}
    )
    assert (tmp_path / "a").read_bytes() == b"new"
    assert (tmp_path / "b").read_bytes() == b"created"
    loaded = store.get_task(task.id)
    assert loaded is not None and loaded.state is TaskState.OBSERVING
    with pytest.raises(PermissionError):
        coordinator.apply(None, actor, str(task.id), 0, TaskState.EDITING, {"a": b"bad"})


def test_crash_recover(tmp_path: Path) -> None:
    store, task, actor, coordinator = setup(tmp_path)
    (tmp_path / "a").write_bytes(b"old")
    store.save_approval(task.id, "reviewer", "", "a" * 64, "b" * 64, "1")

    def crash(point: str) -> None:
        if point == "swap":
            raise SystemExit(99)

    with pytest.raises(SystemExit):
        coordinator.apply(
            None, actor, str(task.id), 0, TaskState.EDITING, {"a": b"new", "b": b"created"}, crash
        )
    reopened = StateStore(f"sqlite:///{tmp_path / 'state.db'}")
    AtomicApplyCoordinator(reopened, lambda _: actor).recover(
        None, actor, str(task.id), 1, confirm_stopped=True
    )
    assert (tmp_path / "a").read_bytes() == b"old"
    assert not (tmp_path / "b").exists()
    approval = reopened.get_approval(task.id)
    assert approval is not None and approval.active


def test_spoof_and_stale_no_mutation(tmp_path: Path) -> None:
    store, task, actor, coordinator = setup(tmp_path)
    for principal, token in [(Actor(actor_id="spoof", role=Role.ADMIN), 0), (actor, 7)]:
        with pytest.raises(PermissionError):
            coordinator.apply(
                None, principal, str(task.id), token, TaskState.EDITING, {"a": b"bad"}
            )
    assert not (tmp_path / "a").exists()
    loaded = store.get_task(task.id)
    assert loaded is not None and loaded.state is TaskState.EDITING
