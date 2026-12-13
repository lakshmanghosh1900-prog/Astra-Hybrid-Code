"""Spawned OS-process fencing with pipe checkpoints and controlled clocks."""

import multiprocessing
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from astra_coder.apply_journal import ApplyCoordinator
from astra_coder.persistence import AuditLog, PersistenceError, StateStore
from astra_coder.runtime import TaskState
from astra_coder.tools import WritePatchInput


def lease_process(pipe, url, task_id, mode):
    now = [datetime(2026, 12, 12, tzinfo=UTC)]
    store = StateStore(url, clock=lambda: now[0])
    if mode == "reclaim":
        now[0] += timedelta(seconds=2)
        pipe.send("reclaim-ready")
        pipe.recv()
        pipe.send((os.getpid(), store.reclaim_expired_execution(task_id)))
        claim = store.claim_next_execution("new")
        pipe.send(claim.fencing_token if claim is not None else None)
        pipe.close()
        return
    claim = store.claim_next_execution("old", lease_seconds=1)
    store.renew_execution_lease(task_id, "old", claim.fencing_token, lease_seconds=1)
    pipe.send((os.getpid(), claim.fencing_token))
    command = pipe.recv()
    task = store.get_task(task_id)
    writes = [WritePatchInput(path="a", content="new"), WritePatchInput(path="b", content="added")]
    coordinator = ApplyCoordinator(store, "old", fencing_token=claim.fencing_token)
    if command == "stale":
        pipe.recv()  # Resume only after the competing owner has durably reclaimed.
        now[0] += timedelta(seconds=2)
        checks = []
        terminal = task.model_copy(update={"state": TaskState.SUCCEEDED})
        from astra_coder.orchestrator import OrchestrationResult

        operations = [
            lambda: store.require_execution_lease(task_id, "old", claim.fencing_token),
            lambda: store.renew_execution_lease(task_id, "old", claim.fencing_token),
            lambda: coordinator.apply(task, Path(task.repo_path), writes, expected_generation=0),
            lambda: store.finalize_execution(
                terminal,
                "old",
                OrchestrationResult(task=terminal).model_dump(mode="json"),
                fencing_token=claim.fencing_token,
            ),
        ]
        for operation in operations:
            try:
                operation()
            except PersistenceError:
                checks.append(True)
            else:
                checks.append(False)
        # Stale recovery is rejected even when reclaim already removed the journal.
        with pytest.raises(PersistenceError, match="fenced"):
            coordinator.recover(task_id)
        pipe.send(checks)
    else:

        def checkpoint(phase):
            if phase == command:
                pipe.send(phase)
                action = pipe.recv()
                if action == "crash":
                    os._exit(91)
                now[0] += timedelta(seconds=2)

        coordinator.checkpoint = checkpoint
        try:
            coordinator.apply(task, Path(task.repo_path), writes, expected_generation=0)
        except PersistenceError:
            pipe.send("expired")
        else:
            pipe.send("committed")
    pipe.close()


def start_process(url, task_id, mode):
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    process = context.Process(target=lease_process, args=(child, url, task_id, mode))
    process.start()
    child.close()
    return process, parent


def receive(pipe):
    assert pipe.poll(60), "process checkpoint timed out"
    return pipe.recv()


def finish(process):
    process.join(60)
    if process.is_alive():
        process.terminate()
        process.join(5)
        pytest.fail("child did not terminate")
    return process.exitcode


@pytest.mark.parametrize("phase", ["stale", "staged", "replaced", "before_commit", "committed"])
def test_process_lease_fencing(tmp_path, phase):
    from test_r04_transactions import apply_fixture

    root, store, task, _ = apply_fixture(tmp_path)
    store.enqueue_execution(task.id, "developer")
    url = str(store.engine.url)
    old, pipe = start_process(url, str(task.id), "owner")
    pid, token = receive(pipe)
    assert pid != os.getpid()
    pipe.send(phase)
    if phase == "stale":
        rival, other = start_process(url, str(task.id), "reclaim")
        assert receive(other) == "reclaim-ready"
        other.send("go")
        rival_pid, reclaimed = receive(other)
        assert reclaimed and rival_pid not in {pid, os.getpid()}
        assert receive(other) > token
        assert finish(rival) == 0
        pipe.send("reclaimed")
        assert receive(pipe) == [True] * 4
        assert finish(old) == 0
    else:
        assert receive(pipe) == phase
        rival, other = start_process(url, str(task.id), "reclaim")
        assert receive(other) == "reclaim-ready"
        other.send("go")
        pipe.send("crash" if phase in {"before_commit", "committed"} else "expire")
        if phase in {"before_commit", "committed"}:
            assert finish(old) == 91
        else:
            assert receive(pipe) == "expired"
            assert finish(old) == 0
        assert receive(other)[1]
        # Committed tasks are failed closed rather than automatically requeued.
        if phase != "committed":
            assert receive(other) > token
            assert finish(rival) == 0
        else:
            assert receive(other) is None
            assert finish(rival) == 0
    reopened = StateStore(url)
    assert (root / "a").read_text() == ("new" if phase == "committed" else "original")
    assert (root / "b").exists() == (phase == "committed")
    assert reopened.get_approval(task.id).active
    assert AuditLog(reopened).verify_chain()
