"""Deterministic spawn-process expiry, reclaim and stale-owner fencing."""

import hashlib
import multiprocessing as mp
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from astra_coder.apply_journal import ApplyCoordinator
from astra_coder.orchestrator import OrchestrationResult
from astra_coder.persistence import ApplyJournalRecord, AuditLog, PersistenceError, StateStore
from astra_coder.runtime import Task, TaskState
from astra_coder.tools import WritePatchInput


def _store(url, tick):
    return StateStore(
        url, clock=lambda: datetime(2026, 12, 12, tzinfo=UTC) + timedelta(seconds=tick.value)
    )


def _writes(label):
    return [WritePatchInput(path=name, content=label) for name in ("a", "b")]


def _stale(url, task_id, tick, pipe):
    store = _store(url, tick)
    claim = store.claim_next_execution("A", lease_seconds=1)
    assert claim is not None
    token = claim.fencing_token
    task = store.get_task(task_id)

    def checkpoint(phase):
        if phase == "prepared":
            pipe.send(("paused", os.getpid(), token))
            assert pipe.recv() == "resume"

    coordinator = ApplyCoordinator(store, "A", checkpoint, fencing_token=token)
    try:
        coordinator.apply(task, Path(task.repo_path), _writes("stale"), expected_generation=0)
    except PersistenceError:
        pass
    else:
        raise AssertionError("stale replacement succeeded")
    rejected = []
    terminal = task.model_copy(update={"state": TaskState.FAILED})
    for name, operation in [
        ("validate", lambda: store.require_execution_lease(task_id, "A", token)),
        ("renew", lambda: store.renew_execution_lease(task_id, "A", token)),
        (
            "apply",
            lambda: coordinator.apply(
                task,
                Path(task.repo_path),
                _writes("stale"),
                expected_generation=store.generation(task_id),
            ),
        ),
        (
            "finalize",
            lambda: store.finalize_execution(
                terminal,
                "A",
                OrchestrationResult(task=terminal).model_dump(mode="json"),
                fencing_token=token,
            ),
        ),
        (
            "complete",
            lambda: store.complete_execution(task_id, "failed", worker_id="A", fencing_token=token),
        ),
        ("recover", lambda: coordinator.recover(task_id)),
    ]:
        try:
            operation()
        except PersistenceError:
            rejected.append(name)
        else:
            raise AssertionError(f"stale {name} succeeded")
    pipe.send(("rejected", rejected))


def _contender(url, task_id, tick, pipe, start):
    store = _store(url, tick)
    pipe.send(("ready", os.getpid()))
    assert start.wait(15)
    won = store.reclaim_expired_execution(task_id)
    pipe.send(("reclaim", won))
    assert pipe.recv() == "finish"
    if won:
        claim = store.claim_next_execution("B", lease_seconds=60)
        assert claim is not None
        task = store.get_task(task_id)
        store.require_execution_lease(task_id, "B", claim.fencing_token)
        store.renew_execution_lease(task_id, "B", claim.fencing_token)
        ApplyCoordinator(store, "B", fencing_token=claim.fencing_token).apply(
            task,
            Path(task.repo_path),
            _writes("winner"),
            expected_generation=store.generation(task_id),
        )
        pipe.send(("applied", claim.fencing_token))
    else:
        pipe.send(("lost",))


def _snapshot(store, task_id, root):
    with store.sessions() as session:
        journals = [
            (j.task_id, j.owner, j.entries, j.committed)
            for j in session.scalars(select(ApplyJournalRecord)).all()
        ]
    approval = store.get_approval(task_id)
    return (
        [(name, hashlib.sha256((root / name).read_bytes()).hexdigest()) for name in ("a", "b")],
        store.get_task(task_id).model_dump(mode="json"),
        store.get_execution_request(task_id).model_dump(mode="json"),
        store.generation(task_id),
        journals,
        approval.model_dump(mode="json") if approval else None,
        store.get_execution_result(task_id),
        AuditLog(store).events(),
        sorted(p.name for p in root.glob(".astra-*.tmp")),
    )


def test_separate_process_expiry_reclaim_fencing(tmp_path):
    ctx = mp.get_context("spawn")
    tick = ctx.Value("i", 0)
    url = f"sqlite:///{tmp_path / 'state.db'}"
    root = tmp_path / "workspace"
    root.mkdir()
    for name in ("a", "b"):
        (root / name).write_text("original")
    store = _store(url, tick)
    task = Task(prompt="process fencing", repo_path=str(root), state=TaskState.CONTEXT_BUILT)
    store.save_task(task)
    store.save_approval(task.id, "reviewer", "", "a" * 64, "b" * 64, "1")
    store.enqueue_execution(task.id, "developer")
    processes = []
    pipes = []
    try:
        parent, child = ctx.Pipe()
        pipes.append(parent)
        a = ctx.Process(target=_stale, args=(url, str(task.id), tick, child))
        processes.append(a)
        a.start()
        assert parent.poll(20)
        phase, a_pid, token = parent.recv()
        assert phase == "paused"
        assert not store.reclaim_expired_execution(task.id)  # unexpired control
        tick.value = 2  # advance injected clock only after A's durable checkpoint
        start = ctx.Event()
        contenders = []
        pids = [a_pid]
        for _ in range(2):
            endpoint, child = ctx.Pipe()
            pipes.append(endpoint)
            process = ctx.Process(target=_contender, args=(url, str(task.id), tick, child, start))
            processes.append(process)
            process.start()
            assert endpoint.poll(20)
            ready, pid = endpoint.recv()
            assert ready == "ready"
            pids.append(pid)
            contenders.append(endpoint)
        assert len(set(pids + [os.getpid()])) == 4
        start.set()
        results = []
        for endpoint in contenders:
            assert endpoint.poll(20)
            results.append(endpoint.recv()[1])
        assert sorted(results) == [False, True]
        for endpoint in contenders:
            endpoint.send("finish")
        advanced = None
        for endpoint in contenders:
            assert endpoint.poll(20)
            result = endpoint.recv()
            if result[0] == "applied":
                advanced = result[1]
        assert advanced is not None and advanced > token
        assert all((root / name).read_text() == "winner" for name in ("a", "b"))
        before = _snapshot(store, task.id, root)
        parent.send("resume")
        assert parent.poll(20)
        status, rejected = parent.recv()
        assert status == "rejected"
        assert rejected == ["validate", "renew", "apply", "finalize", "complete", "recover"]
        assert _snapshot(store, task.id, root) == before
        assert AuditLog(store).verify_chain()
        print(
            f"GAP-01 PIDs A/B/C={pids}; IPC=prepared/ready/start/reclaim/finish/resume; "
            f"single reclaim; fencing {token}->{advanced}; stale operations={rejected}"
        )
        for process in processes:
            process.join(10)
            assert process.exitcode == 0
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
            process.join(10)
        for pipe in pipes:
            pipe.close()


def test_expiry_between_replacements_blocks_second_file(tmp_path):
    ctx = mp.get_context("spawn")
    tick = ctx.Value("i", 0)
    store = _store(f"sqlite:///{tmp_path / 'state.db'}", tick)
    root = tmp_path / "workspace"
    root.mkdir()
    for name in ("a", "b"):
        (root / name).write_text("original")
    task = Task(prompt="per step", repo_path=str(root), state=TaskState.CONTEXT_BUILT)
    store.save_task(task)
    store.enqueue_execution(task.id, "developer")
    claim = store.claim_next_execution("A", lease_seconds=1)
    assert claim is not None

    def checkpoint(phase):
        if phase == "replaced":
            tick.value = 2

    with pytest.raises(PersistenceError, match="expired"):
        ApplyCoordinator(store, "A", checkpoint, fencing_token=claim.fencing_token).apply(
            task, root, _writes("partial"), expected_generation=0
        )
    assert (root / "a").read_text() == "partial"
    assert (root / "b").read_text() == "original"
    # Expired owner cannot undo files; the authorized reclaim transaction rolls back
    # its durable journal before allowing a new claim.
    assert store.reclaim_expired_execution(task.id)
    assert all((root / name).read_text() == "original" for name in ("a", "b"))
    assert store.get_task(task.id).state is TaskState.CONTEXT_BUILT
