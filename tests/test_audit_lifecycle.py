"""Integrated lifecycle and actual process-boundary recovery evidence."""

import hashlib
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from astra_coder.apply_journal import ApplyCoordinator
from astra_coder.persistence import AuditLog, PersistenceError, StateStore
from astra_coder.rea.receipt import (
    build_execution_receipt,
    execution_receipt_digest,
    verify_execution_receipt,
)
from astra_coder.runtime import TaskState
from astra_coder.service import ServiceError
from astra_coder.tools import WritePatchInput
from test_r04_transactions import service_fixture


def test_integrated_create_approve_apply_receipt_recovery_audit(tmp_path):
    store, service, _, reviewer, task = service_fixture(tmp_path)
    binding = service.binding(reviewer, task.id, "approve")
    task = service.approve(reviewer, task.id, binding=binding)
    root = Path(task.repo_path)
    generation = store.generation(task.id)
    ApplyCoordinator(store, "standalone").apply(
        task,
        root,
        [WritePatchInput(path="lifecycle.txt", content="verified")],
        expected_generation=generation,
    )
    digest = hashlib.sha256((root / "lifecycle.txt").read_bytes()).hexdigest()
    receipt = build_execution_receipt(
        receipt_id=str(task.id),
        receipt_kind="AUDIT_ONLY",
        license_reference="fixture",
        resolution_status="RESOLVED",
        resolved_target="lifecycle.txt",
        digest_status="VERIFIED",
        actual_sha256=digest,
        expected_sha256=digest,
        decision="ALLOW",
        authority="fixture-reviewer",
        anchor_ref=str(task.id),
        signed=False,
        key_id=None,
    )
    receipt_hash = execution_receipt_digest(receipt)
    assert verify_execution_receipt(receipt, receipt_hash)
    assert not verify_execution_receipt({**receipt, "receipt_id": "tampered"}, receipt_hash)
    with pytest.raises(ServiceError):
        service.approve(reviewer, task.id, binding=binding)
    with pytest.raises(PersistenceError):
        ApplyCoordinator(store, "standalone").apply(
            task,
            root,
            [WritePatchInput(path="lifecycle.txt", content="replay")],
            expected_generation=generation,
        )
    reopened = StateStore(str(store.engine.url))
    reopened.recover_after_restart(AuditLog(reopened), confirm_stopped=True)
    assert (root / "lifecycle.txt").read_text() == "verified"
    assert AuditLog(reopened).verify_chain()
    assert reopened.get_task(task.id).state is TaskState.FAILED


@pytest.mark.parametrize("phase", ["replaced", "committed"])
def test_real_process_crash_recovery(tmp_path, phase):
    from test_r04_transactions import apply_fixture

    root, store, task, _ = apply_fixture(tmp_path)
    script = """
import os, sys
from pathlib import Path
from astra_coder.persistence import StateStore
from astra_coder.apply_journal import ApplyCoordinator
from astra_coder.tools import WritePatchInput
store = StateStore(sys.argv[1])
def crash(point):
    if point == sys.argv[3]:
        os._exit(91)
task = store.get_task(sys.argv[2])
ApplyCoordinator(store, 'standalone', crash).apply(task, Path(task.repo_path),
    [WritePatchInput(path='a', content='new'), WritePatchInput(path='b', content='new')],
    expected_generation=0)
"""
    env = {**os.environ, "PYTHONPATH": str(Path("src").resolve())}
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", script, str(store.engine.url), str(task.id), phase],
        env=env,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 91
    reopened = StateStore(str(store.engine.url))
    reopened.recover_after_restart(AuditLog(reopened), confirm_stopped=True)
    assert (root / "a").read_text() == ("new" if phase == "committed" else "original")
    assert (root / "b").exists() is (phase == "committed")
    if phase == "committed":
        assert (root / "b").read_text() == "new"
    assert AuditLog(reopened).verify_chain()


def test_cross_process_queue_single_winner(tmp_path):
    from astra_coder.runtime import Task

    store = StateStore(f"sqlite:///{tmp_path / 'queue.db'}")
    task = Task(prompt="process race", repo_path=str(tmp_path), state=TaskState.CONTEXT_BUILT)
    store.save_task(task)
    store.enqueue_execution(task.id, "developer")
    script = """
import sys
from astra_coder.persistence import StateStore
claim = StateStore(sys.argv[1]).claim_next_execution(sys.argv[2])
print('winner' if claim else 'empty')
"""
    env = {**os.environ, "PYTHONPATH": str(Path("src").resolve())}

    def run(worker):
        return subprocess.run(  # noqa: S603
            [sys.executable, "-c", script, str(store.engine.url), worker],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(run, ["one", "two"]))
    assert all(result.returncode == 0 for result in results)
    assert sorted(result.stdout.strip() for result in results) == ["empty", "winner"]
