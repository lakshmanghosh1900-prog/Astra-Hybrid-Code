"""Recoverable multi-file replacement with a shared SQLite commit decision.

Readers must use the task ownership boundary: multiple filesystem renames are
not a filesystem-wide atomic visibility primitive. The database decision and
undo inventory make interrupted replacement deterministically recoverable.
"""

from __future__ import annotations

import base64
import hashlib
import os
import stat
from collections.abc import Callable, Sequence
from pathlib import Path
from uuid import uuid4

from sqlalchemy import select

from .persistence import ApplyJournalRecord, PersistenceError, StateStore
from .runtime import TERMINAL_STATES, Task, TaskState
from .tools import PathGuard, WritePatchInput


class ApplyCoordinator:
    def __init__(
        self,
        store: StateStore,
        owner: str,
        checkpoint: Callable[[str], None] | None = None,
        *,
        workspace: Path | None = None,
        fencing_token: int | None = None,
        allowed_states: frozenset[TaskState] = frozenset(
            {TaskState.CONTEXT_BUILT, TaskState.OBSERVING}
        ),
    ) -> None:
        self.store = store
        self.owner = owner
        self.checkpoint = checkpoint or (lambda _phase: None)
        self.workspace = workspace.resolve() if workspace is not None else None
        self.fencing_token = fencing_token
        self.allowed_states = allowed_states

    @staticmethod
    def _sync_directory(path: Path) -> None:
        # Windows os.replace is atomic for a single target; opening directories
        # for fsync is not supported by Python's Windows filesystem interface.
        if os.name != "nt":
            descriptor = os.open(path, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    @staticmethod
    def _write(path: Path, content: bytes, mode: int) -> None:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        path.chmod(mode)

    def apply(
        self, task: Task, root: Path, writes: Sequence[WritePatchInput], *, expected_generation: int
    ) -> None:
        guard = PathGuard(root)
        if guard.root != (self.workspace or Path(task.repo_path).resolve()):
            raise PersistenceError("apply workspace does not match trusted task workspace")
        if not writes or len(writes) > 100:
            raise PersistenceError("apply requires a bounded nonempty write set")
        with self.store.sessions.begin() as session:
            self.store.lock_writer()
            durable = self.store.get_task(task.id)
            if durable is None or durable.state in TERMINAL_STATES:
                raise PersistenceError("apply requires a live durable task")
            if durable.state not in self.allowed_states:
                raise PersistenceError("unauthorized apply state")
            if (task.prompt, task.repo_path, task.risk, task.limits) != (
                durable.prompt,
                durable.repo_path,
                durable.risk,
                durable.limits,
            ):
                raise PersistenceError("apply task snapshot mismatch")
            request = self.store.get_execution_request(task.id)
            if request is not None:
                self.store.require_execution_lease(task.id, self.owner, self.fencing_token)
            if request is not None and (
                request.status != "running" or request.worker_id != self.owner
            ):
                raise PersistenceError("apply owner does not own running execution")
            if session.get(ApplyJournalRecord, str(task.id)) is not None:
                raise PersistenceError("pending apply requires recovery")
            if (
                session.scalar(
                    select(ApplyJournalRecord.task_id).where(
                        ApplyJournalRecord.root == str(guard.root)
                    )
                )
                is not None
            ):
                raise PersistenceError("workspace has an unresolved apply journal")
            self.store.consume_generation(task.id, expected_generation)
            entries: list[dict[str, object]] = []
            seen: set[Path] = set()
            for write in writes:
                path = guard.resolve(write.path, allow_missing=True)
                if path in seen or not path.parent.is_dir():
                    raise PersistenceError("duplicate target or missing parent directory")
                seen.add(path)
                original = path.read_bytes() if path.exists() else None
                if (
                    write.expected_sha256 is not None
                    and hashlib.sha256(original or b"").hexdigest() != write.expected_sha256
                ):
                    raise PersistenceError("expected base hash does not match")
                entries.append(
                    {
                        "path": path.relative_to(guard.root).as_posix(),
                        "temporary": f".astra-{uuid4().hex}.tmp",
                        "original": base64.b64encode(original).decode()
                        if original is not None
                        else None,
                        "mode": stat.S_IMODE(path.stat().st_mode)
                        if original is not None
                        else 0o600,
                    }
                )
            session.add(
                ApplyJournalRecord(
                    task_id=str(task.id),
                    owner=self.owner,
                    root=str(guard.root),
                    entries=entries,
                    snapshot=durable.model_dump(mode="json"),
                    committed=False,
                )
            )
            durable.state = TaskState.EDITING
            self.store.save_task(durable)
        try:
            self.checkpoint("prepared")
            with self.store.sessions.begin():
                self.store.lock_writer()
                self._replace(task, guard, entries, writes)
            self.checkpoint("committed")
            self.recover(task.id)
        except Exception:
            self.recover(task.id)
            raise

    def _replace(
        self,
        task: Task,
        guard: PathGuard,
        entries: list[dict[str, object]],
        writes: Sequence[WritePatchInput],
    ) -> None:
        if self.store.get_execution_request(task.id) is not None:
            self.store.require_execution_lease(task.id, self.owner, self.fencing_token)
        try:
            self.checkpoint("intent")
            for entry, write in zip(entries, writes, strict=True):
                if self.store.get_execution_request(task.id) is not None:
                    self.store.require_execution_lease(task.id, self.owner, self.fencing_token)
                target = guard.resolve(str(entry["path"]), allow_missing=True)
                temporary = target.parent / str(entry["temporary"])
                self._write(temporary, write.content.encode(), int(str(entry["mode"])))
                self._sync_directory(target.parent)
                if self.store.get_execution_request(task.id) is not None:
                    self.store.require_execution_lease(task.id, self.owner, self.fencing_token)
            self.checkpoint("staged")
            for entry in entries:
                target = guard.resolve(str(entry["path"]), allow_missing=True)
                if self.store.get_execution_request(task.id) is not None:
                    self.store.require_execution_lease(task.id, self.owner, self.fencing_token)
                os.replace(target.parent / str(entry["temporary"]), target)
                self._sync_directory(target.parent)
                self.checkpoint("replaced")
                if self.store.get_execution_request(task.id) is not None:
                    self.store.require_execution_lease(task.id, self.owner, self.fencing_token)
            self.checkpoint("before_commit")
            with self.store.sessions.begin() as session:
                if self.store.get_execution_request(task.id) is not None:
                    self.store.require_execution_lease(task.id, self.owner, self.fencing_token)
                journal = session.get(ApplyJournalRecord, str(task.id))
                durable = self.store.get_task(task.id)
                if journal is None or durable is None or durable.state is not TaskState.EDITING:
                    raise PersistenceError("apply durable state changed before commit")
                durable.state = TaskState.OBSERVING
                self.store.save_task(durable)
                journal.committed = True
        except Exception:
            self.recover(task.id)
            raise

    def recover(self, task_id: object | None = None, *, reclaim: bool = False) -> None:
        with self.store.sessions.begin() as session:
            self.store.lock_writer()
            if task_id is not None and not reclaim:
                if self.store.get_execution_request(str(task_id)) is not None:
                    self.store.require_execution_lease(str(task_id), self.owner, self.fencing_token)
            query = select(ApplyJournalRecord).where(ApplyJournalRecord.owner == self.owner)
            if task_id is not None:
                query = query.where(ApplyJournalRecord.task_id == str(task_id))
            for journal in session.scalars(query).all():
                request = self.store.get_execution_request(journal.task_id)
                if request is not None and not reclaim:
                    self.store.require_execution_lease(
                        journal.task_id,
                        self.owner,
                        self.fencing_token,
                    )
                guard = PathGuard(journal.root)
                if not journal.committed:
                    current = self.store.get_task(journal.task_id)
                    if current is not None and current.state in TERMINAL_STATES:
                        raise PersistenceError("uncommitted journal conflicts with terminal task")
                    for entry in journal.entries:
                        if request is not None and not reclaim:
                            self.store.require_execution_lease(
                                journal.task_id, self.owner, self.fencing_token
                            )
                        target = guard.resolve(entry["path"], allow_missing=True)
                        temporary_name = entry["temporary"]
                        if (
                            not isinstance(temporary_name, str)
                            or Path(temporary_name).name != temporary_name
                            or temporary_name in {"", ".", ".."}
                            or ":" in temporary_name
                            or "\\" in temporary_name
                        ):
                            raise PersistenceError("invalid journal temporary path")
                        temporary = guard.resolve(
                            (target.parent / temporary_name).relative_to(guard.root).as_posix(),
                            allow_missing=True,
                        )
                        temporary.unlink(missing_ok=True)
                        if entry["original"] is None:
                            target.unlink(missing_ok=True)
                        else:
                            self._write(
                                temporary, base64.b64decode(entry["original"]), entry["mode"]
                            )
                            os.replace(temporary, target)
                        self._sync_directory(target.parent)
                    if current is not None and current.state not in TERMINAL_STATES:
                        self.store.save_task(Task.model_validate(journal.snapshot))
                # A committed journal is a cleanup-only record, never an undo request.
                session.delete(journal)
