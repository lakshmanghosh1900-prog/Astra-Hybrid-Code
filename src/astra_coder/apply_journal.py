"""Recoverable multi-file replacement with a shared SQLite commit decision.

Readers must use the task ownership boundary: multiple filesystem renames are
not a filesystem-wide atomic visibility primitive. The database decision and
undo inventory make interrupted replacement deterministically recoverable.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from collections.abc import Callable, Sequence
from pathlib import Path
from uuid import uuid4

from sqlalchemy import select

from .persistence import ApplyJournalRecord, AuditLog, PersistenceError, StateStore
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

    def _checksum(self, journal: ApplyJournalRecord) -> str:
        snapshot = dict(journal.snapshot)
        snapshot.pop("journal_sha256", None)
        payload = [
            journal.task_id,
            journal.owner,
            journal.root,
            journal.entries,
            snapshot,
            journal.committed,
            self.store.generation(journal.task_id),
        ]
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()

    def _seal(self, journal: ApplyJournalRecord) -> None:
        journal.snapshot = {**journal.snapshot, "journal_sha256": self._checksum(journal)}

    def _validate(self, journal: ApplyJournalRecord) -> Task:
        snapshot = dict(journal.snapshot)
        if snapshot.pop("journal_sha256", None) != self._checksum(journal):
            raise PersistenceError("invalid apply journal checksum or generation")
        return Task.model_validate(snapshot)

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
            if self.store.get_kill_switch():
                raise PersistenceError("apply interrupted by kill switch")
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
                        "candidate": hashlib.sha256(write.content.encode()).hexdigest(),
                        "temporary": f".astra-{uuid4().hex}.tmp",
                        "original": base64.b64encode(original).decode()
                        if original is not None
                        else None,
                        "mode": stat.S_IMODE(path.stat().st_mode)
                        if original is not None
                        else 0o600,
                    }
                )
            journal = ApplyJournalRecord(
                task_id=str(task.id),
                owner=self.owner,
                root=str(guard.root),
                entries=entries,
                snapshot=durable.model_dump(mode="json"),
                committed=False,
            )
            self._seal(journal)
            session.add(journal)
            durable.state = TaskState.EDITING
            self.store.save_task(durable)
        try:
            self.checkpoint("prepared")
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
        def check() -> ApplyJournalRecord:
            self.store.lock_writer()
            if self.store.get_kill_switch():
                raise PersistenceError("apply interrupted by kill switch")
            if self.store.get_execution_request(task.id) is not None:
                self.store.require_execution_lease(task.id, self.owner, self.fencing_token)
            with self.store.sessions() as session:
                journal = session.get(ApplyJournalRecord, str(task.id))
                durable = self.store.get_task(task.id)
                if (
                    journal is None
                    or journal.owner != self.owner
                    or journal.committed
                    or journal.entries != entries
                    or durable is None
                    or durable.state is not TaskState.EDITING
                ):
                    raise PersistenceError("apply durable state changed before commit")
                self._validate(journal)
                return journal

        self.checkpoint("intent")
        for entry, write in zip(entries, writes, strict=True):
            with self.store.sessions.begin():
                check()
                target = guard.resolve(str(entry["path"]), allow_missing=True)
                temporary = target.parent / str(entry["temporary"])
                self._write(temporary, write.content.encode(), int(str(entry["mode"])))
                self._sync_directory(target.parent)
                if self.store.get_execution_request(task.id) is not None:
                    self.store.require_execution_lease(task.id, self.owner, self.fencing_token)
        self.checkpoint("staged")
        for entry in entries:
            with self.store.sessions.begin():
                check()
                target = guard.resolve(str(entry["path"]), allow_missing=True)
                if self.store.get_execution_request(task.id) is not None:
                    self.store.require_execution_lease(task.id, self.owner, self.fencing_token)
                os.replace(target.parent / str(entry["temporary"]), target)
                self._sync_directory(target.parent)
            self.checkpoint("replaced")
        self.checkpoint("before_commit")
        with self.store.sessions.begin():
            journal = check()
            durable = self.store.get_task(task.id)
            if durable is None:
                raise PersistenceError("missing apply task")
            durable.state = TaskState.OBSERVING
            self.store.save_task(durable)
            journal.committed = True
            self._seal(journal)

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
                snapshot = self._validate(journal)
                guard = PathGuard(journal.root)
                if not journal.committed:
                    current = self.store.get_task(journal.task_id)
                    if current is None or current.state is not TaskState.EDITING:
                        raise PersistenceError("uncommitted journal conflicts with durable task")
                    # Validate the entire undo inventory before touching the first file.
                    for entry in journal.entries:
                        target = guard.resolve(entry["path"], allow_missing=True)
                        content = target.read_bytes() if target.exists() else None
                        original = (
                            base64.b64decode(entry["original"], validate=True)
                            if entry["original"] is not None
                            else None
                        )
                        if content != original and (
                            content is None
                            or hashlib.sha256(content).hexdigest() != entry["candidate"]
                        ):
                            raise PersistenceError(
                                "unexpected workspace content requires operator review"
                            )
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
                    self.store.save_task(snapshot)
                    AuditLog(self.store).append(
                        self.owner,
                        "apply_rollback",
                        journal.task_id,
                        "rolled_back",
                        {"kill_switch": self.store.get_kill_switch()},
                    )
                # A committed journal is a cleanup-only record, never an undo request.
                session.delete(journal)
