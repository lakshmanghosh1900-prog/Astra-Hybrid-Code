"""Credential-authenticated compatibility entrypoint for the shared coordinator."""

from collections.abc import Callable, Mapping
from pathlib import Path

from .apply_journal import ApplyCoordinator
from .persistence import ApplyJournalRecord, PersistenceError, StateStore
from .policy import Actor, Role
from .runtime import TaskState
from .tools import WritePatchInput


class AtomicApplyCoordinator:
    def __init__(self, store: StateStore, authority: Callable[[str | None], Actor]) -> None:
        self.store = store
        self.authority = authority

    def _principal(self, credential: str | None, actor: Actor) -> Actor:
        verified = self.authority(credential)
        if verified != actor or verified.role not in {Role.ADMIN, Role.OPERATOR, Role.REVIEWER}:
            raise PermissionError("authoritative principal mismatch or insufficient role")
        return verified

    def generation(self, task_id: str) -> int:
        if self.store.get_task(task_id) is None:
            raise PersistenceError("task not found")
        return self.store.generation(task_id)

    def apply(
        self,
        credential: str | None,
        actor: Actor,
        task_id: str,
        generation: int,
        expected_state: TaskState,
        files: Mapping[str, bytes],
        checkpoint: Callable[[str], None] = lambda _: None,
    ) -> None:
        self._principal(credential, actor)
        task = self.store.get_task(task_id)
        if (
            expected_state is not TaskState.EDITING
            or task is None
            or task.state is not expected_state
        ):
            raise PermissionError("task/pre-state mismatch")

        def phase(name: str) -> None:
            checkpoint({"replaced": "swap", "committed": "commit"}.get(name, name))

        try:
            ApplyCoordinator(
                self.store, "standalone", phase, allowed_states=frozenset({TaskState.EDITING})
            ).apply(
                task,
                Path(task.repo_path),
                [
                    WritePatchInput(path=name, content=content.decode("utf-8"))
                    for name, content in files.items()
                ],
                expected_generation=generation,
            )
        except PersistenceError as exc:
            raise PermissionError(str(exc)) from exc

    def recover(
        self,
        credential: str | None,
        actor: Actor,
        task_id: str,
        generation: int,
        *,
        confirm_stopped: bool,
    ) -> None:
        verified = self._principal(credential, actor)
        if not confirm_stopped or verified.role not in {Role.ADMIN, Role.OPERATOR}:
            raise PermissionError("recovery requires stopped executor and operator authority")
        with self.store.sessions.begin() as session:
            self.store.lock_writer()
            journal = session.get(ApplyJournalRecord, task_id)
            if (
                journal is None
                or journal.owner != "standalone"
                or self.store.generation(task_id) != generation
            ):
                raise PermissionError("stale recovery generation")
            ApplyCoordinator(self.store, "standalone").recover(task_id)
