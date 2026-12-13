"""Stage 13 bridge from task state changes to the signed audit ledger."""

from __future__ import annotations

from pathlib import Path
from threading import Lock

from .audit_ledger import AuditLedger, load_or_create_ledger_key
from .runtime import TaskState

LEDGER_ORDER: tuple[str, ...] = ("Pending", "Approved", "Running", "Completed")
LEDGER_TARGETS: frozenset[str] = frozenset((*LEDGER_ORDER, "Failed"))

_TASK_STATE_TO_LEDGER: dict[TaskState, str] = {
    TaskState.RECEIVED: "Pending",
    TaskState.POLICY_CHECKED: "Approved",
    TaskState.AWAITING_APPROVAL: "Pending",
    TaskState.CONTEXT_BUILT: "Approved",
    TaskState.PLANNED: "Running",
    TaskState.EDITING: "Running",
    TaskState.OBSERVING: "Running",
    TaskState.VERIFYING: "Running",
    TaskState.REVIEWING: "Running",
    TaskState.REPAIRING: "Running",
    TaskState.SUCCEEDED: "Completed",
    TaskState.FAILED: "Failed",
    TaskState.CANCELLED: "Failed",
    TaskState.BLOCKED: "Failed",
}


def ledger_key_path(path: Path) -> Path:
    """Resolve the signing-key sibling used by the runtime receipt writer."""
    if path.name.endswith(".sqlite3"):
        stripped = path.with_name(path.name.removesuffix(".sqlite3") + ".ed25519")
        if stripped.exists():
            return stripped
    return path.with_name(path.name + ".ed25519")


def ledger_state_for_task_state(state: TaskState) -> str | None:
    return _TASK_STATE_TO_LEDGER.get(state)


def _missing_states(current: str | None, target: str) -> tuple[str, ...]:
    if target not in LEDGER_TARGETS:
        raise ValueError("invalid audit ledger target state")
    if target == "Failed":
        if current is None:
            return ("Pending", "Failed")
        if current in {"Pending", "Approved", "Running"}:
            return ("Failed",)
        return ()
    if current == "Failed":
        return ()
    start = -1 if current is None else LEDGER_ORDER.index(current)
    end = LEDGER_ORDER.index(target)
    if current == "Completed" or end <= start:
        return ()
    return LEDGER_ORDER[start + 1 : end + 1]


class LedgerTransitionBridge:
    """Append idempotent signed task transitions; safe across CLI/API/worker processes."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = Lock()

    def _open(self) -> AuditLedger:
        return AuditLedger(
            self.path, load_or_create_ledger_key(ledger_key_path(self.path)), "sovereign"
        )

    def record(self, task_id: str, target: str) -> None:
        with self._lock:
            ledger = self._open()
            try:
                current = ledger.task_state(task_id)
                for state in _missing_states(current, target):
                    ledger.task(f"stage13:task:{task_id}:{state}", task_id, state)
            finally:
                ledger.close()

    def record_task_change(
        self, task_id: str, previous: TaskState | None, current: TaskState
    ) -> None:
        del previous
        target = ledger_state_for_task_state(current)
        if target is not None:
            self.record(task_id, target)

    def verify(self) -> int:
        with self._lock:
            ledger = self._open()
            try:
                ledger.verify()
                return len(ledger.safe_records())
            finally:
                ledger.close()

    def records(self) -> tuple[dict[str, object], ...]:
        with self._lock:
            ledger = self._open()
            try:
                return ledger.safe_records()
            finally:
                ledger.close()
