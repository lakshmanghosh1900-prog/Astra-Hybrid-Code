"""W9.7 tenant/identity local partitions, request fencing, wipe and durable queue.

Local SQLite partitions are named ``astra_{tenant}_{identity}.db`` and carry
immutable scope metadata; opening a partition with a different scope fails
closed. Request fencing rejects stale callbacks after a scope switch or wipe.
The durable offline queue survives process/device restart, keeps stable
idempotency keys, drains FIFO with 401/403/422 terminal classification, opens a
circuit breaker after retryable failures and quarantines stale writes for
explicit confirmation. Release, Stage 17 and production flags stay ``False``.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal, Self, cast

from pydantic import Field, model_validator

from .discovery import Contract
from .mobile_generation import (
    MAX_QUEUE_WRITES,
    MAX_WRITE_ATTEMPTS,
    WIPE_SEQUENCE,
    MobileIdentityScope,
    MobileScopeError,
    OfflineQueue,
    QuarantineRecord,
    QueuedWrite,
    ScopedEntry,
    SessionWipePlan,
    WipeStep,
    classify_status,
    local_store_name,
)
from .mobile_session import SecureStorageAdapter

SCHEMA_VERSION = 1
DEFAULT_FAILURE_THRESHOLD = 3
DEFAULT_COOLDOWN_SECONDS = 30
MAX_COOLDOWN_SECONDS = 3_600


class SessionWipeError(RuntimeError):
    """A wipe stopped at a failed step; no further step was executed."""

    def __init__(self, execution: WipeExecution) -> None:
        super().__init__("wipe_step_failed")
        self.execution = execution


def _connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path, timeout=30.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def _ensure_scope_meta(
    connection: sqlite3.Connection,
    scope: MobileIdentityScope,
    contract_version: str,
) -> None:
    connection.execute(
        "CREATE TABLE IF NOT EXISTS partition_meta ("
        "id INTEGER PRIMARY KEY CHECK (id = 1), "
        "tenant_id TEXT NOT NULL, identity_id TEXT NOT NULL, "
        "contract_version TEXT NOT NULL, schema_version INTEGER NOT NULL)"
    )
    row = connection.execute(
        "SELECT tenant_id, identity_id, contract_version, schema_version "
        "FROM partition_meta WHERE id = 1"
    ).fetchone()
    if row is None:
        connection.execute(
            "INSERT INTO partition_meta "
            "(id, tenant_id, identity_id, contract_version, schema_version) "
            "VALUES (1, ?, ?, ?, ?)",
            (scope.tenant, scope.identity, contract_version, SCHEMA_VERSION),
        )
        connection.commit()
        return
    if (
        row["tenant_id"] != scope.tenant
        or row["identity_id"] != scope.identity
        or row["contract_version"] != contract_version
        or row["schema_version"] != SCHEMA_VERSION
    ):
        raise MobileScopeError("partition_scope_mismatch")


def _check_scope(actual: MobileIdentityScope, expected: MobileIdentityScope) -> None:
    if actual != expected:
        raise MobileScopeError("cross_tenant_access")


class TenantPartition:
    """One tenant/identity SQLite partition with scope checks and fencing."""

    def __init__(
        self,
        path: Path,
        scope: MobileIdentityScope,
        *,
        contract_version: str = "v1",
    ) -> None:
        self.path = path
        self.scope = scope
        self.contract_version = contract_version
        self._connection = _connect(path)
        try:
            _ensure_scope_meta(self._connection, scope, contract_version)
            self._connection.execute(
                "CREATE TABLE IF NOT EXISTS cache_entries ("
                "cache_key TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, "
                "identity_id TEXT NOT NULL, contract_version TEXT NOT NULL, "
                "value_digest TEXT NOT NULL, fence INTEGER NOT NULL)"
            )
            self._connection.execute(
                "CREATE TABLE IF NOT EXISTS fence_state ("
                "id INTEGER PRIMARY KEY CHECK (id = 1), generation INTEGER NOT NULL)"
            )
            self._connection.execute(
                "INSERT OR IGNORE INTO fence_state (id, generation) VALUES (1, 0)"
            )
            self._connection.commit()
        except Exception:
            self._connection.close()
            raise

    def _verify(self, scope: MobileIdentityScope) -> None:
        _check_scope(scope, self.scope)

    def put_cache(
        self,
        scope: MobileIdentityScope,
        key: str,
        value_digest: str,
        *,
        contract_version: str = "v1",
        fence_generation: int | None = None,
    ) -> None:
        self._verify(scope)
        if contract_version != self.contract_version:
            raise MobileScopeError("contract_version_mismatch")
        if fence_generation is not None:
            self.require_fence(scope, fence_generation)
        generation = self.fence_generation(scope)
        self._connection.execute(
            "INSERT INTO cache_entries "
            "(cache_key, tenant_id, identity_id, contract_version, value_digest, fence) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(cache_key) DO UPDATE SET "
            "tenant_id=excluded.tenant_id, identity_id=excluded.identity_id, "
            "contract_version=excluded.contract_version, "
            "value_digest=excluded.value_digest, fence=excluded.fence",
            (
                key,
                self.scope.tenant,
                self.scope.identity,
                contract_version,
                value_digest,
                generation,
            ),
        )
        self._connection.commit()

    def get_cache(
        self,
        scope: MobileIdentityScope,
        key: str,
        *,
        fence_generation: int | None = None,
    ) -> str | None:
        self._verify(scope)
        if fence_generation is not None:
            self.require_fence(scope, fence_generation)
        row = self._connection.execute(
            "SELECT tenant_id, identity_id, contract_version, value_digest "
            "FROM cache_entries WHERE cache_key = ?",
            (key,),
        ).fetchone()
        if row is None:
            return None
        if (
            row["tenant_id"] != self.scope.tenant
            or row["identity_id"] != self.scope.identity
            or row["contract_version"] != self.contract_version
        ):
            raise MobileScopeError("cross_tenant_cache_entry")
        return str(row["value_digest"])

    def clear_cache(self, scope: MobileIdentityScope) -> int:
        self._verify(scope)
        cursor = self._connection.execute(
            "DELETE FROM cache_entries WHERE tenant_id = ? AND identity_id = ?",
            (self.scope.tenant, self.scope.identity),
        )
        self._connection.commit()
        return int(cursor.rowcount)

    def fence_generation(self, scope: MobileIdentityScope) -> int:
        self._verify(scope)
        row = self._connection.execute("SELECT generation FROM fence_state WHERE id = 1").fetchone()
        if row is None:
            raise MobileScopeError("fence_state_missing")
        return int(row["generation"])

    def advance_fence(self, scope: MobileIdentityScope) -> int:
        self._verify(scope)
        cursor = self._connection.execute(
            "UPDATE fence_state SET generation = generation + 1 WHERE id = 1"
        )
        self._connection.commit()
        if cursor.rowcount != 1:
            raise MobileScopeError("fence_state_missing")
        return self.fence_generation(scope)

    def require_fence(self, scope: MobileIdentityScope, generation: int) -> None:
        self._verify(scope)
        if self.fence_generation(scope) != generation:
            raise MobileScopeError("stale_request_fence")

    def close(self) -> None:
        self._connection.close()


def open_partition(
    scope: MobileIdentityScope, root: Path, *, contract_version: str = "v1"
) -> TenantPartition:
    """Open or create the scoped local partition; cross-scope reuse fails closed."""
    root.mkdir(parents=True, exist_ok=True)
    path = root / local_store_name(scope)
    return TenantPartition(path, scope, contract_version=contract_version)


class WipeExecution(Contract):
    """Recorded result of an ordered session wipe; never an authorization."""

    previous: MobileIdentityScope
    next: MobileIdentityScope
    executed_steps: tuple[WipeStep, ...] = Field(default=(), max_length=16)
    completed: bool
    failed_step: WipeStep | None = None
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.completed and self.failed_step is not None:
            raise ValueError("completed_wipe_cannot_fail")
        if not self.completed and self.failed_step is None:
            raise ValueError("failed_wipe_requires_failed_step")
        return self


def execute_session_wipe(
    plan: SessionWipePlan,
    handlers: Mapping[WipeStep, Callable[[], None]],
) -> WipeExecution:
    """Execute preflight-validated wipe steps in the fixed order, stopping on failure."""
    missing = tuple(step for step in WIPE_SEQUENCE if step not in handlers)
    if missing:
        raise MobileScopeError(f"wipe_handler_missing:{missing[0]}")
    executed: list[WipeStep] = []
    for step in plan.steps:
        try:
            handlers[step]()
        except Exception as exc:
            raise SessionWipeError(
                WipeExecution(
                    previous=plan.previous,
                    next=plan.next,
                    executed_steps=tuple(executed),
                    completed=False,
                    failed_step=step,
                )
            ) from exc
        executed.append(step)
    return WipeExecution(
        previous=plan.previous,
        next=plan.next,
        executed_steps=tuple(executed),
        completed=True,
    )


class LocalSessionWiper:
    """Concrete ordered wipe for tokens, caches, partition and quarantine."""

    def __init__(
        self,
        root: Path,
        storage: SecureStorageAdapter,
        *,
        stop_network: Callable[[], None],
        clear_memory: Callable[[], None],
    ) -> None:
        self.root = root
        self.storage = storage
        self._stop_network = stop_network
        self._clear_memory = clear_memory

    def _snapshot_queue(self, plan: SessionWipePlan) -> tuple[ScopedEntry, ...]:
        path = self.root / local_store_name(plan.previous)
        if not path.exists():
            return ()
        queue = DurableOfflineQueue(path, plan.previous)
        try:
            writes = queue.pending(plan.previous)
        finally:
            queue.close()
        return tuple(
            ScopedEntry(
                surface="offline_queue",
                identity=write.identity,
                tenant=write.tenant,
                entry_digest=write.payload_digest,
            )
            for write in writes
        )

    def _reset_app_state(self, plan: SessionWipePlan) -> None:
        path = self.root / local_store_name(plan.previous)
        for candidate in (
            path,
            path.with_name(path.name + "-wal"),
            path.with_name(path.name + "-shm"),
        ):
            if candidate.exists():
                candidate.unlink()

    def wipe(self, plan: SessionWipePlan) -> tuple[WipeExecution, QuarantineRecord]:
        stale = self._snapshot_queue(plan)
        quarantine = QuarantineRecord(active=plan.next, quarantined=stale)

        def stop_network() -> None:
            self._stop_network()

        def delete_tokens() -> None:
            self.storage.clear_scope(plan.previous)

        def clear_memory() -> None:
            self._clear_memory()

        def clear_local() -> None:
            path = self.root / local_store_name(plan.previous)
            if path.exists():
                partition = TenantPartition(path, plan.previous)
                try:
                    partition.clear_cache(plan.previous)
                    partition.advance_fence(plan.previous)
                finally:
                    partition.close()

        def reset_state() -> None:
            self._reset_app_state(plan)

        def quarantine_queue() -> None:
            # Snapshot was taken before reset; queued writes are never replayed across scopes.
            if len(quarantine.quarantined) > MAX_QUEUE_WRITES:
                raise MobileScopeError("quarantine_overflow")

        execution = execute_session_wipe(
            plan,
            {
                "stop_network_sync": stop_network,
                "delete_session_tokens": delete_tokens,
                "clear_memory_cache": clear_memory,
                "clear_local_cache": clear_local,
                "reset_app_state": reset_state,
                "quarantine_offline_queue": quarantine_queue,
            },
        )
        return execution, quarantine


class CircuitBreakerConfig(Contract):
    failure_threshold: int = Field(default=DEFAULT_FAILURE_THRESHOLD, ge=1, le=100, strict=True)
    cooldown_seconds: int = Field(
        default=DEFAULT_COOLDOWN_SECONDS, ge=1, le=MAX_COOLDOWN_SECONDS, strict=True
    )


class CircuitState(Contract):
    state: Literal["closed", "open", "half_open"] = "closed"
    failures: int = Field(default=0, ge=0, le=1_000, strict=True)
    next_retry_at: datetime | None = None
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class DurableDrainResult(Contract):
    """Outcome of one durable FIFO drain including circuit breaker state."""

    applied: tuple[str, ...] = Field(default=(), max_length=MAX_QUEUE_WRITES)
    queue_pending: int = Field(ge=0, le=MAX_QUEUE_WRITES, strict=True)
    terminal_failure: str | None = None
    retry_stopped: str | None = None
    circuit_state: Literal["closed", "open", "half_open"] = "closed"
    circuit_opened: bool = False
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def exclusive(self) -> Self:
        if self.terminal_failure is not None and self.retry_stopped is not None:
            raise ValueError("ambiguous_drain_result")
        return self


class DurableOfflineQueue:
    """SQLite-backed FIFO queue for one tenant/identity partition."""

    def __init__(
        self,
        path: Path,
        scope: MobileIdentityScope,
        *,
        contract_version: str = "v1",
        circuit: CircuitBreakerConfig | None = None,
        now: datetime | None = None,
    ) -> None:
        self.path = path
        self.scope = scope
        self.contract_version = contract_version
        self.circuit = circuit or CircuitBreakerConfig()
        self._connection = _connect(path)
        try:
            _ensure_scope_meta(self._connection, scope, contract_version)
            self._connection.execute(
                "CREATE TABLE IF NOT EXISTS queue_writes ("
                "operation_id TEXT PRIMARY KEY, method TEXT NOT NULL, path TEXT NOT NULL, "
                "payload_digest TEXT NOT NULL, identity TEXT NOT NULL, tenant TEXT NOT NULL, "
                "contract_version TEXT NOT NULL, client_sequence_id INTEGER NOT NULL, "
                "attempts INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL, seq INTEGER NOT NULL)"
            )
            self._connection.execute(
                "CREATE TABLE IF NOT EXISTS quarantined_writes ("
                "operation_id TEXT PRIMARY KEY, method TEXT NOT NULL, path TEXT NOT NULL, "
                "payload_digest TEXT NOT NULL, identity TEXT NOT NULL, tenant TEXT NOT NULL, "
                "contract_version TEXT NOT NULL, client_sequence_id INTEGER NOT NULL, "
                "attempts INTEGER NOT NULL, state TEXT NOT NULL, "
                "quarantined_at TEXT NOT NULL)"
            )
            self._connection.execute(
                "CREATE TABLE IF NOT EXISTS circuit_breaker ("
                "id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL, "
                "failures INTEGER NOT NULL, opened_at TEXT, next_retry_at TEXT)"
            )
            self._connection.execute(
                "INSERT OR IGNORE INTO circuit_breaker "
                "(id, state, failures, opened_at, next_retry_at) "
                "VALUES (1, 'closed', 0, NULL, NULL)"
            )
            self._connection.commit()
            del now
        except Exception:
            self._connection.close()
            raise

    def close(self) -> None:
        self._connection.close()

    def _verify(self, scope: MobileIdentityScope) -> None:
        if scope != self.scope:
            raise MobileScopeError("cross_scope_write")

    def _row_to_write(self, row: sqlite3.Row) -> QueuedWrite:
        return QueuedWrite(
            operation_id=str(row["operation_id"]),
            method=row["method"],
            path=str(row["path"]),
            payload_digest=str(row["payload_digest"]),
            identity=str(row["identity"]),
            tenant=str(row["tenant"]),
            contract_version=str(row["contract_version"]),
            client_sequence_id=int(row["client_sequence_id"]),
            attempts=int(row["attempts"]),
            state=row["state"],
        )

    def enqueue(self, write: QueuedWrite) -> QueuedWrite:
        self._verify(write_scope(write))
        existing = self._connection.execute(
            "SELECT * FROM queue_writes WHERE operation_id = ?",
            (write.operation_id,),
        ).fetchone()
        if existing is not None:
            existing_write = self._row_to_write(existing)
            if existing_write.same_operation(write):
                return existing_write
            raise MobileScopeError("operation_id_conflict")
        count = int(
            self._connection.execute("SELECT COUNT(*) AS total FROM queue_writes").fetchone()[
                "total"
            ]
        )
        if count >= MAX_QUEUE_WRITES:
            raise MobileScopeError("queue_full")
        next_seq = int(
            self._connection.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM queue_writes"
            ).fetchone()["next"]
        )
        self._connection.execute(
            "INSERT INTO queue_writes "
            "(operation_id, method, path, payload_digest, identity, tenant, "
            "contract_version, client_sequence_id, attempts, state, seq) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 'PENDING', ?)",
            (
                write.operation_id,
                write.method,
                write.path,
                write.payload_digest,
                write.identity,
                write.tenant,
                write.contract_version,
                write.client_sequence_id,
                next_seq,
            ),
        )
        self._connection.commit()
        return write

    def enqueue_many(self, writes: tuple[QueuedWrite, ...]) -> None:
        for write in writes:
            self.enqueue(write)

    def pending(self, active: MobileIdentityScope) -> tuple[QueuedWrite, ...]:
        if active != self.scope:
            raise MobileScopeError("cross_identity_replay")
        rows = self._connection.execute(
            "SELECT * FROM queue_writes WHERE state = 'PENDING' ORDER BY seq"
        ).fetchall()
        return tuple(self._row_to_write(row) for row in rows)

    def all_writes(self) -> tuple[QueuedWrite, ...]:
        rows = self._connection.execute("SELECT * FROM queue_writes ORDER BY seq").fetchall()
        return tuple(self._row_to_write(row) for row in rows)

    def acknowledge(self, operation_id: str) -> None:
        cursor = self._connection.execute(
            "DELETE FROM queue_writes WHERE operation_id = ?", (operation_id,)
        )
        self._connection.commit()
        if cursor.rowcount != 1:
            raise MobileScopeError("unknown_operation")

    def mark_terminal(self, operation_id: str) -> None:
        row = self._connection.execute(
            "SELECT state FROM queue_writes WHERE operation_id = ?", (operation_id,)
        ).fetchone()
        if row is None:
            raise MobileScopeError("unknown_operation")
        if row["state"] == "FAILED_TERMINAL":
            raise MobileScopeError("write_terminal")
        self._connection.execute(
            "UPDATE queue_writes SET state = 'FAILED_TERMINAL' WHERE operation_id = ?",
            (operation_id,),
        )
        self._connection.commit()

    def record_attempt(self, operation_id: str) -> int:
        row = self._connection.execute(
            "SELECT state, attempts FROM queue_writes WHERE operation_id = ?",
            (operation_id,),
        ).fetchone()
        if row is None:
            raise MobileScopeError("unknown_operation")
        if row["state"] == "FAILED_TERMINAL":
            raise MobileScopeError("write_terminal")
        attempts = int(row["attempts"])
        if attempts >= MAX_WRITE_ATTEMPTS:
            raise MobileScopeError("attempts_exhausted")
        updated = attempts + 1
        self._connection.execute(
            "UPDATE queue_writes SET attempts = ? WHERE operation_id = ?",
            (updated, operation_id),
        )
        self._connection.commit()
        return updated

    def to_contract_queue(self) -> OfflineQueue:
        return OfflineQueue(scope=self.scope, writes=self.all_writes())

    def circuit_state(self, now: datetime) -> CircuitState:
        current = _aware(now)
        row = self._connection.execute(
            "SELECT state, failures, opened_at, next_retry_at FROM circuit_breaker WHERE id = 1"
        ).fetchone()
        if row is None:
            return CircuitState()
        state = str(row["state"])
        failures = int(row["failures"])
        retry_at = (
            datetime.fromisoformat(str(row["next_retry_at"]))
            if row["next_retry_at"] is not None
            else None
        )
        if state == "open" and retry_at is not None and current >= retry_at:
            state = "half_open"
            self._connection.execute("UPDATE circuit_breaker SET state = 'half_open' WHERE id = 1")
            self._connection.commit()
        state_value = cast(Literal["closed", "open", "half_open"], state)
        return CircuitState(state=state_value, failures=failures, next_retry_at=retry_at)

    def _set_circuit(
        self,
        state: Literal["closed", "open", "half_open"],
        failures: int,
        *,
        opened_at: datetime | None = None,
        next_retry_at: datetime | None = None,
    ) -> None:
        self._connection.execute(
            "UPDATE circuit_breaker SET state = ?, failures = ?, opened_at = ?, "
            "next_retry_at = ? WHERE id = 1",
            (
                state,
                failures,
                opened_at.isoformat() if opened_at is not None else None,
                next_retry_at.isoformat() if next_retry_at is not None else None,
            ),
        )
        self._connection.commit()

    def _retryable_failure(
        self, now: datetime
    ) -> tuple[Literal["closed", "open", "half_open"], bool]:
        current = _aware(now)
        status = self.circuit_state(current)
        failures = status.failures + 1
        if status.state == "half_open" or failures >= self.circuit.failure_threshold:
            next_retry = current + timedelta(seconds=self.circuit.cooldown_seconds)
            self._set_circuit("open", failures, opened_at=current, next_retry_at=next_retry)
            return "open", True
        self._set_circuit("closed", failures)
        return "closed", False

    def drain(self, status_codes: tuple[int, ...], *, now: datetime) -> DurableDrainResult:
        """Drain FIFO statuses with circuit breaker and terminal classification."""
        current = _aware(now)
        status = self.circuit_state(current)
        pending = self.pending(self.scope)
        if status.state == "open":
            return DurableDrainResult(
                queue_pending=len(pending),
                retry_stopped=pending[0].operation_id if pending else None,
                circuit_state="open",
            )
        circuit_state: Literal["closed", "open", "half_open"] = status.state
        applied: list[str] = []
        terminal: str | None = None
        retry_stopped: str | None = None
        opened = False
        for status_code in status_codes:
            pending = self.pending(self.scope)
            if not pending:
                break
            head = pending[0]
            disposition = classify_status(status_code)
            if disposition == "success":
                self.acknowledge(head.operation_id)
                self._set_circuit("closed", 0)
                circuit_state = "closed"
                applied.append(head.operation_id)
            elif disposition == "terminal":
                self.mark_terminal(head.operation_id)
                terminal = head.operation_id
                break
            else:
                self.record_attempt(head.operation_id)
                circuit_state, just_opened = self._retryable_failure(current)
                opened = opened or just_opened
                retry_stopped = head.operation_id
                break
        remaining = len(self.pending(self.scope))
        return DurableDrainResult(
            applied=tuple(applied),
            queue_pending=remaining,
            terminal_failure=terminal,
            retry_stopped=retry_stopped,
            circuit_state=circuit_state,
            circuit_opened=opened,
        )

    def quarantine_for_switch(
        self,
        previous: MobileIdentityScope,
        next_scope: MobileIdentityScope,
    ) -> QuarantineRecord:
        """Move pending writes into quarantine; never replay under the new scope."""
        if previous != self.scope:
            raise MobileScopeError("cross_scope_write")
        rows = self._connection.execute("SELECT * FROM queue_writes ORDER BY seq").fetchall()
        entries = tuple(
            ScopedEntry(
                surface="offline_queue",
                identity=str(row["identity"]),
                tenant=str(row["tenant"]),
                entry_digest=str(row["payload_digest"]),
            )
            for row in rows
        )
        stamp = datetime.now(UTC).isoformat()
        for row in rows:
            self._connection.execute(
                "INSERT OR REPLACE INTO quarantined_writes "
                "(operation_id, method, path, payload_digest, identity, tenant, "
                "contract_version, client_sequence_id, attempts, state, quarantined_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    row["operation_id"],
                    row["method"],
                    row["path"],
                    row["payload_digest"],
                    row["identity"],
                    row["tenant"],
                    row["contract_version"],
                    row["client_sequence_id"],
                    row["attempts"],
                    row["state"],
                    stamp,
                ),
            )
        self._connection.execute("DELETE FROM queue_writes")
        self._connection.commit()
        return QuarantineRecord(active=next_scope, quarantined=entries)

    def quarantined_count(self) -> int:
        row = self._connection.execute(
            "SELECT COUNT(*) AS total FROM quarantined_writes"
        ).fetchone()
        return int(row["total"]) if row is not None else 0

    def resolve_quarantine(self, *, confirm: bool) -> int:
        """Drop quarantined writes only after explicit confirmation."""
        if not confirm:
            return 0
        cursor = self._connection.execute("DELETE FROM quarantined_writes")
        self._connection.commit()
        return int(cursor.rowcount)


def write_scope(write: QueuedWrite) -> MobileIdentityScope:
    return MobileIdentityScope(identity=write.identity, tenant=write.tenant)


def _aware(now: datetime) -> datetime:
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


__all__ = [
    "DEFAULT_COOLDOWN_SECONDS",
    "DEFAULT_FAILURE_THRESHOLD",
    "SCHEMA_VERSION",
    "CircuitBreakerConfig",
    "CircuitState",
    "DurableDrainResult",
    "DurableOfflineQueue",
    "LocalSessionWiper",
    "SessionWipeError",
    "TenantPartition",
    "WipeExecution",
    "execute_session_wipe",
    "open_partition",
    "write_scope",
]
