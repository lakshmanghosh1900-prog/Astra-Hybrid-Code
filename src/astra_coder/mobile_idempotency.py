"""W9.7 server-side idempotency reservation, conflict detection and replay.

Reservations are uniquely scoped by tenant, identity, operation and
Idempotency-Key in SQLite with an atomic ``BEGIN IMMEDIATE`` reservation.
A matching request replays the original stored response; a different request
payload for the same key fails closed with a conflict. State survives process
restart and is re-authorized by the API on every request. No function
authorizes release, Stage 17, production deployment or publication.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Literal

from pydantic import model_validator

from .discovery import Contract, Text
from .mobile_generation import MobileScopeError
from .synthesis import Digest

IDEMPOTENCY_SCHEMA_VERSION = 1
MAX_IDEMPOTENCY_KEY_LENGTH = 128
MAX_RESPONSE_BYTES = 32_768
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
_OPERATION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_RESPONSE_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class IdempotencyConflict(ValueError):
    """Same idempotency key used for a conflicting or in-progress request."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def operation_request_digest(operation: str, payload_digest: str) -> str:
    """Stable request digest binding operation and payload digest."""
    material = f"{operation}\x1f{payload_digest}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class IdempotencyScope(Contract):
    tenant_id: Text
    identity_id: Text
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


def require_scope_match(actor_scope: IdempotencyScope, requested: IdempotencyScope) -> None:
    """Re-authorize that a request scope matches the authenticated principal scope."""
    if (
        actor_scope.tenant_id != requested.tenant_id
        or actor_scope.identity_id != requested.identity_id
    ):
        raise MobileScopeError("cross_tenant_request")


class IdempotencyRecord(Contract):
    tenant_id: Text
    identity_id: Text
    operation: Text
    idempotency_key: Text
    request_digest: Digest
    response_digest: Digest
    status: Literal["in_progress", "completed"]
    created_at: datetime
    updated_at: datetime
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class IdempotencyOutcome(Contract):
    replayed: bool
    record: IdempotencyRecord
    response_json: Text
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def response_digest_matches(self) -> IdempotencyOutcome:
        digest = hashlib.sha256(self.response_json.encode("utf-8")).hexdigest()
        if digest != self.record.response_digest:
            raise ValueError("response_digest_mismatch")
        return self


def _canonical_response(response: dict[str, object]) -> str:
    encoded = json.dumps(
        response,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    if len(encoded.encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise IdempotencyConflict("response_too_large")
    return encoded


def _timestamp(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class ServerIdempotencyStore:
    """Durable SQLite idempotency store for mobile/backend write operations."""

    def __init__(self, db_path: Path | str) -> None:
        if isinstance(db_path, Path):
            db_path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._lock = Lock()
        self._migrate()

    def _migrate(self) -> None:
        with self._lock:
            self._connection.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "component TEXT PRIMARY KEY, version INTEGER NOT NULL)"
            )
            self._connection.execute(
                "CREATE TABLE IF NOT EXISTS mobile_idempotency ("
                "tenant_id TEXT NOT NULL, identity_id TEXT NOT NULL, "
                "operation TEXT NOT NULL, idempotency_key TEXT NOT NULL, "
                "request_digest TEXT NOT NULL, response_json TEXT, "
                "response_digest TEXT, status TEXT NOT NULL, "
                "created_at TEXT NOT NULL, updated_at TEXT NOT NULL, "
                "PRIMARY KEY (tenant_id, identity_id, operation, idempotency_key))"
            )
            self._connection.execute(
                "INSERT INTO schema_migrations (component, version) "
                "VALUES ('mobile_idempotency', ?) "
                "ON CONFLICT(component) DO UPDATE SET version = excluded.version",
                (IDEMPOTENCY_SCHEMA_VERSION,),
            )
            self._connection.commit()

    def schema_version(self) -> int:
        row = self._connection.execute(
            "SELECT version FROM schema_migrations WHERE component = 'mobile_idempotency'"
        ).fetchone()
        return int(row["version"]) if row is not None else 0

    def close(self) -> None:
        self._connection.close()

    @staticmethod
    def _validate_key(idempotency_key: str) -> None:
        if len(idempotency_key) > MAX_IDEMPOTENCY_KEY_LENGTH or not _IDEMPOTENCY_KEY.fullmatch(
            idempotency_key
        ):
            raise MobileScopeError("invalid_idempotency_key")

    @staticmethod
    def _validate_operation(operation: str) -> None:
        if not _OPERATION.fullmatch(operation):
            raise MobileScopeError("invalid_mobile_operation")

    def _record_from_row(self, row: sqlite3.Row) -> IdempotencyRecord:
        return IdempotencyRecord(
            tenant_id=str(row["tenant_id"]),
            identity_id=str(row["identity_id"]),
            operation=str(row["operation"]),
            idempotency_key=str(row["idempotency_key"]),
            request_digest=str(row["request_digest"]),
            response_digest=str(row["response_digest"]),
            status=row["status"],
            created_at=datetime.fromisoformat(str(row["created_at"])),
            updated_at=datetime.fromisoformat(str(row["updated_at"])),
        )

    def lookup(
        self,
        scope: IdempotencyScope,
        operation: str,
        idempotency_key: str,
    ) -> IdempotencyRecord | None:
        self._validate_operation(operation)
        self._validate_key(idempotency_key)
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM mobile_idempotency WHERE tenant_id = ? AND identity_id = ? "
                "AND operation = ? AND idempotency_key = ?",
                (scope.tenant_id, scope.identity_id, operation, idempotency_key),
            ).fetchone()
        if row is None or row["status"] != "completed":
            return None
        return self._record_from_row(row)

    def execute(
        self,
        scope: IdempotencyScope,
        operation: str,
        idempotency_key: str,
        request_digest: str,
        handler: Callable[[], dict[str, object]],
        *,
        now: datetime | None = None,
    ) -> IdempotencyOutcome:
        """Atomically reserve, execute once and persist the original response."""
        self._validate_operation(operation)
        self._validate_key(idempotency_key)
        if not _RESPONSE_DIGEST.fullmatch(request_digest):
            raise MobileScopeError("invalid_request_digest")
        current = _timestamp(now)
        with self._lock:
            connection = self._connection
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM mobile_idempotency WHERE tenant_id = ? AND identity_id = ? "
                    "AND operation = ? AND idempotency_key = ?",
                    (scope.tenant_id, scope.identity_id, operation, idempotency_key),
                ).fetchone()
                if row is not None:
                    if str(row["request_digest"]) != request_digest:
                        connection.rollback()
                        raise IdempotencyConflict("payload_digest_conflict")
                    if row["status"] != "completed":
                        connection.rollback()
                        raise IdempotencyConflict("operation_in_progress")
                    record = self._record_from_row(row)
                    response_json = str(row["response_json"])
                    connection.commit()
                    return IdempotencyOutcome(
                        replayed=True, record=record, response_json=response_json
                    )
                connection.execute(
                    "INSERT INTO mobile_idempotency "
                    "(tenant_id, identity_id, operation, idempotency_key, request_digest, "
                    "response_json, response_digest, status, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, NULL, NULL, 'in_progress', ?, ?)",
                    (
                        scope.tenant_id,
                        scope.identity_id,
                        operation,
                        idempotency_key,
                        request_digest,
                        current.isoformat(),
                        current.isoformat(),
                    ),
                )
                connection.commit()
            except IdempotencyConflict:
                raise
            except sqlite3.Error:
                connection.rollback()
                raise
            try:
                response = handler()
                response_json = _canonical_response(response)
                response_digest = hashlib.sha256(response_json.encode("utf-8")).hexdigest()
                completion_time = _timestamp(None)
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "UPDATE mobile_idempotency SET response_json = ?, response_digest = ?, "
                    "status = 'completed', updated_at = ? WHERE tenant_id = ? AND identity_id = ? "
                    "AND operation = ? AND idempotency_key = ? AND status = 'in_progress'",
                    (
                        response_json,
                        response_digest,
                        completion_time.isoformat(),
                        scope.tenant_id,
                        scope.identity_id,
                        operation,
                        idempotency_key,
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM mobile_idempotency WHERE tenant_id = ? AND identity_id = ? "
                    "AND operation = ? AND idempotency_key = ?",
                    (scope.tenant_id, scope.identity_id, operation, idempotency_key),
                ).fetchone()
                connection.commit()
            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                connection.execute(
                    "DELETE FROM mobile_idempotency WHERE tenant_id = ? AND identity_id = ? "
                    "AND operation = ? AND idempotency_key = ? AND status = 'in_progress'",
                    (scope.tenant_id, scope.identity_id, operation, idempotency_key),
                )
                connection.commit()
                raise
            if row is None:
                raise IdempotencyConflict("reservation_lost")
            record = self._record_from_row(row)
            return IdempotencyOutcome(replayed=False, record=record, response_json=response_json)


def idempotency_scope(tenant_id: str, identity_id: str) -> IdempotencyScope:
    return IdempotencyScope(tenant_id=tenant_id, identity_id=identity_id)


__all__ = [
    "IDEMPOTENCY_SCHEMA_VERSION",
    "MAX_IDEMPOTENCY_KEY_LENGTH",
    "IdempotencyConflict",
    "IdempotencyOutcome",
    "IdempotencyRecord",
    "IdempotencyScope",
    "ServerIdempotencyStore",
    "idempotency_scope",
    "operation_request_digest",
    "require_scope_match",
]
