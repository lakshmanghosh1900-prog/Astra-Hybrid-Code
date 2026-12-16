"""W9.7 secure session storage adapters and token lifecycle contracts.

Android bindings use Android Keystore + EncryptedSharedPreferences and iOS
bindings use Keychain; this module defines the reference adapters and lifecycle
used by backend contract tests and mock fail-closed storage behavior. Keys are
always namespaced by tenant and identity. Only token digests are stored in
serialized records; raw token material never enters logs or audit metadata.
No function authorizes release, Stage 17, production deployment or publication.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock
from typing import Literal, Protocol

from pydantic import Field, model_validator

from .discovery import Contract
from .mobile_generation import MobileIdentityScope, MobileScopeError, secure_storage_key
from .synthesis import Digest

SESSION_STORAGE_KEY = "session_token"
MAX_SESSION_TTL_SECONDS = 86_400
MIN_SESSION_TTL_SECONDS = 1


class SecureStorageError(RuntimeError):
    """Secure storage failed closed; callers must not continue with stale state."""


class KeyValueBackend(Protocol):
    """Minimal platform storage backend (secure element in native adapters)."""

    def get(self, key: str) -> str | None: ...

    def set(self, key: str, value: str) -> None: ...

    def delete(self, key: str) -> None: ...

    def keys(self, prefix: str) -> tuple[str, ...]: ...


class InMemoryKeyValueBackend:
    """Deterministic in-memory backend used for contract and fail-closed tests."""

    def __init__(self) -> None:
        self._values: dict[str, str] = {}
        self._lock = Lock()

    def get(self, key: str) -> str | None:
        with self._lock:
            return self._values.get(key)

    def set(self, key: str, value: str) -> None:
        with self._lock:
            self._values[key] = value

    def delete(self, key: str) -> None:
        with self._lock:
            self._values.pop(key, None)

    def keys(self, prefix: str) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(key for key in self._values if key.startswith(prefix)))


class JsonFileKeyValueBackend:
    """Durable file backend; corrupt or unreadable state fails closed."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = Lock()

    def _load(self) -> dict[str, str]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SecureStorageError("secure_storage_corrupt") from exc
        if not isinstance(data, dict) or any(
            not isinstance(key, str) or not isinstance(value, str) for key, value in data.items()
        ):
            raise SecureStorageError("secure_storage_corrupt")
        return data

    def _save(self, values: dict[str, str]) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_name(self.path.name + ".tmp")
            temporary.write_text(
                json.dumps(values, sort_keys=True, separators=(",", ":")), encoding="utf-8"
            )
            temporary.replace(self.path)
        except OSError as exc:
            raise SecureStorageError("secure_storage_write_failed") from exc

    def get(self, key: str) -> str | None:
        with self._lock:
            return self._load().get(key)

    def set(self, key: str, value: str) -> None:
        with self._lock:
            values = self._load()
            values[key] = value
            self._save(values)

    def delete(self, key: str) -> None:
        with self._lock:
            values = self._load()
            if key in values:
                del values[key]
                self._save(values)

    def keys(self, prefix: str) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(key for key in self._load() if key.startswith(prefix)))


class SecureStorageAdapter(Protocol):
    """Platform secure-storage adapter contract."""

    platform: str
    backend_name: str

    def put(self, key: str, value: str) -> None: ...

    def get(self, key: str) -> str | None: ...

    def delete(self, key: str) -> None: ...

    def clear_scope(self, scope: MobileIdentityScope) -> None: ...


class _BaseSecureStorage:
    platform: str = "android"
    backend_name = "reference"

    def __init__(self, backend: KeyValueBackend, *, available: bool = True) -> None:
        self._backend = backend
        self._available = available

    def _require(self) -> None:
        if not self._available:
            raise SecureStorageError("secure_storage_unavailable")

    def _scope_prefix(self, scope: MobileIdentityScope) -> str:
        return f"astra:{scope.tenant}:{scope.identity}:"

    def put(self, key: str, value: str) -> None:
        self._require()
        try:
            self._backend.set(key, value)
        except SecureStorageError:
            raise
        except (OSError, ValueError) as exc:
            raise SecureStorageError("secure_storage_write_failed") from exc

    def get(self, key: str) -> str | None:
        self._require()
        try:
            return self._backend.get(key)
        except SecureStorageError:
            raise
        except (OSError, ValueError) as exc:
            raise SecureStorageError("secure_storage_read_failed") from exc

    def delete(self, key: str) -> None:
        self._require()
        try:
            self._backend.delete(key)
        except SecureStorageError:
            raise
        except (OSError, ValueError) as exc:
            raise SecureStorageError("secure_storage_delete_failed") from exc

    def clear_scope(self, scope: MobileIdentityScope) -> None:
        """Delete every scoped key; a surviving key fails closed."""
        self._require()
        prefix = self._scope_prefix(scope)
        try:
            keys = self._backend.keys(prefix)
            for key in keys:
                if not key.startswith(prefix):
                    raise SecureStorageError("cross_scope_storage_key")
                self._backend.delete(key)
            remaining = self._backend.keys(prefix)
        except SecureStorageError:
            raise
        except (OSError, ValueError) as exc:
            raise SecureStorageError("secure_storage_clear_failed") from exc
        if remaining:
            raise SecureStorageError("secure_storage_clear_incomplete")


class AndroidKeystoreStorage(_BaseSecureStorage):
    """Android Keystore / EncryptedSharedPreferences adapter contract."""

    platform: str = "android"
    backend_name = "android-keystore-encrypted-shared-preferences"


class IOSKeychainStorage(_BaseSecureStorage):
    """iOS Keychain adapter contract."""

    platform: str = "ios"
    backend_name = "ios-keychain"


def secure_storage_for(
    platform: Literal["android", "ios"],
    backend: KeyValueBackend,
    *,
    available: bool = True,
) -> SecureStorageAdapter:
    if platform == "android":
        return AndroidKeystoreStorage(backend, available=available)
    return IOSKeychainStorage(backend, available=available)


class SessionToken(Contract):
    """Scoped session token metadata; stores only a SHA-256 token digest."""

    scope: MobileIdentityScope
    token_digest: Digest
    issued_at: datetime
    expires_at: datetime
    generation: int = Field(default=1, ge=1, le=1_000_000, strict=True)
    revoked: bool = False
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def valid_window(self) -> SessionToken:
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("timestamp_timezone_required")
        if self.expires_at <= self.issued_at:
            raise ValueError("expiry_must_be_after_issue")
        return self

    def active(self, now: datetime) -> bool:
        return not self.revoked and now < self.expires_at


def _aware(now: datetime) -> datetime:
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _token_digest(token_material: str) -> str:
    if not token_material or len(token_material) > 8_192:
        raise MobileScopeError("invalid_token_material")
    return hashlib.sha256(token_material.encode("utf-8")).hexdigest()


class SecureSessionLifecycle:
    """Issue, validate, rotate and revoke tenant/identity-scoped sessions.

    Storage backend errors always propagate as ``SecureStorageError`` and never
    fall back to unverified cached state.
    """

    def __init__(self, storage: SecureStorageAdapter) -> None:
        self.storage = storage

    def _key(self, scope: MobileIdentityScope) -> str:
        return secure_storage_key(scope, SESSION_STORAGE_KEY)

    def _read(self, scope: MobileIdentityScope) -> SessionToken | None:
        raw = self.storage.get(self._key(scope))
        if raw is None:
            return None
        try:
            record = SessionToken.model_validate_json(raw)
        except ValueError as exc:
            self.storage.delete(self._key(scope))
            raise SecureStorageError("session_record_corrupt") from exc
        if record.scope != scope:
            self.storage.delete(self._key(scope))
            raise SecureStorageError("session_scope_mismatch")
        return record

    def _write(self, record: SessionToken) -> None:
        self.storage.put(self._key(record.scope), record.model_dump_json())

    def issue(
        self,
        scope: MobileIdentityScope,
        token_material: str,
        *,
        now: datetime,
        ttl_seconds: int = 3_600,
    ) -> SessionToken:
        """Create a new active session; an existing active token is not silently replaced."""
        current_time = _aware(now)
        if not MIN_SESSION_TTL_SECONDS <= ttl_seconds <= MAX_SESSION_TTL_SECONDS:
            raise MobileScopeError("invalid_session_ttl")
        existing = self._read(scope)
        if existing is not None and existing.active(current_time):
            raise SecureStorageError("session_already_active")
        if existing is not None:
            self.storage.delete(self._key(scope))
        record = SessionToken(
            scope=scope,
            token_digest=_token_digest(token_material),
            issued_at=current_time,
            expires_at=current_time + timedelta(seconds=ttl_seconds),
            generation=1,
        )
        self._write(record)
        return record

    def validate(
        self, scope: MobileIdentityScope, token_material: str, *, now: datetime
    ) -> SessionToken:
        """Return the active record only when scope, digest and expiry all match."""
        current_time = _aware(now)
        record = self._read(scope)
        if record is None:
            raise SecureStorageError("session_missing")
        if record.revoked or not record.active(current_time):
            self.storage.delete(self._key(scope))
            raise SecureStorageError("session_expired_or_revoked")
        if not hmac.compare_digest(record.token_digest, _token_digest(token_material)):
            raise SecureStorageError("token_mismatch")
        return record

    def rotate(
        self,
        scope: MobileIdentityScope,
        current_token_material: str,
        new_token_material: str,
        *,
        now: datetime,
        ttl_seconds: int = 3_600,
    ) -> SessionToken:
        """Replace an active token with a new generation and invalidate the old one."""
        current_time = _aware(now)
        if not MIN_SESSION_TTL_SECONDS <= ttl_seconds <= MAX_SESSION_TTL_SECONDS:
            raise MobileScopeError("invalid_session_ttl")
        if hmac.compare_digest(current_token_material, new_token_material):
            raise MobileScopeError("token_reuse")
        current = self.validate(scope, current_token_material, now=current_time)
        replacement = SessionToken(
            scope=scope,
            token_digest=_token_digest(new_token_material),
            issued_at=current_time,
            expires_at=current_time + timedelta(seconds=ttl_seconds),
            generation=current.generation + 1,
        )
        self._write(replacement)
        return replacement

    def revoke(self, scope: MobileIdentityScope) -> None:
        """Delete only the scoped token; other scoped keys remain until logout."""
        self.storage.delete(self._key(scope))

    def logout(self, scope: MobileIdentityScope) -> None:
        """Revoke tokens and wipe every key in the active tenant/identity namespace."""
        self.storage.clear_scope(scope)
        if self._read(scope) is not None:
            raise SecureStorageError("session_revocation_incomplete")


__all__ = [
    "MAX_SESSION_TTL_SECONDS",
    "MIN_SESSION_TTL_SECONDS",
    "SESSION_STORAGE_KEY",
    "AndroidKeystoreStorage",
    "InMemoryKeyValueBackend",
    "IOSKeychainStorage",
    "JsonFileKeyValueBackend",
    "KeyValueBackend",
    "SecureSessionLifecycle",
    "SecureStorageAdapter",
    "SecureStorageError",
    "SessionToken",
    "secure_storage_for",
]
