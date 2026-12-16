"""W9.7 push registration, payload filtering, deep-link authorization and registry.

Push envelopes are accepted only for the active tenant and identity, before
expiry and after digest verification. Deep links must use the internal
``astra://`` scheme, resolve to an allowlisted path for the active role, and
must not smuggle tenant or identity overrides. The server registry stores only
device token digests scoped by tenant and identity. All authorization flags
stay ``Literal[False]``.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl, urlsplit

from pydantic import model_validator

from .discovery import Contract, Text
from .mobile_generation import (
    PLATFORMS,
    PUSH_REGISTRATION_ENDPOINT,
    MobileIdentityScope,
    MobilePlatform,
    MobileScopeError,
)
from .synthesis import Digest

_MAX_PUSH_PAYLOAD_BYTES = 16_384
_DEEP_LINK_PATH = re.compile(r"^/(?:tasks|audit|settings)(?:/[A-Za-z0-9._-]{1,64})?$")
_FORBIDDEN_QUERY_KEYS = frozenset({"tenant", "tenant_id", "identity", "identity_id", "actor_id"})
DEFAULT_DEEP_LINK_ROLES: Mapping[str, frozenset[str]] = {
    "/tasks": frozenset({"developer", "reviewer", "operator", "admin"}),
    "/audit": frozenset({"reviewer", "operator", "admin"}),
    "/settings": frozenset({"admin"}),
}


def push_payload_digest(payload: Mapping[str, object]) -> str:
    """Canonical SHA-256 digest over a push data object."""
    try:
        encoded = json.dumps(
            dict(payload),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise MobileScopeError("invalid_push_payload") from exc
    if len(encoded) > _MAX_PUSH_PAYLOAD_BYTES:
        raise MobileScopeError("push_payload_too_large")
    return hashlib.sha256(encoded).hexdigest()


class PushEnvelope(Contract):
    """Signed/digest-bound notification envelope with expiry and optional deep link."""

    notification_id: Text
    target_tenant_id: Text
    target_identity_id: Text
    payload_digest: Digest
    expires_at: datetime
    deep_link: Text | None = None

    @model_validator(mode="after")
    def aware_expiry(self) -> PushEnvelope:
        if self.expires_at.tzinfo is None:
            raise ValueError("expiry_timezone_required")
        return self


PushDecisionReason = Literal[
    "ok",
    "scope_mismatch",
    "expired",
    "digest_mismatch",
    "deep_link_denied",
    "invalid_payload",
]


class PushRouteDecision(Contract):
    """Result of evaluating one push envelope; never an authorization."""

    accepted: bool
    reason: PushDecisionReason
    target_path: str | None = None
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def path_consistency(self) -> PushRouteDecision:
        if self.accepted and self.reason != "ok":
            raise ValueError("accepted_push_requires_ok")
        if not self.accepted and self.target_path is not None:
            raise ValueError("denied_push_cannot_route")
        return self


class DeepLinkDecision(Contract):
    """Authorized internal deep-link target or denial."""

    allowed: bool
    normalized_path: str | None = None
    reason: Literal["ok", "invalid_scheme", "invalid_path", "role_denied", "scope_override"] = "ok"
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


def authorize_deep_link(
    deep_link: str,
    active: MobileIdentityScope,
    role: str,
    *,
    roles: Mapping[str, frozenset[str]] = DEFAULT_DEEP_LINK_ROLES,
) -> DeepLinkDecision:
    """Validate scheme, path, query and role; external or scope-overriding links fail closed."""
    del active
    if len(deep_link) > 2_048 or any(ord(char) < 32 for char in deep_link):
        return DeepLinkDecision(allowed=False, reason="invalid_path")
    parsed = urlsplit(deep_link)
    if parsed.scheme != "astra" or parsed.username is not None or parsed.password is not None:
        return DeepLinkDecision(allowed=False, reason="invalid_scheme")
    try:
        port = parsed.port
    except ValueError:
        return DeepLinkDecision(allowed=False, reason="invalid_path")
    if port is not None:
        return DeepLinkDecision(allowed=False, reason="invalid_path")
    path = f"/{parsed.netloc}{parsed.path}" if parsed.netloc else parsed.path
    if not _DEEP_LINK_PATH.fullmatch(path) or ".." in path or "\\" in path:
        return DeepLinkDecision(allowed=False, reason="invalid_path")
    query = parse_qsl(parsed.query, keep_blank_values=True)
    if any(key.lower() in _FORBIDDEN_QUERY_KEYS for key, _ in query) or parsed.fragment:
        return DeepLinkDecision(allowed=False, reason="scope_override")
    base = "/" + path.strip("/").split("/", 1)[0]
    allowed_roles = roles.get(base, frozenset())
    if role not in allowed_roles:
        return DeepLinkDecision(allowed=False, reason="role_denied")
    return DeepLinkDecision(allowed=True, normalized_path=path, reason="ok")


def route_push(
    envelope: PushEnvelope,
    active: MobileIdentityScope,
    payload: Mapping[str, object],
    *,
    now: datetime,
    role: str = "developer",
    deep_link_roles: Mapping[str, frozenset[str]] = DEFAULT_DEEP_LINK_ROLES,
) -> PushRouteDecision:
    """Filter push by tenant/identity scope, expiry, digest and deep-link authority."""
    current = now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)
    if envelope.target_tenant_id != active.tenant or envelope.target_identity_id != active.identity:
        return PushRouteDecision(accepted=False, reason="scope_mismatch")
    if current >= envelope.expires_at.astimezone(UTC):
        return PushRouteDecision(accepted=False, reason="expired")
    try:
        observed_digest = push_payload_digest(payload)
    except MobileScopeError:
        return PushRouteDecision(accepted=False, reason="invalid_payload")
    if observed_digest != envelope.payload_digest:
        return PushRouteDecision(accepted=False, reason="digest_mismatch")
    if envelope.deep_link is not None:
        decision = authorize_deep_link(envelope.deep_link, active, role, roles=deep_link_roles)
        if not decision.allowed or decision.normalized_path is None:
            return PushRouteDecision(accepted=False, reason="deep_link_denied")
        return PushRouteDecision(accepted=True, reason="ok", target_path=decision.normalized_path)
    return PushRouteDecision(accepted=True, reason="ok")


class PushRegistrationRecord(Contract):
    """Server-side push registration scoped to one tenant/identity/device digest."""

    scope: MobileIdentityScope
    platform: MobilePlatform
    device_token_digest: Digest
    endpoint: Text = PUSH_REGISTRATION_ENDPOINT
    registered: bool = True
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class ServerPushRegistry:
    """SQLite-backed push registry with tenant/identity isolation."""

    def __init__(self, db_path: Path | str) -> None:
        self._connection = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute(
            "CREATE TABLE IF NOT EXISTS push_registrations ("
            "tenant_id TEXT NOT NULL, identity_id TEXT NOT NULL, "
            "platform TEXT NOT NULL, device_token_digest TEXT NOT NULL, "
            "registered INTEGER NOT NULL, updated_at TEXT NOT NULL, "
            "PRIMARY KEY (tenant_id, identity_id, platform, device_token_digest))"
        )
        self._connection.execute(
            "CREATE TABLE IF NOT EXISTS push_registry_meta ("
            "id INTEGER PRIMARY KEY CHECK (id = 1), schema_version INTEGER NOT NULL)"
        )
        self._connection.execute(
            "INSERT OR IGNORE INTO push_registry_meta (id, schema_version) VALUES (1, 1)"
        )
        self._connection.commit()

    def close(self) -> None:
        self._connection.close()

    @staticmethod
    def _validate(platform: str, device_token_digest: str) -> None:
        if platform not in PLATFORMS:
            raise MobileScopeError("invalid_push_platform")
        if not re.fullmatch(r"[0-9a-f]{64}", device_token_digest):
            raise MobileScopeError("invalid_device_token_digest")

    def register(
        self,
        scope: MobileIdentityScope,
        platform: MobilePlatform,
        device_token_digest: str,
    ) -> PushRegistrationRecord:
        self._validate(platform, device_token_digest)
        now = datetime.now(UTC).isoformat()
        self._connection.execute(
            "INSERT INTO push_registrations "
            "(tenant_id, identity_id, platform, device_token_digest, registered, updated_at) "
            "VALUES (?, ?, ?, ?, 1, ?) "
            "ON CONFLICT(tenant_id, identity_id, platform, device_token_digest) "
            "DO UPDATE SET registered=1, updated_at=excluded.updated_at",
            (scope.tenant, scope.identity, platform, device_token_digest, now),
        )
        self._connection.commit()
        return PushRegistrationRecord(
            scope=scope,
            platform=platform,
            device_token_digest=device_token_digest,
        )

    def deregister(
        self,
        scope: MobileIdentityScope,
        device_token_digest: str,
        *,
        platform: MobilePlatform | None = None,
    ) -> int:
        if not re.fullmatch(r"[0-9a-f]{64}", device_token_digest):
            raise MobileScopeError("invalid_device_token_digest")
        if platform is not None:
            self._validate(platform, device_token_digest)
            cursor = self._connection.execute(
                "DELETE FROM push_registrations WHERE tenant_id = ? AND identity_id = ? "
                "AND device_token_digest = ? AND platform = ?",
                (scope.tenant, scope.identity, device_token_digest, platform),
            )
        else:
            cursor = self._connection.execute(
                "DELETE FROM push_registrations WHERE tenant_id = ? AND identity_id = ? "
                "AND device_token_digest = ?",
                (scope.tenant, scope.identity, device_token_digest),
            )
        self._connection.commit()
        return int(cursor.rowcount)

    def registrations(self, scope: MobileIdentityScope) -> tuple[PushRegistrationRecord, ...]:
        rows = self._connection.execute(
            "SELECT * FROM push_registrations WHERE tenant_id = ? AND identity_id = ? "
            "AND registered = 1 ORDER BY platform, device_token_digest",
            (scope.tenant, scope.identity),
        ).fetchall()
        return tuple(
            PushRegistrationRecord(
                scope=scope,
                platform=row["platform"],
                device_token_digest=str(row["device_token_digest"]),
            )
            for row in rows
        )


__all__ = [
    "DEFAULT_DEEP_LINK_ROLES",
    "DeepLinkDecision",
    "PushDecisionReason",
    "PushEnvelope",
    "PushRegistrationRecord",
    "PushRouteDecision",
    "ServerPushRegistry",
    "authorize_deep_link",
    "push_payload_digest",
    "route_push",
]
