"""W9.7 mobile scope, platform parity, identity scoping and offline-queue contracts.

Android and iOS clients bind to the same backend API, authentication, RBAC and
tenant contract. Any deviation must be declared and audited. Secure storage,
cached records, push registrations and offline queues are scoped to the active
identity and tenant; switching scope purges stale state and quarantines queued
writes for explicit confirmation. Storage keys are namespaced
``astra:{tenant}:{identity}:{name}`` and local partitions
``astra_{tenant}_{identity}.db``. Every queued write carries a deterministic
idempotency key so retries never duplicate writes; draining is FIFO and stops on
the first terminal (401/403/422) or retryable outcome. Push payloads targeting a
different tenant or identity are dropped. No function authorizes release,
Stage 17, production deployment or app-store publication.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from .discovery import Contract, Text
from .synthesis import Digest

ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]

MobilePlatform = Literal["android", "ios"]
PLATFORMS: tuple[MobilePlatform, ...] = ("android", "ios")

ParityArea = Literal["api", "auth", "rbac", "tenant"]
PARITY_AREAS: tuple[ParityArea, ...] = ("api", "auth", "rbac", "tenant")

MobileSurface = Literal["secure_storage", "cached_records", "push_registration", "offline_queue"]
MOBILE_SURFACES: tuple[MobileSurface, ...] = (
    "secure_storage",
    "cached_records",
    "push_registration",
    "offline_queue",
)

MAX_QUEUE_WRITES = 128
MAX_WRITE_ATTEMPTS = 100

_KEY_COMPONENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_STORAGE_KEY_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

PUSH_REGISTRATION_ENDPOINT = "/api/push/registrations"


class MobileScopeError(ValueError):
    """Mobile scoping failed closed with a stable machine code."""


def backend_contract_digest(
    *,
    api_version: str,
    auth_scheme: str,
    rbac_model: str,
    tenant_model: str,
) -> str:
    """Deterministic digest over the shared backend contract."""
    payload = {
        "api_version": api_version,
        "auth_scheme": auth_scheme,
        "rbac_model": rbac_model,
        "tenant_model": tenant_model,
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return hashlib.sha256(encoded.encode()).hexdigest()


class BackendContract(Contract):
    """The versioned backend API/auth/RBAC/tenant contract both platforms share."""

    api_version: ShortText
    auth_scheme: ShortText
    rbac_model: ShortText
    tenant_model: ShortText
    contract_digest: Digest

    @classmethod
    def seal(
        cls,
        *,
        api_version: str,
        auth_scheme: str,
        rbac_model: str,
        tenant_model: str,
    ) -> BackendContract:
        return cls(
            api_version=api_version,
            auth_scheme=auth_scheme,
            rbac_model=rbac_model,
            tenant_model=tenant_model,
            contract_digest=backend_contract_digest(
                api_version=api_version,
                auth_scheme=auth_scheme,
                rbac_model=rbac_model,
                tenant_model=tenant_model,
            ),
        )

    def verified(self) -> bool:
        return self.contract_digest == backend_contract_digest(
            api_version=self.api_version,
            auth_scheme=self.auth_scheme,
            rbac_model=self.rbac_model,
            tenant_model=self.tenant_model,
        )


class MobileDeviation(Contract):
    """An explicitly declared platform deviation; unaudited ones fail closed."""

    platform: MobilePlatform
    area: ParityArea
    description: Text
    audited: bool


class PlatformParity(Contract):
    """One platform's parity state against the shared backend contract."""

    platform: MobilePlatform
    bound_contract_digest: Digest
    api_parity: bool
    auth_parity: bool
    rbac_parity: bool
    tenant_parity: bool
    deviations: tuple[MobileDeviation, ...] = Field(default=(), max_length=8)

    @model_validator(mode="after")
    def declared(self) -> Self:
        if any(deviation.platform != self.platform for deviation in self.deviations):
            raise ValueError("deviation_platform_mismatch")
        areas = [deviation.area for deviation in self.deviations]
        if len(areas) != len(set(areas)):
            raise ValueError("duplicate_deviation")
        return self

    def parity(self, area: ParityArea) -> bool:
        observed = {
            "api": self.api_parity,
            "auth": self.auth_parity,
            "rbac": self.rbac_parity,
            "tenant": self.tenant_parity,
        }[area]
        if observed:
            return True
        return any(deviation.area == area and deviation.audited for deviation in self.deviations)


class MobileScopeRecord(Contract):
    """Approved mobile scope binding both platforms to one backend contract."""

    scope_id: ShortText
    backend: BackendContract
    platforms: tuple[PlatformParity, ...] = Field(
        min_length=len(PLATFORMS), max_length=len(PLATFORMS)
    )
    scope_approved: bool = False
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def bound(self) -> Self:
        if not self.backend.verified():
            raise ValueError("backend_contract_digest_mismatch")
        names = [platform.platform for platform in self.platforms]
        if len(names) != len(PLATFORMS) or set(names) != set(PLATFORMS):
            raise ValueError("platform_set_mismatch")
        for platform in self.platforms:
            if platform.bound_contract_digest != self.backend.contract_digest:
                raise ValueError("contract_binding_mismatch")
            if any(not deviation.audited for deviation in platform.deviations):
                raise ValueError("unaudited_deviation")
        return self

    def parity_complete(self) -> bool:
        return all(platform.parity(area) for platform in self.platforms for area in PARITY_AREAS)


class MobileIdentityScope(Contract):
    """The active identity and tenant; stale state is never served across it."""

    identity: Text
    tenant: Text
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def namespaced(self) -> Self:
        for value in (self.identity, self.tenant):
            if not _KEY_COMPONENT.fullmatch(value) or ":" in value:
                raise ValueError("invalid_scope_component")
        return self


def secure_storage_key(scope: MobileIdentityScope, name: str) -> str:
    """Namespaced key ``astra:{tenant}:{identity}:{name}``; holds references, not secrets."""
    if not _STORAGE_KEY_NAME.fullmatch(name):
        raise MobileScopeError("invalid_storage_key_name")
    return f"astra:{scope.tenant}:{scope.identity}:{name}"


def query_cache_key(scope: MobileIdentityScope, *parts: str) -> tuple[str, ...]:
    """In-memory query cache keys always start with tenant and identity."""
    return (scope.tenant, scope.identity, *parts)


def local_store_name(scope: MobileIdentityScope) -> str:
    """Partitioned local database name ``astra_{tenant}_{identity}.db``."""
    return f"astra_{scope.tenant}_{scope.identity}.db"


WipeStep = Literal[
    "stop_network_sync",
    "delete_session_tokens",
    "clear_memory_cache",
    "clear_local_cache",
    "reset_app_state",
    "quarantine_offline_queue",
]
WIPE_SEQUENCE: tuple[WipeStep, ...] = (
    "stop_network_sync",
    "delete_session_tokens",
    "clear_memory_cache",
    "clear_local_cache",
    "reset_app_state",
    "quarantine_offline_queue",
)


class SessionWipePlan(Contract):
    """Ordered atomic wipe executed on logout or tenant switch."""

    previous: MobileIdentityScope
    next: MobileIdentityScope
    steps: tuple[WipeStep, ...] = Field(
        default=WIPE_SEQUENCE, min_length=len(WIPE_SEQUENCE), max_length=len(WIPE_SEQUENCE)
    )
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def ordered(self) -> Self:
        if self.steps != WIPE_SEQUENCE:
            raise ValueError("wipe_sequence_invalid")
        return self


def plan_session_wipe(
    previous: MobileIdentityScope, next_scope: MobileIdentityScope
) -> SessionWipePlan:
    """Plan the fixed-order wipe: sync stop, tokens, caches, state reset, quarantine."""
    return SessionWipePlan(previous=previous, next=next_scope)


class PushRegistration(Contract):
    """Digest-only push registration bound to one identity and tenant."""

    scope: MobileIdentityScope
    platform: MobilePlatform
    device_token_digest: Digest
    registered: bool = True
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class PushDeregistration(Contract):
    """Server-side unbinding of a device token from the active scope."""

    active: MobileIdentityScope
    device_token_digest: Digest
    server_endpoint: Text = PUSH_REGISTRATION_ENDPOINT
    unbound: Literal[True] = True
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


def deregister_push(
    registration: PushRegistration, active: MobileIdentityScope
) -> PushDeregistration:
    """Unbind a push registration; a different active scope fails closed."""
    if registration.scope != active:
        raise MobileScopeError("cross_scope_push")
    if not registration.registered:
        raise MobileScopeError("push_not_registered")
    return PushDeregistration(
        active=active,
        device_token_digest=registration.device_token_digest,
    )


class PushPayload(Contract):
    """A received notification; rendered only when it targets the active session."""

    notification_id: ShortText
    target_tenant_id: Text
    target_identity_id: Text
    payload_digest: Digest


def push_displayable(payload: PushPayload, active: MobileIdentityScope) -> bool:
    """A notification is displayable only for the active tenant and identity."""
    return (
        payload.target_tenant_id == active.tenant and payload.target_identity_id == active.identity
    )


def filter_push(
    payloads: tuple[PushPayload, ...], active: MobileIdentityScope
) -> tuple[PushPayload, ...]:
    """Drop every notification that does not target the active session."""
    return tuple(payload for payload in payloads if push_displayable(payload, active))


class ScopedEntry(Contract):
    """One digest-referenced mobile state entry; never raw secret material."""

    surface: MobileSurface
    identity: Text
    tenant: Text
    entry_digest: Digest


class MobileStateRecord(Contract):
    """State entries that must all belong to the active identity and tenant."""

    active: MobileIdentityScope
    entries: tuple[ScopedEntry, ...] = Field(default=(), max_length=256)
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def scoped(self) -> Self:
        for entry in self.entries:
            if entry.identity != self.active.identity or entry.tenant != self.active.tenant:
                raise ValueError("cross_scope_entry")
        return self


class QuarantineRecord(Contract):
    """Entries removed on logout or tenant change, awaiting explicit confirmation."""

    active: MobileIdentityScope
    quarantined: tuple[ScopedEntry, ...] = Field(default=(), max_length=256)
    requires_explicit_confirmation: Literal[True] = True
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class MobileScopeTransition(Contract):
    """Result of a scope switch: purged state plus quarantined stale entries."""

    state: MobileStateRecord
    quarantine: QuarantineRecord


def switch_identity_scope(
    state: MobileStateRecord, *, identity: str, tenant: str
) -> MobileScopeTransition:
    """Purge stale entries and quarantine them; nothing is replayed across scopes."""
    active = MobileIdentityScope(identity=identity, tenant=tenant)
    if active == state.active:
        return MobileScopeTransition(
            state=state,
            quarantine=QuarantineRecord(active=active),
        )
    retained = tuple(
        entry for entry in state.entries if entry.identity == identity and entry.tenant == tenant
    )
    stale = tuple(entry for entry in state.entries if entry not in retained)
    return MobileScopeTransition(
        state=MobileStateRecord(active=active, entries=retained),
        quarantine=QuarantineRecord(active=active, quarantined=stale),
    )


def read_cached(state: MobileStateRecord, *, identity: str, tenant: str) -> tuple[ScopedEntry, ...]:
    """Return cached entries only for the active identity and tenant."""
    if state.active.identity != identity or state.active.tenant != tenant:
        raise MobileScopeError("cross_tenant_read")
    return tuple(entry for entry in state.entries if entry.surface == "cached_records")


def idempotency_key(*, tenant: str, identity: str, operation: str, client_sequence_id: int) -> str:
    """Stable key: sha256(tenant US identity US operation US clientSequenceId)."""
    material = f"{tenant}\x1f{identity}\x1f{operation}\x1f{client_sequence_id}"
    return hashlib.sha256(material.encode()).hexdigest()


class QueuedWrite(Contract):
    """One offline write with a deterministic idempotency key and terminal state."""

    operation_id: ShortText
    method: Literal["POST", "PUT", "PATCH", "DELETE"]
    path: Text
    payload_digest: Digest
    identity: Text
    tenant: Text
    contract_version: ShortText
    client_sequence_id: int = Field(ge=0, le=10**12, strict=True)
    attempts: int = Field(default=0, ge=0, le=MAX_WRITE_ATTEMPTS, strict=True)
    state: Literal["PENDING", "FAILED_TERMINAL"] = "PENDING"

    @classmethod
    def create(
        cls,
        *,
        method: Literal["POST", "PUT", "PATCH", "DELETE"],
        path: str,
        payload_digest: str,
        identity: str,
        tenant: str,
        contract_version: str,
        client_sequence_id: int,
    ) -> Self:
        return cls(
            operation_id=idempotency_key(
                tenant=tenant,
                identity=identity,
                operation=method,
                client_sequence_id=client_sequence_id,
            ),
            method=method,
            path=path,
            payload_digest=payload_digest,
            identity=identity,
            tenant=tenant,
            contract_version=contract_version,
            client_sequence_id=client_sequence_id,
        )

    @model_validator(mode="after")
    def derived(self) -> Self:
        expected = idempotency_key(
            tenant=self.tenant,
            identity=self.identity,
            operation=self.method,
            client_sequence_id=self.client_sequence_id,
        )
        if self.operation_id != expected:
            raise ValueError("operation_id_not_derived")
        if not self.path.startswith("/") or "\\" in self.path or ".." in self.path.split("/"):
            raise ValueError("invalid_endpoint_path")
        return self

    def same_operation(self, other: QueuedWrite) -> bool:
        return (
            self.method,
            self.path,
            self.payload_digest,
            self.identity,
            self.tenant,
        ) == (
            other.method,
            other.path,
            other.payload_digest,
            other.identity,
            other.tenant,
        )


class OfflineQueue(Contract):
    """Scoped queue with unique idempotency keys; never replayed cross-identity."""

    scope: MobileIdentityScope
    writes: tuple[QueuedWrite, ...] = Field(default=(), max_length=MAX_QUEUE_WRITES)
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def scoped(self) -> Self:
        operation_ids = [write.operation_id for write in self.writes]
        if len(operation_ids) != len(set(operation_ids)):
            raise ValueError("duplicate_operation_id")
        for write in self.writes:
            if write.identity != self.scope.identity or write.tenant != self.scope.tenant:
                raise ValueError("cross_scope_write")
        return self


def enqueue(queue: OfflineQueue, write: QueuedWrite) -> OfflineQueue:
    """Idempotent enqueue: identical retries are no-ops, conflicts fail closed."""
    if write.identity != queue.scope.identity or write.tenant != queue.scope.tenant:
        raise MobileScopeError("cross_scope_write")
    for existing in queue.writes:
        if existing.operation_id == write.operation_id:
            if existing.same_operation(write):
                return queue
            raise MobileScopeError("operation_id_conflict")
    return OfflineQueue(scope=queue.scope, writes=queue.writes + (write,))


def record_attempt(queue: OfflineQueue, operation_id: str) -> OfflineQueue:
    """Count a retry for one operation without ever duplicating it."""
    for write in queue.writes:
        if write.operation_id == operation_id:
            if write.state == "FAILED_TERMINAL":
                raise MobileScopeError("write_terminal")
            if write.attempts >= MAX_WRITE_ATTEMPTS:
                raise MobileScopeError("attempts_exhausted")
            updated = write.model_copy(update={"attempts": write.attempts + 1})
            return OfflineQueue(
                scope=queue.scope,
                writes=tuple(
                    updated if item.operation_id == operation_id else item for item in queue.writes
                ),
            )
    raise MobileScopeError("unknown_operation")


def mark_terminal(queue: OfflineQueue, operation_id: str) -> OfflineQueue:
    """Mark one write FAILED_TERMINAL; it is never retried or replayed again."""
    for write in queue.writes:
        if write.operation_id == operation_id:
            if write.state == "FAILED_TERMINAL":
                raise MobileScopeError("write_terminal")
            updated = write.model_copy(update={"state": "FAILED_TERMINAL"})
            return OfflineQueue(
                scope=queue.scope,
                writes=tuple(
                    updated if item.operation_id == operation_id else item for item in queue.writes
                ),
            )
    raise MobileScopeError("unknown_operation")


def acknowledge(queue: OfflineQueue, operation_id: str) -> OfflineQueue:
    """Remove one completed write; unknown operations fail closed."""
    if all(write.operation_id != operation_id for write in queue.writes):
        raise MobileScopeError("unknown_operation")
    return OfflineQueue(
        scope=queue.scope,
        writes=tuple(write for write in queue.writes if write.operation_id != operation_id),
    )


def replayable(queue: OfflineQueue, active: MobileIdentityScope) -> tuple[QueuedWrite, ...]:
    """Return pending writes only when the active scope matches the queue scope."""
    if queue.scope != active:
        raise MobileScopeError("cross_identity_replay")
    return tuple(write for write in queue.writes if write.state == "PENDING")


WriteDisposition = Literal["success", "terminal", "retryable"]


def classify_status(status_code: int) -> WriteDisposition:
    """2xx succeeds; 401/403/422 are terminal; everything else is retryable."""
    if 200 <= status_code < 300:
        return "success"
    if status_code in (401, 403, 422):
        return "terminal"
    return "retryable"


class DrainResult(Contract):
    """Outcome of one FIFO drain; never an authorization."""

    applied: tuple[ShortText, ...] = Field(default=(), max_length=MAX_QUEUE_WRITES)
    queue: OfflineQueue
    terminal_failure: ShortText | None = None
    retry_stopped: ShortText | None = None
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def exclusive(self) -> Self:
        if self.terminal_failure is not None and self.retry_stopped is not None:
            raise ValueError("ambiguous_drain_result")
        return self


def drain(queue: OfflineQueue, status_codes: tuple[int, ...]) -> DrainResult:
    """Process writes FIFO; stop on terminal failure or the first retryable error."""
    current = queue
    applied: list[str] = []
    terminal: str | None = None
    retry_stopped: str | None = None
    for status_code in status_codes:
        head = next((write for write in current.writes if write.state == "PENDING"), None)
        if head is None:
            break
        disposition = classify_status(status_code)
        if disposition == "success":
            applied.append(head.operation_id)
            current = acknowledge(current, head.operation_id)
        elif disposition == "terminal":
            current = mark_terminal(current, head.operation_id)
            terminal = head.operation_id
            break
        else:
            current = record_attempt(current, head.operation_id)
            retry_stopped = head.operation_id
            break
    return DrainResult(
        applied=tuple(applied),
        queue=current,
        terminal_failure=terminal,
        retry_stopped=retry_stopped,
    )


__all__ = [
    "MAX_QUEUE_WRITES",
    "MAX_WRITE_ATTEMPTS",
    "MOBILE_SURFACES",
    "PARITY_AREAS",
    "PLATFORMS",
    "PUSH_REGISTRATION_ENDPOINT",
    "WIPE_SEQUENCE",
    "BackendContract",
    "DrainResult",
    "MobileDeviation",
    "MobileIdentityScope",
    "MobilePlatform",
    "MobileScopeError",
    "MobileScopeRecord",
    "MobileScopeTransition",
    "MobileStateRecord",
    "MobileSurface",
    "OfflineQueue",
    "ParityArea",
    "PlatformParity",
    "PushDeregistration",
    "PushPayload",
    "PushRegistration",
    "QuarantineRecord",
    "QueuedWrite",
    "ScopedEntry",
    "SessionWipePlan",
    "WipeStep",
    "WriteDisposition",
    "acknowledge",
    "backend_contract_digest",
    "classify_status",
    "deregister_push",
    "drain",
    "enqueue",
    "filter_push",
    "idempotency_key",
    "local_store_name",
    "mark_terminal",
    "plan_session_wipe",
    "push_displayable",
    "query_cache_key",
    "read_cached",
    "record_attempt",
    "replayable",
    "secure_storage_key",
    "switch_identity_scope",
]
