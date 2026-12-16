"""W9.7 mobile generation tests: parity, scoping, quarantine, wipe order and queue drain."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from astra_coder.mobile_generation import (
    PUSH_REGISTRATION_ENDPOINT,
    WIPE_SEQUENCE,
    BackendContract,
    MobileDeviation,
    MobileIdentityScope,
    MobilePlatform,
    MobileScopeError,
    MobileScopeRecord,
    MobileStateRecord,
    MobileSurface,
    OfflineQueue,
    PlatformParity,
    PushPayload,
    PushRegistration,
    QueuedWrite,
    ScopedEntry,
    SessionWipePlan,
    acknowledge,
    deregister_push,
    drain,
    enqueue,
    filter_push,
    local_store_name,
    plan_session_wipe,
    push_displayable,
    query_cache_key,
    read_cached,
    record_attempt,
    replayable,
    secure_storage_key,
    switch_identity_scope,
)

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64

CONTRACT = BackendContract.seal(
    api_version="v1",
    auth_scheme="bearer+jwt",
    rbac_model="role-capability",
    tenant_model="tenant-header-bound",
)

ALICE_A = MobileIdentityScope(identity="alice", tenant="tenant-a")
ALICE_B = MobileIdentityScope(identity="alice", tenant="tenant-b")


def parity(platform: MobilePlatform) -> PlatformParity:
    return PlatformParity(
        platform=platform,
        bound_contract_digest=CONTRACT.contract_digest,
        api_parity=True,
        auth_parity=True,
        rbac_parity=True,
        tenant_parity=True,
    )


def make_scope(approved: bool = True) -> MobileScopeRecord:
    return MobileScopeRecord(
        scope_id="mobile-1",
        backend=CONTRACT,
        platforms=(parity("android"), parity("ios")),
        scope_approved=approved,
    )


def entry(surface: MobileSurface = "cached_records") -> ScopedEntry:
    return ScopedEntry(
        surface=surface,
        identity="alice",
        tenant="tenant-a",
        entry_digest=DIGEST_A,
    )


def make_state() -> MobileStateRecord:
    return MobileStateRecord(
        active=ALICE_A,
        entries=(
            entry("secure_storage"),
            entry("cached_records"),
            entry("push_registration"),
            entry("offline_queue"),
        ),
    )


def write(sequence: int = 1, payload: str = DIGEST_A, tenant: str = "tenant-a") -> QueuedWrite:
    return QueuedWrite.create(
        method="POST",
        path="/api/items",
        payload_digest=payload,
        identity="alice",
        tenant=tenant,
        contract_version="v1",
        client_sequence_id=sequence,
    )


def test_scope_parity_complete_across_platforms() -> None:
    scope = make_scope()
    assert scope.parity_complete() is True
    assert scope.release_authorized is False
    assert scope.stage17_authorized is False
    assert scope.production_authorized is False


def test_scope_requires_both_platforms() -> None:
    with pytest.raises(ValidationError):
        MobileScopeRecord.model_validate(
            {**make_scope().model_dump(), "platforms": (parity("android"),)}
        )


def test_platform_contract_binding_must_match() -> None:
    foreign = PlatformParity(
        platform="android",
        bound_contract_digest=DIGEST_B,
        api_parity=True,
        auth_parity=True,
        rbac_parity=True,
        tenant_parity=True,
    )
    with pytest.raises(ValidationError, match="contract_binding_mismatch"):
        MobileScopeRecord(
            scope_id="mobile-1",
            backend=CONTRACT,
            platforms=(foreign, parity("ios")),
        )


def test_backend_contract_digest_is_verified() -> None:
    tampered = BackendContract.model_validate(
        {**CONTRACT.model_dump(), "contract_digest": DIGEST_B}
    )
    with pytest.raises(ValidationError, match="backend_contract_digest_mismatch"):
        MobileScopeRecord(
            scope_id="mobile-1",
            backend=tampered,
            platforms=(parity("android"), parity("ios")),
        )


def test_unaudited_deviation_is_rejected() -> None:
    deviating = PlatformParity(
        platform="android",
        bound_contract_digest=CONTRACT.contract_digest,
        api_parity=False,
        auth_parity=True,
        rbac_parity=True,
        tenant_parity=True,
        deviations=(
            MobileDeviation(
                platform="android",
                area="api",
                description="Pagination shape differs.",
                audited=False,
            ),
        ),
    )
    with pytest.raises(ValidationError, match="unaudited_deviation"):
        MobileScopeRecord(
            scope_id="mobile-1",
            backend=CONTRACT,
            platforms=(deviating, parity("ios")),
        )


def test_audited_deviation_satisfies_parity() -> None:
    deviating = PlatformParity(
        platform="android",
        bound_contract_digest=CONTRACT.contract_digest,
        api_parity=False,
        auth_parity=True,
        rbac_parity=True,
        tenant_parity=True,
        deviations=(
            MobileDeviation(
                platform="android",
                area="api",
                description="Pagination shape differs.",
                audited=True,
            ),
        ),
    )
    scope = MobileScopeRecord(
        scope_id="mobile-1",
        backend=CONTRACT,
        platforms=(deviating, parity("ios")),
    )
    assert scope.parity_complete() is True


def test_unexplained_parity_failure_is_incomplete() -> None:
    failing = PlatformParity(
        platform="android",
        bound_contract_digest=CONTRACT.contract_digest,
        api_parity=False,
        auth_parity=True,
        rbac_parity=True,
        tenant_parity=True,
    )
    scope = MobileScopeRecord(
        scope_id="mobile-1",
        backend=CONTRACT,
        platforms=(failing, parity("ios")),
    )
    assert scope.parity_complete() is False


def test_storage_keys_are_namespaced() -> None:
    assert secure_storage_key(ALICE_A, "access_token") == ("astra:tenant-a:alice:access_token")
    assert query_cache_key(ALICE_A, "tasks") == ("tenant-a", "alice", "tasks")
    assert local_store_name(ALICE_A) == "astra_tenant-a_alice.db"
    with pytest.raises(MobileScopeError, match="invalid_storage_key_name"):
        secure_storage_key(ALICE_A, "Bad Key")
    with pytest.raises(ValidationError, match="invalid_scope_component"):
        MobileIdentityScope(identity="alice:x", tenant="tenant-a")


def test_session_wipe_sequence_is_ordered() -> None:
    plan = plan_session_wipe(ALICE_A, ALICE_B)
    assert plan.steps == WIPE_SEQUENCE
    assert plan.steps.index("stop_network_sync") == 0
    assert plan.steps.index("delete_session_tokens") < plan.steps.index("clear_memory_cache")
    assert plan.steps.index("reset_app_state") < plan.steps.index("quarantine_offline_queue")
    assert plan.release_authorized is False
    with pytest.raises(ValidationError, match="wipe_sequence_invalid"):
        SessionWipePlan.model_validate(
            {**plan.model_dump(), "steps": tuple(reversed(WIPE_SEQUENCE))}
        )


def test_scope_switch_purges_and_quarantines() -> None:
    transition = switch_identity_scope(make_state(), identity="alice", tenant="tenant-b")
    assert transition.state.active == ALICE_B
    assert transition.state.entries == ()
    assert len(transition.quarantine.quarantined) == 4
    assert transition.quarantine.requires_explicit_confirmation is True
    assert transition.quarantine.release_authorized is False


def test_same_scope_switch_is_noop() -> None:
    state = make_state()
    transition = switch_identity_scope(state, identity="alice", tenant="tenant-a")
    assert transition.state == state
    assert transition.quarantine.quarantined == ()


def test_cross_scope_entry_is_rejected() -> None:
    foreign = ScopedEntry(
        surface="cached_records",
        identity="alice",
        tenant="tenant-b",
        entry_digest=DIGEST_A,
    )
    with pytest.raises(ValidationError, match="cross_scope_entry"):
        MobileStateRecord(active=ALICE_A, entries=(foreign,))


def test_cross_tenant_cache_read_is_blocked() -> None:
    state = make_state()
    with pytest.raises(MobileScopeError, match="cross_tenant_read"):
        read_cached(state, identity="alice", tenant="tenant-b")
    cached = read_cached(state, identity="alice", tenant="tenant-a")
    assert tuple(item.surface for item in cached) == ("cached_records",)


def test_push_payload_routing_filters_foreign_tenants() -> None:
    matching = PushPayload(
        notification_id="n1",
        target_tenant_id="tenant-a",
        target_identity_id="alice",
        payload_digest=DIGEST_A,
    )
    foreign_tenant = matching.model_copy(update={"target_tenant_id": "tenant-b"})
    foreign_identity = matching.model_copy(update={"target_identity_id": "bob"})
    assert push_displayable(matching, ALICE_A) is True
    assert push_displayable(foreign_tenant, ALICE_A) is False
    assert filter_push((matching, foreign_tenant, foreign_identity), ALICE_A) == (matching,)


def test_push_deregistration_requires_active_scope() -> None:
    registration = PushRegistration(scope=ALICE_A, platform="android", device_token_digest=DIGEST_A)
    record = deregister_push(registration, ALICE_A)
    assert record.unbound is True
    assert record.server_endpoint == PUSH_REGISTRATION_ENDPOINT
    assert record.release_authorized is False
    with pytest.raises(MobileScopeError, match="cross_scope_push"):
        deregister_push(registration, ALICE_B)


def test_offline_replay_three_retries_single_record() -> None:
    queue = OfflineQueue(scope=ALICE_A)
    for _ in range(3):
        queue = enqueue(queue, write())
        queue = record_attempt(queue, write().operation_id)
    assert len(queue.writes) == 1
    assert queue.writes[0].attempts == 3
    result = drain(queue, (200,))
    assert len(result.applied) == 1
    assert result.queue.writes == ()


def test_terminal_status_stops_fifo_drain() -> None:
    first, second = write(1), write(2)
    queue = enqueue(enqueue(OfflineQueue(scope=ALICE_A), first), second)
    result = drain(queue, (401, 200))
    assert result.applied == ()
    assert result.terminal_failure == first.operation_id
    assert result.queue.writes[0].state == "FAILED_TERMINAL"
    assert result.queue.writes[1].state == "PENDING"
    with pytest.raises(MobileScopeError, match="write_terminal"):
        record_attempt(result.queue, first.operation_id)
    assert replayable(result.queue, ALICE_A) == (second,)


def test_retryable_status_stops_drain() -> None:
    queue = enqueue(OfflineQueue(scope=ALICE_A), write())
    result = drain(queue, (500,))
    assert result.applied == ()
    assert result.retry_stopped == write().operation_id
    assert result.queue.writes[0].attempts == 1


def test_fifo_drain_order() -> None:
    first, second = write(1), write(2)
    queue = enqueue(enqueue(OfflineQueue(scope=ALICE_A), first), second)
    result = drain(queue, (200, 200))
    assert result.applied == (first.operation_id, second.operation_id)
    assert result.queue.writes == ()


def test_operation_id_must_be_derived() -> None:
    with pytest.raises(ValidationError, match="operation_id_not_derived"):
        QueuedWrite.model_validate({**write().model_dump(), "operation_id": "op-1"})


def test_queue_records_contract_version() -> None:
    assert write().contract_version == "v1"
    with pytest.raises(ValidationError):
        QueuedWrite.model_validate({**write().model_dump(), "contract_version": ""})


def test_enqueue_is_idempotent_and_conflicts_fail() -> None:
    queue = enqueue(OfflineQueue(scope=ALICE_A), write())
    assert enqueue(queue, write()) == queue
    assert len(queue.writes) == 1
    conflicting = QueuedWrite.model_validate({**write().model_dump(), "payload_digest": DIGEST_B})
    with pytest.raises(MobileScopeError, match="operation_id_conflict"):
        enqueue(queue, conflicting)
    with pytest.raises(MobileScopeError, match="cross_scope_write"):
        enqueue(queue, write(sequence=2, tenant="tenant-b"))


def test_retry_increments_without_duplicate() -> None:
    queue = enqueue(OfflineQueue(scope=ALICE_A), write())
    queue = record_attempt(queue, write().operation_id)
    assert len(queue.writes) == 1
    assert queue.writes[0].attempts == 1
    queue = acknowledge(queue, write().operation_id)
    assert queue.writes == ()
    with pytest.raises(MobileScopeError, match="unknown_operation"):
        acknowledge(queue, write().operation_id)


def test_replay_requires_active_scope() -> None:
    queue = enqueue(OfflineQueue(scope=ALICE_A), write())
    assert replayable(queue, ALICE_A) == queue.writes
    with pytest.raises(MobileScopeError, match="cross_identity_replay"):
        replayable(queue, ALICE_B)


def test_authorization_flags_are_literal_false() -> None:
    queue = OfflineQueue(scope=ALICE_A)
    assert queue.release_authorized is False
    assert queue.stage17_authorized is False
    assert queue.production_authorized is False
    for flag in ("release_authorized", "stage17_authorized", "production_authorized"):
        with pytest.raises(ValidationError):
            OfflineQueue.model_validate({**queue.model_dump(), flag: True})
    with pytest.raises(ValidationError):
        MobileIdentityScope.model_validate(
            {"identity": "alice", "tenant": "tenant-a", "release_authorized": True}
        )
