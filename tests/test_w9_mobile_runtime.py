"""W9.7 runtime tests: secure storage, tenant partitions, wipe, queue, push, idempotency."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from astra_coder.api import create_app
from astra_coder.auth import TokenPrincipalResolver
from astra_coder.control_plane import Stage13ControlPlane
from astra_coder.mobile_evidence import (
    ADDITIONAL_EVIDENCE,
    PLATFORM_EVIDENCE,
    SUITE_EVIDENCE,
    MobileEvidenceItem,
    MobileEvidenceManifest,
    collect_evidence_artifact,
    evaluate_mobile_evidence_report,
    evaluate_v2_gates,
    manifest_from_artifacts,
    publication_gate,
)
from astra_coder.mobile_generation import (
    PLATFORMS,
    WIPE_SEQUENCE,
    BackendContract,
    MobileIdentityScope,
    MobileScopeError,
    MobileScopeRecord,
    PlatformParity,
    QueuedWrite,
    plan_session_wipe,
)
from astra_coder.mobile_idempotency import (
    IdempotencyConflict,
    IdempotencyScope,
    ServerIdempotencyStore,
    operation_request_digest,
    require_scope_match,
)
from astra_coder.mobile_push import (
    PushEnvelope,
    ServerPushRegistry,
    authorize_deep_link,
    push_payload_digest,
    route_push,
)
from astra_coder.mobile_session import (
    AndroidKeystoreStorage,
    InMemoryKeyValueBackend,
    IOSKeychainStorage,
    JsonFileKeyValueBackend,
    SecureSessionLifecycle,
    SecureStorageError,
    secure_storage_for,
)
from astra_coder.mobile_tenant import (
    CircuitBreakerConfig,
    DurableOfflineQueue,
    LocalSessionWiper,
    SessionWipeError,
    TenantPartition,
    execute_session_wipe,
    open_partition,
)
from astra_coder.persistence import AuditLog, StateStore
from astra_coder.policy import Actor, PolicyConfig, PolicyEngine
from astra_coder.service import TaskService
from stage13_fixtures import build_stage13_fixture

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
ALICE_A = MobileIdentityScope(identity="alice", tenant="tenant-a")
ALICE_B = MobileIdentityScope(identity="alice", tenant="tenant-b")
BOB_A = MobileIdentityScope(identity="bob", tenant="tenant-a")


def queued_write(
    sequence: int = 1, *, identity: str = "alice", tenant: str = "tenant-a"
) -> QueuedWrite:
    return QueuedWrite.create(
        method="POST",
        path="/api/mobile/writes/task",
        payload_digest=DIGEST_A,
        identity=identity,
        tenant=tenant,
        contract_version="v1",
        client_sequence_id=sequence,
    )


class FailingBackend(InMemoryKeyValueBackend):
    def __init__(self, operation: str) -> None:
        super().__init__()
        self.operation = operation

    def set(self, key: str, value: str) -> None:
        if self.operation == "set":
            raise OSError("simulated secure element failure")
        super().set(key, value)

    def delete(self, key: str) -> None:
        if self.operation == "delete":
            raise OSError("simulated secure element failure")
        super().delete(key)


@pytest.mark.parametrize("platform", ["android", "ios"])
def test_secure_storage_scopes_keys_and_fails_closed(platform: str) -> None:
    backend = InMemoryKeyValueBackend()
    storage = secure_storage_for(platform, backend)
    lifecycle = SecureSessionLifecycle(storage)
    token = lifecycle.issue(ALICE_A, "token-one", now=NOW, ttl_seconds=60)
    assert isinstance(storage, AndroidKeystoreStorage | IOSKeychainStorage)
    assert token.scope == ALICE_A
    assert token.release_authorized is False
    assert lifecycle.validate(ALICE_A, "token-one", now=NOW).token_digest == token.token_digest
    keys = backend.keys("astra:tenant-a:alice:")
    assert keys == ("astra:tenant-a:alice:session_token",)
    assert backend.keys("astra:tenant-b:alice:") == ()
    lifecycle.logout(ALICE_A)
    assert backend.keys("astra:tenant-a:alice:") == ()
    with pytest.raises(SecureStorageError, match="session_missing"):
        lifecycle.validate(ALICE_A, "token-one", now=NOW)


def test_unavailable_and_failing_secure_storage_fail_closed() -> None:
    storage = AndroidKeystoreStorage(InMemoryKeyValueBackend(), available=False)
    with pytest.raises(SecureStorageError, match="secure_storage_unavailable"):
        storage.put("astra:tenant-a:alice:session_token", "x")
    failing = IOSKeychainStorage(FailingBackend("set"))
    with pytest.raises(SecureStorageError, match="secure_storage_write_failed"):
        failing.put("astra:tenant-a:alice:session_token", "x")
    failing_delete = AndroidKeystoreStorage(FailingBackend("delete"))
    failing_delete.put("astra:tenant-a:alice:session_token", "x")
    with pytest.raises(SecureStorageError, match="secure_storage_delete_failed"):
        failing_delete.delete("astra:tenant-a:alice:session_token")


def test_secure_session_lifecycle_rotation_expiry_and_scope() -> None:
    lifecycle = SecureSessionLifecycle(IOSKeychainStorage(InMemoryKeyValueBackend()))
    lifecycle.issue(ALICE_A, "token-one", now=NOW, ttl_seconds=60)
    with pytest.raises(SecureStorageError, match="session_already_active"):
        lifecycle.issue(ALICE_A, "token-two", now=NOW, ttl_seconds=60)
    rotated = lifecycle.rotate(ALICE_A, "token-one", "token-two", now=NOW, ttl_seconds=60)
    assert rotated.generation == 2
    with pytest.raises(SecureStorageError, match="token_mismatch"):
        lifecycle.validate(ALICE_A, "token-one", now=NOW)
    assert lifecycle.validate(ALICE_A, "token-two", now=NOW).generation == 2
    with pytest.raises(SecureStorageError, match="session_missing"):
        lifecycle.validate(ALICE_B, "token-two", now=NOW)
    with pytest.raises(SecureStorageError, match="session_expired_or_revoked"):
        lifecycle.validate(ALICE_A, "token-two", now=NOW + timedelta(seconds=61))
    with pytest.raises(MobileScopeError, match="token_reuse"):
        lifecycle.issue(ALICE_A, "token-three", now=NOW, ttl_seconds=60)
        lifecycle.rotate(ALICE_A, "token-three", "token-three", now=NOW)


def test_file_backend_persists_and_corruption_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "secure.json"
    lifecycle = SecureSessionLifecycle(AndroidKeystoreStorage(JsonFileKeyValueBackend(path)))
    lifecycle.issue(ALICE_A, "token-one", now=NOW, ttl_seconds=60)
    reopened = SecureSessionLifecycle(AndroidKeystoreStorage(JsonFileKeyValueBackend(path)))
    assert reopened.validate(ALICE_A, "token-one", now=NOW).scope == ALICE_A
    path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(SecureStorageError, match="secure_storage_corrupt"):
        reopened.validate(ALICE_A, "token-one", now=NOW)


def test_tenant_partition_isolation_and_fencing(tmp_path: Path) -> None:
    partition = open_partition(ALICE_A, tmp_path)
    partition.put_cache(ALICE_A, "tasks", DIGEST_A)
    assert partition.get_cache(ALICE_A, "tasks") == DIGEST_A
    with pytest.raises(MobileScopeError, match="cross_tenant_access"):
        partition.get_cache(ALICE_B, "tasks")
    with pytest.raises(MobileScopeError, match="cross_tenant_access"):
        partition.put_cache(BOB_A, "tasks", DIGEST_B)
    with pytest.raises(MobileScopeError, match="contract_version_mismatch"):
        partition.put_cache(ALICE_A, "tasks2", DIGEST_B, contract_version="v2")
    fence = partition.fence_generation(ALICE_A)
    assert partition.get_cache(ALICE_A, "tasks", fence_generation=fence) == DIGEST_A
    advanced = partition.advance_fence(ALICE_A)
    assert advanced == fence + 1
    with pytest.raises(MobileScopeError, match="stale_request_fence"):
        partition.get_cache(ALICE_A, "tasks", fence_generation=fence)
    partition.close()
    reopened = TenantPartition(tmp_path / "astra_tenant-a_alice.db", ALICE_A)
    assert reopened.get_cache(ALICE_A, "tasks") == DIGEST_A
    reopened.close()
    with pytest.raises(MobileScopeError, match="partition_scope_mismatch"):
        TenantPartition(tmp_path / "astra_tenant-a_alice.db", ALICE_B)
    with pytest.raises(ValidationError, match="invalid_scope_component"):
        MobileIdentityScope(identity="bad:name", tenant="tenant-a")


def test_wipe_executes_in_fixed_order_and_stops_on_failure() -> None:
    plan = plan_session_wipe(ALICE_A, ALICE_B)
    order: list[str] = []
    handlers = {step: (lambda step=step: order.append(step)) for step in WIPE_SEQUENCE}
    execution = execute_session_wipe(plan, handlers)
    assert execution.completed is True
    assert execution.executed_steps == WIPE_SEQUENCE
    assert order == list(WIPE_SEQUENCE)
    assert execution.release_authorized is False
    assert execution.stage17_authorized is False
    assert execution.production_authorized is False

    failing = dict(handlers)

    def explode() -> None:
        raise RuntimeError("disk failure")

    failing["clear_memory_cache"] = explode
    with pytest.raises(SessionWipeError) as caught:
        execute_session_wipe(plan, failing)
    assert caught.value.execution.completed is False
    assert caught.value.execution.failed_step == "clear_memory_cache"
    assert caught.value.execution.executed_steps == (
        "stop_network_sync",
        "delete_session_tokens",
    )


def test_local_session_wiper_clears_scope_and_quarantines_queue(tmp_path: Path) -> None:
    backend = InMemoryKeyValueBackend()
    storage = AndroidKeystoreStorage(backend)
    lifecycle = SecureSessionLifecycle(storage)
    lifecycle.issue(ALICE_A, "token-one", now=NOW, ttl_seconds=60)
    partition = open_partition(ALICE_A, tmp_path)
    partition.put_cache(ALICE_A, "tasks", DIGEST_A)
    partition.close()
    queue = DurableOfflineQueue(tmp_path / "astra_tenant-a_alice.db", ALICE_A)
    queue.enqueue(queued_write())
    queue.close()
    events: list[str] = []
    wiper = LocalSessionWiper(
        tmp_path,
        storage,
        stop_network=lambda: events.append("stopped"),
        clear_memory=lambda: events.append("memory"),
    )
    execution, quarantine = wiper.wipe(plan_session_wipe(ALICE_A, ALICE_B))
    assert execution.completed is True
    assert events == ["stopped", "memory"]
    assert storage.get("astra:tenant-a:alice:session_token") is None
    assert not (tmp_path / "astra_tenant-a_alice.db").exists()
    assert quarantine.active == ALICE_B
    assert len(quarantine.quarantined) == 1
    assert quarantine.requires_explicit_confirmation is True
    assert quarantine.release_authorized is False


def test_durable_queue_persists_fifo_and_handles_idempotency(tmp_path: Path) -> None:
    path = tmp_path / "astra_tenant-a_alice.db"
    queue = DurableOfflineQueue(path, ALICE_A)
    first, second = queued_write(1), queued_write(2)
    queue.enqueue(first)
    queue.enqueue(first)
    assert queue.enqueue(first) == first
    with pytest.raises(MobileScopeError, match="operation_id_conflict"):
        conflicting = QueuedWrite.model_validate({**first.model_dump(), "payload_digest": DIGEST_B})
        queue.enqueue(conflicting)
    with pytest.raises(MobileScopeError, match="cross_scope_write"):
        queue.enqueue(queued_write(3, tenant="tenant-b"))
    queue.enqueue(second)
    queue.close()
    reopened = DurableOfflineQueue(path, ALICE_A)
    assert [write.operation_id for write in reopened.pending(ALICE_A)] == [
        first.operation_id,
        second.operation_id,
    ]
    result = reopened.drain((200, 200), now=NOW)
    assert result.applied == (first.operation_id, second.operation_id)
    assert result.queue_pending == 0
    assert result.circuit_state == "closed"
    assert result.release_authorized is False
    with pytest.raises(MobileScopeError, match="unknown_operation"):
        reopened.acknowledge(first.operation_id)
    reopened.close()


def test_terminal_status_stops_drain_and_retry_increments(tmp_path: Path) -> None:
    queue = DurableOfflineQueue(tmp_path / "q.db", ALICE_A)
    first, second = queued_write(1), queued_write(2)
    queue.enqueue_many((first, second))
    result = queue.drain((403, 200), now=NOW)
    assert result.applied == ()
    assert result.terminal_failure == first.operation_id
    assert result.queue_pending == 1
    with pytest.raises(MobileScopeError, match="write_terminal"):
        queue.mark_terminal(first.operation_id)
    retry = queue.drain((500,), now=NOW)
    assert retry.retry_stopped == second.operation_id
    assert queue.pending(ALICE_A)[0].attempts == 1
    with pytest.raises(MobileScopeError, match="cross_identity_replay"):
        queue.pending(ALICE_B)
    queue.close()


def test_circuit_breaker_opens_half_opens_and_closes(tmp_path: Path) -> None:
    queue = DurableOfflineQueue(
        tmp_path / "q.db",
        ALICE_A,
        circuit=CircuitBreakerConfig(failure_threshold=2, cooldown_seconds=10),
    )
    write = queued_write()
    queue.enqueue(write)
    first = queue.drain((503,), now=NOW)
    assert first.circuit_state == "closed"
    assert first.circuit_opened is False
    second = queue.drain((503,), now=NOW)
    assert second.circuit_state == "open"
    assert second.circuit_opened is True
    suppressed = queue.drain((200,), now=NOW + timedelta(seconds=5))
    assert suppressed.circuit_state == "open"
    assert suppressed.applied == ()
    half_open = queue.drain((503,), now=NOW + timedelta(seconds=11))
    assert half_open.circuit_state == "open"
    assert half_open.circuit_opened is True
    closed = queue.drain((200,), now=NOW + timedelta(seconds=25))
    assert closed.circuit_state == "closed"
    assert closed.applied == (write.operation_id,)
    assert closed.queue_pending == 0
    queue.close()


def test_queue_quarantine_requires_explicit_confirmation(tmp_path: Path) -> None:
    queue = DurableOfflineQueue(tmp_path / "q.db", ALICE_A)
    queue.enqueue(queued_write())
    record = queue.quarantine_for_switch(ALICE_A, ALICE_B)
    assert len(record.quarantined) == 1
    assert record.active == ALICE_B
    assert queue.pending(ALICE_A) == ()
    assert queue.quarantined_count() == 1
    assert queue.resolve_quarantine(confirm=False) == 0
    assert queue.quarantined_count() == 1
    assert queue.resolve_quarantine(confirm=True) == 1
    assert queue.quarantined_count() == 0
    with pytest.raises(MobileScopeError, match="cross_scope_write"):
        queue.quarantine_for_switch(ALICE_B, BOB_A)
    queue.close()


def test_push_routing_filters_scope_expiry_digest_and_deep_links() -> None:
    payload = {"task": "task-1", "status": "done"}
    envelope = PushEnvelope(
        notification_id="n1",
        target_tenant_id="tenant-a",
        target_identity_id="alice",
        payload_digest=push_payload_digest(payload),
        expires_at=NOW + timedelta(minutes=5),
        deep_link="astra://tasks/task-1?view=compact",
    )
    accepted = route_push(envelope, ALICE_A, payload, now=NOW, role="developer")
    assert accepted.accepted is True
    assert accepted.target_path == "/tasks/task-1"
    assert accepted.release_authorized is False
    mismatch = route_push(
        envelope.model_copy(update={"target_tenant_id": "tenant-b"}),
        ALICE_A,
        payload,
        now=NOW,
    )
    assert mismatch.accepted is False and mismatch.reason == "scope_mismatch"
    expired = route_push(envelope, ALICE_A, payload, now=NOW + timedelta(minutes=6))
    assert expired.accepted is False and expired.reason == "expired"
    tampered = route_push(envelope, ALICE_A, {"task": "task-1"}, now=NOW)
    assert tampered.accepted is False and tampered.reason == "digest_mismatch"
    denied_role = route_push(envelope, ALICE_A, payload, now=NOW, role="viewer")
    assert denied_role.accepted is False and denied_role.reason == "deep_link_denied"
    assertion = authorize_deep_link("https://evil.example/tasks/1", ALICE_A, "admin")
    assert assertion.allowed is False and assertion.reason == "invalid_scheme"
    override = authorize_deep_link("astra://tasks/1?tenant_id=tenant-b", ALICE_A, "admin")
    assert override.allowed is False and override.reason == "scope_override"
    settings_link = authorize_deep_link("astra://settings/1", ALICE_A, "admin")
    assert settings_link.allowed is True
    assert settings_link.normalized_path == "/settings/1"
    with pytest.raises(ValidationError):
        PushEnvelope.model_validate(
            {**envelope.model_dump(), "expires_at": datetime(2026, 12, 17, 12, 0)}
        )


def test_push_registry_isolates_tenants_and_persists(tmp_path: Path) -> None:
    path = tmp_path / "push.sqlite3"
    registry = ServerPushRegistry(path)
    record = registry.register(ALICE_A, "android", DIGEST_A)
    assert record.release_authorized is False
    assert registry.register(ALICE_A, "android", DIGEST_A) == record
    assert len(registry.registrations(ALICE_A)) == 1
    assert registry.registrations(ALICE_B) == ()
    assert registry.deregister(ALICE_B, DIGEST_A) == 0
    assert len(registry.registrations(ALICE_A)) == 1
    registry.close()
    reopened = ServerPushRegistry(path)
    assert len(reopened.registrations(ALICE_A)) == 1
    assert reopened.deregister(ALICE_A, DIGEST_A, platform="android") == 1
    assert reopened.registrations(ALICE_A) == ()
    with pytest.raises(MobileScopeError, match="invalid_device_token_digest"):
        reopened.register(ALICE_A, "ios", "not-a-digest")
    reopened.close()


def test_server_idempotency_reservation_replay_conflict_and_restart(tmp_path: Path) -> None:
    path = tmp_path / "idempotency.sqlite3"
    scope = IdempotencyScope(tenant_id="tenant-a", identity_id="alice")
    other = IdempotencyScope(tenant_id="tenant-b", identity_id="alice")
    digest = operation_request_digest("task:create", DIGEST_A)
    calls = 0

    def handler() -> dict[str, object]:
        nonlocal calls
        calls += 1
        return {"accepted": True, "operation": "task:create", "payload_digest": DIGEST_A}

    store = ServerIdempotencyStore(path)
    assert store.schema_version() == 1
    first = store.execute(scope, "task:create", "key-00000001", digest, handler, now=NOW)
    assert first.replayed is False
    assert calls == 1
    replay = store.execute(scope, "task:create", "key-00000001", digest, handler, now=NOW)
    assert replay.replayed is True
    assert replay.response_json == first.response_json
    assert calls == 1
    with pytest.raises(IdempotencyConflict, match="payload_digest_conflict"):
        store.execute(
            scope,
            "task:create",
            "key-00000001",
            operation_request_digest("task:create", DIGEST_B),
            handler,
            now=NOW,
        )
    with pytest.raises(MobileScopeError, match="invalid_idempotency_key"):
        store.execute(scope, "task:create", "short", digest, handler, now=NOW)
    with pytest.raises(MobileScopeError, match="cross_tenant_request"):
        require_scope_match(scope, other)
    store.close()
    reopened = ServerIdempotencyStore(path)
    persisted = reopened.lookup(scope, "task:create", "key-00000001")
    assert persisted is not None and persisted.status == "completed"
    assert reopened.lookup(other, "task:create", "key-00000001") is None
    reopened.close()


def test_shared_backend_contract_digest_matches_mobile_typescript_client() -> None:
    contract = BackendContract.seal(
        api_version="v1",
        auth_scheme="bearer+jwt",
        rbac_model="role-capability",
        tenant_model="authenticated-actor-tenant",
    )
    assert contract.contract_digest == (
        "2a15145ed3e512a082bbb6987b6eccf312d3ae1f999af1def3ccc00cf8a9decb"
    )
    assert contract.verified() is True


def _mobile_contract_scope() -> MobileScopeRecord:
    contract = BackendContract.seal(
        api_version="v1",
        auth_scheme="bearer+jwt",
        rbac_model="role-capability",
        tenant_model="authenticated-actor-tenant",
    )
    platforms = tuple(
        PlatformParity(
            platform=platform,
            bound_contract_digest=contract.contract_digest,
            api_parity=True,
            auth_parity=True,
            rbac_parity=True,
            tenant_parity=True,
        )
        for platform in PLATFORMS
    )
    scope = MobileScopeRecord(
        scope_id="mobile-runtime",
        backend=contract,
        platforms=platforms,
        scope_approved=True,
    )
    return scope


def _all_items(passed: bool = True) -> tuple[MobileEvidenceItem, ...]:
    items = [
        MobileEvidenceItem(kind=kind, evidence_digest=DIGEST_A, passed=passed)
        for kind in (*SUITE_EVIDENCE, *ADDITIONAL_EVIDENCE)
    ]
    for kind in PLATFORM_EVIDENCE:
        for platform in PLATFORMS:
            items.append(
                MobileEvidenceItem(
                    kind=kind,
                    platform=platform,
                    evidence_digest=DIGEST_B,
                    passed=passed,
                )
            )
    return tuple(items)


def test_v2_gates_block_missing_platform_evidence_and_never_authorize() -> None:
    scope = _mobile_contract_scope()
    incomplete = MobileEvidenceManifest(
        scope_digest=scope.digest(),
        items=tuple(
            item
            for item in _all_items()
            if not (item.kind == "automated_builds" and item.platform == "ios")
        ),
    )
    gates = {gate.gate_id: gate for gate in evaluate_v2_gates(scope, incomplete)}
    assert len(gates) == 12
    assert gates["V2-G03"].status == "BLOCKED"
    assert "missing_or_failed:automated_builds:ios" in gates["V2-G03"].blocking_reasons
    assert gates["V2-G12"].status == "BLOCKED"
    assert "separate_human_approval_required" in gates["V2-G12"].blocking_reasons
    complete = MobileEvidenceManifest(scope_digest=scope.digest(), items=_all_items())
    pending = evaluate_mobile_evidence_report(scope, complete)
    assert pending.decision.ready is True
    assert pending.publication_authorized is False
    assert pending.gates[-1].status == "BLOCKED"
    gate = publication_gate("android", human_approval_digest=DIGEST_A)
    approved = evaluate_mobile_evidence_report(scope, complete, publication_gate=gate)
    assert approved.gates[-1].status == "PASS"
    assert approved.publication_authorized is False
    assert approved.release_authorized is False
    assert approved.stage17_authorized is False
    assert approved.production_authorized is False


def test_evidence_artifact_hashes_actual_file_and_missing_fails(tmp_path: Path) -> None:
    artifact = tmp_path / "pytest.log"
    artifact.write_text("1 passed\n", encoding="utf-8")
    collected = collect_evidence_artifact(
        "contract_parity",
        artifact,
        collector="pytest",
        command="pytest -rs",
        passed=True,
        recorded_at=NOW,
    )
    assert collected.artifact_digest == hashlib.sha256(artifact.read_bytes()).hexdigest()
    scope = _mobile_contract_scope()
    manifest = manifest_from_artifacts(scope.digest(), (collected,))
    assert len(manifest.items) == 1
    with pytest.raises(ValueError, match="evidence_artifact_missing"):
        collect_evidence_artifact(
            "automated_builds",
            tmp_path / "missing.apk",
            collector="gradle",
            command="./gradlew assembleRelease",
            passed=True,
            platform="android",
            recorded_at=NOW,
        )


def test_mobile_api_session_push_and_idempotent_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, _, _ = build_stage13_fixture(tmp_path, monkeypatch)
    store = StateStore(settings.database_url)
    audit = AuditLog(store)
    policy = PolicyEngine(PolicyConfig(repo_root=settings.repo_root))
    service = TaskService(store, policy, audit)
    control = Stage13ControlPlane(settings, service)
    resolver = TokenPrincipalResolver(
        {
            "alice-token": Actor(actor_id="alice", role="developer", tenant_id="tenant-a"),
            "viewer-token": Actor(actor_id="viewer", role="viewer", tenant_id="tenant-a"),
            "bob-token": Actor(actor_id="bob", role="developer", tenant_id="tenant-b"),
        }
    )
    app = create_app(
        service=service,
        principal_resolver=resolver,
        settings=settings,
        control_plane=control,
    )
    alice = {"Authorization": "Bearer alice-token"}
    bob = {"Authorization": "Bearer bob-token"}
    viewer = {"Authorization": "Bearer viewer-token"}
    with TestClient(app) as client:
        session = client.get("/api/v1/session", headers=alice)
        assert session.status_code == 200
        assert session.json()["tenant_id"] == "tenant-a"
        assert session.json()["identity_id"] == "alice"
        assert len(session.json()["contract_digest"]) == 64
        assert client.get("/api/v1/session").status_code == 401

        registered = client.post(
            "/api/push/registrations",
            json={"platform": "android", "device_token_digest": DIGEST_A},
            headers=alice,
        )
        assert registered.status_code == 201
        assert registered.json()["registered"] is True
        assert registered.json()["release_authorized"] is False
        assert client.get("/api/push/registrations", headers=bob).json() == []
        assert client.delete(f"/api/push/registrations/{DIGEST_A}", headers=bob).status_code == 404
        assert len(client.get("/api/push/registrations", headers=alice).json()) == 1
        assert (
            client.delete(f"/api/push/registrations/{DIGEST_A}", headers=alice).status_code == 200
        )

        write_headers = {**alice, "Idempotency-Key": "key-00000001"}
        body = {"payload_digest": DIGEST_A}
        created = client.post("/api/mobile/writes/task%3Acreate", json=body, headers=write_headers)
        assert created.status_code == 201, created.text
        assert created.json()["accepted"] is True
        assert created.json()["replayed"] is False
        replayed = client.post("/api/mobile/writes/task%3Acreate", json=body, headers=write_headers)
        assert replayed.status_code == 200
        assert replayed.json()["replayed"] is True
        conflict = client.post(
            "/api/mobile/writes/task%3Acreate",
            json={"payload_digest": DIGEST_B},
            headers=write_headers,
        )
        assert conflict.status_code == 409
        assert conflict.json()["detail"] == "payload_digest_conflict"
        assert (
            client.post(
                "/api/mobile/writes/task%3Acreate",
                json=body,
                headers={**viewer, "Idempotency-Key": "key-00000002"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/mobile/writes/task%3Acreate",
                json=body,
                headers={"Authorization": "Bearer missing", "Idempotency-Key": "key-00000003"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/mobile/writes/task%3Acreate",
                json=body,
                headers=alice,
            ).status_code
            == 422
        )
        assert control.service.audit.verify_chain() is True
        decisions = [
            event.decision
            for event in control.service.audit.events()
            if event.action == "mobile_write"
        ]
        assert decisions == ["created", "replayed"]

    second_app = create_app(
        service=service,
        principal_resolver=resolver,
        settings=settings,
        control_plane=control,
    )
    with TestClient(second_app) as client:
        replay = client.post(
            "/api/mobile/writes/task%3Acreate",
            json=body,
            headers={"Authorization": "Bearer alice-token", "Idempotency-Key": "key-00000001"},
        )
        assert replay.status_code == 200
        assert replay.json()["replayed"] is True
        isolated = client.post(
            "/api/mobile/writes/task%3Acreate",
            json=body,
            headers={"Authorization": "Bearer bob-token", "Idempotency-Key": "key-00000001"},
        )
        assert isolated.status_code == 201
        assert isolated.json()["tenant_id"] == "tenant-b"
