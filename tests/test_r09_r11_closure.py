"""Raw privilege and policy configuration boundary checks."""

import pytest

from astra_coder.persistence import StateStore
from astra_coder.policy import Action, Actor, PolicyDenied, PolicyEngine
from astra_coder.runtime import RiskTier
from astra_coder.service import ServiceError, TaskService


def test_spoofed_admin_cannot_read_control_state(tmp_path):
    service = TaskService(StateStore(f"sqlite:///{tmp_path / 'state.db'}"), PolicyEngine())
    with pytest.raises(ServiceError):
        service.get_kill_switch(Actor(actor_id="spoof", role="admin"))


@pytest.mark.parametrize("role", ["viewer", "reviewer", "unknown", "ADMIN"])
def test_unprivileged_roles_cannot_execute(role):
    decision = PolicyEngine().evaluate(
        Actor(actor_id="fixture", role=role), Action.EXECUTE, RiskTier.T0, "fixture"
    )
    assert not decision.allowed


def test_malformed_policy_is_rejected():
    with pytest.raises(PolicyDenied, match="configuration"):
        PolicyEngine(config={})


@pytest.mark.parametrize("iteration", range(5))
def test_expired_lease_concurrent_reclaim_and_fencing(tmp_path, iteration):
    from concurrent.futures import ThreadPoolExecutor
    from datetime import UTC, datetime, timedelta
    from threading import Barrier

    from astra_coder.persistence import PersistenceError
    from astra_coder.runtime import Task, TaskState

    now = [datetime(2026, 12, 12, tzinfo=UTC)]
    url = f"sqlite:///{tmp_path / 'leases.db'}"
    stores = [StateStore(url, clock=lambda: now[0]) for _ in range(2)]
    task = Task(prompt="lease race", repo_path=str(tmp_path), state=TaskState.CONTEXT_BUILT)
    stores[0].save_task(task)
    stores[0].enqueue_execution(task.id, "developer")
    original = stores[0].claim_next_execution("old", lease_seconds=1)
    assert original is not None
    assert not stores[1].reclaim_expired_execution(task.id)
    now[0] += timedelta(seconds=2)
    barrier = Barrier(2)

    def reclaim(store):
        barrier.wait(timeout=10)
        return store.reclaim_expired_execution(task.id)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(reclaim, stores))
    assert sorted(results) == [False, True]
    with ThreadPoolExecutor(max_workers=2) as pool:
        claims = list(pool.map(lambda store: store.claim_next_execution("new"), stores))
    winners = [claim for claim in claims if claim is not None]
    assert len(winners) == 1
    winner = winners[0]
    assert winner.fencing_token > original.fencing_token
    for store in stores:
        with pytest.raises(PersistenceError, match="fenced"):
            store.require_execution_lease(task.id, "old", original.fencing_token)
        with pytest.raises(PersistenceError, match="fenced"):
            store.renew_execution_lease(task.id, "new", original.fencing_token)
        assert store.require_execution_lease(task.id, "new", winner.fencing_token)
    assert stores[0].get_task(task.id).state is TaskState.CONTEXT_BUILT
