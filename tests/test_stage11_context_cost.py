import json
from dataclasses import replace
from decimal import Decimal

import pytest

from astra_coder.context_cost import (
    BudgetExceeded,
    ContextOptimizer,
    CostTracker,
    PrefixCache,
    SecurityContext,
    tokens,
)


def test_cost_receipt_and_tamper(tmp_path):
    audit = tmp_path / "audit.json"
    tracker = CostTracker(audit, "local", Decimal(2), Decimal(4), 1000, Decimal(1))
    record = tracker.record("abcd", "xy")
    assert tokens("abcd") == 4
    assert Decimal(record.estimated_cost) == Decimal("0.000016")
    tracker.verify(record)
    assert "STAGE11_COST" in audit.read_text()
    assert json.loads(audit.read_text())["events"][0]["timestamp_utc"]
    with pytest.raises(PermissionError, match="tampered"):
        tracker.verify(replace(record, estimated_cost="0"))


@pytest.mark.parametrize("limit,cost", [(3, "1"), (100, "0")])
def test_budget_fail_closed(tmp_path, limit, cost):
    tracker = CostTracker(
        tmp_path / "audit.json", "local", Decimal(1), Decimal(1), limit, Decimal(cost)
    )
    with pytest.raises(BudgetExceeded, match="Human Sovereign Root"):
        tracker.record("long prompt", "completion")


SCOPE = SecurityContext("original plan", "Ed25519-signature", "R1/R2/R3", "reviewer-read-only")


def test_compaction_preserves_security():
    optimizer = ContextOptimizer(SCOPE)
    result = optimizer.compact(("old" * 1000, "recent"), 250, lambda history: "summary")
    assert result.security == SCOPE
    assert "summary" in result.history and "recent" in result.history
    optimizer.validate(result)
    with pytest.raises(PermissionError):
        optimizer.validate(replace(result, security=replace(SCOPE, signature="summary")))
    with pytest.raises(BudgetExceeded):
        optimizer.compact(("recent",), 1, lambda history: "")


def test_cache_rechecks_scope_and_expiry():
    now = [100.0]
    cache = PrefixCache(lambda: now[0])
    cache.put("prompt", SCOPE, "local", "response", 110, lambda: True)
    assert cache.get("prompt", SCOPE, "local", lambda: True) == "response"
    assert (
        cache.get("prompt", replace(SCOPE, role_boundary="editor"), "local", lambda: True) is None
    )
    with pytest.raises(PermissionError, match="RBAC"):
        cache.get("prompt", SCOPE, "local", lambda: False)
    now[0] = 110
    with pytest.raises(PermissionError, match="expired"):
        cache.get("prompt", SCOPE, "local", lambda: True)
