"""Exercise the HTTP API and inspect both stores from inside the API container."""

import json
import os
import time
from decimal import Decimal

import httpx

from astra_coder.audit_bridge import LedgerTransitionBridge
from astra_coder.config import load_settings
from astra_coder.control_plane import stage13_ledger_path
from astra_coder.persistence import AuditLog, StateStore


def check_lifecycle(client: httpx.Client, operator: str, expected: str) -> int:
    identities = json.loads(os.environ["ASTRA_AUTH_TOKENS"])

    def headers(role: str) -> dict[str, str]:
        identity = next(key for key, actor in identities.items() if actor["role"] == role)
        return {"Authorization": f"Bearer {identity}"}

    code = f"def add(left, right):\n    return left {operator} right\n"
    plan = {
        "goal": "implement addition",
        "steps": [{"tool": "write_patch", "payload": {"path": "demo_math.py", "content": code}}],
    }
    body = {"prompt": json.dumps(plan), "repo_path": "/repositories/repo", "risk": "T2"}
    admin = headers("admin")
    assert client.post("/api/v1/tasks", json=body).status_code == 401
    assert client.post("/api/v1/tasks", json=body, headers=headers("viewer")).status_code == 403
    created = client.post("/api/v1/tasks", json=body, headers=admin)
    assert created.status_code == 201, created.text
    task_id = created.json()["id"]
    assert created.json()["state"] == "awaiting_approval"
    path = f"/tasks/{task_id}"

    def mutate(role: str, action: str, operation: str) -> int:
        auth = headers(role)
        binding = client.get(f"{path}/binding/{operation}", headers=auth)
        assert binding.status_code == 200
        auth["X-Astra-Binding"] = binding.json()["binding"]
        return client.post(f"{path}/{action}", headers=auth).status_code

    assert mutate("admin", "execute", "request_execution") == 403
    assert mutate("admin", "approve", "approve") == 403
    assert mutate("reviewer", "approve", "approve") == 200
    assert mutate("admin", "execute", "request_execution") == 202
    settings = load_settings()
    store = StateStore(settings.database_url)
    audit = AuditLog(store)
    deadline = time.monotonic() + 120
    last_status = "worker completion pending"
    while time.monotonic() < deadline:
        response = client.get(f"{path}/result", headers=admin)
        if response.status_code >= 500:
            last_status = f"result endpoint returned {response.status_code}: {response.text}"
            time.sleep(0.5)
            continue
        durable = response.raise_for_status().json()
        actions = [entry.action for entry in audit.events(task_id)]
        if durable["result"] and actions[-1] in {"worker_completed", "worker_failed"}:
            break
        time.sleep(0.5)
    else:
        raise AssertionError(
            f"{task_id} did not finish, audit actions {actions}; last status: {last_status}"
        )
    result = durable["result"]
    assert durable["request"]["worker_id"] == "compose-worker"
    assert result["task"]["state"] == expected, result["task"]["failure_reason"]
    assert durable["request"]["status"] == expected
    status = client.get(f"/api/v1{path}", headers=admin).raise_for_status().json()
    assert status["state"] == expected
    success = expected == "succeeded"
    (gate,) = result["verification"]["gates"]
    assert gate["name"] == "tests" and gate["exit_code"] == (0 if success else 1), gate["stderr"]
    assert gate["status"] == ("passed" if success else "failed")
    if not success:
        assert "test_real_workspace_function" in gate["stdout"]
    required = ["submit", "approve", "execute_requested", "worker_claimed", "worker_workspace"]
    required.append("worker_completed" if success else "worker_failed")
    assert actions == required
    assert audit.verify_chain()
    bridge = LedgerTransitionBridge(stage13_ledger_path(settings))
    report = client.get("/api/v1/audit/verify", headers=admin).raise_for_status().json()
    assert report["verified"] and report["audit_events"] == len(audit.events())
    assert report["ledger_events"] == bridge.verify()
    states = [
        row["payload"][1]
        for row in bridge.records()
        if row["event_type"] == "TASK" and row["payload"][0] == task_id
    ]
    assert states == ["Pending", "Approved", "Running", "Completed" if success else "Failed"]
    stored = store.get_task(task_id)
    assert stored and stored.tokens == status["tokens"] == result["task"]["tokens"]
    print(task_id, actions, states, gate["status"], gate["exit_code"], report, stored.tokens)
    store.engine.dispose()
    return stored.tokens


def main() -> None:
    with httpx.Client(base_url="http://127.0.0.1:8000", trust_env=False, timeout=15) as client:
        for _ in range(60):
            try:
                if client.get("/api/v1/health").status_code == 200:
                    break
            except httpx.ConnectError:
                pass
            time.sleep(0.5)
        total = check_lifecycle(client, "+", "succeeded")
        total += check_lifecycle(client, "-", "failed")
        identities = json.loads(os.environ["ASTRA_AUTH_TOKENS"])
        reviewer = next(key for key, actor in identities.items() if actor["role"] == "reviewer")
        response = client.get(
            "/api/v1/cost/report", headers={"Authorization": f"Bearer {reviewer}"}
        )
        costs = response.raise_for_status().json()
        assert costs["total_tokens"] == total == 0
        assert costs["prompt_tokens"] == costs["completion_tokens"] == costs["records"] == 0
        assert costs["models"] == [] and Decimal(costs["estimated_cost"]) == 0
        print("structured worker", total, "tokens, cost", costs["estimated_cost"])


if __name__ == "__main__":
    main()
