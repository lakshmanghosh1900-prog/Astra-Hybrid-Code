import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from decimal import Decimal

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from astra_coder.audit_ledger import AuditLedger, LedgerError, StateReconstructor
from astra_coder.context_cost import CostTracker


def test_restart_and_idempotency(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "ledger.db"
    ledger = AuditLedger(path, key, "sovereign")
    for index, state in enumerate(["Pending", "Approved", "Running", "Completed"]):
        ledger.task(str(index), "task", state)
    ledger.bind_role("role", "agent", "reviewer")
    for event in ["R1", "R2", "R3", "GIT_MUTATION", "VERIFICATION", "COST_LIMIT"]:
        head = ledger.append(event, event, "reviewer", json.dumps({"exit": 0}))
        assert ledger.append(event, event, "reviewer", json.dumps({"exit": 0})) == head
    before = StateReconstructor(ledger).rebuild()
    ledger.close()
    reopened = AuditLedger(path, key, "sovereign")
    assert StateReconstructor(reopened).rebuild() == before
    assert before["TASK:task"] == "Completed"
    reopened.close()


def test_rollback_and_access(tmp_path):
    key = Ed25519PrivateKey.generate()
    with pytest.raises(PermissionError):
        AuditLedger(tmp_path / "denied.db", key, "editor")
    ledger = AuditLedger(tmp_path / "ledger.db", key, "sovereign")
    ledger.task("one", "task", "Pending")
    with pytest.raises(LedgerError):
        ledger.task("two", "task", "Completed")
    ledger.db.execute(
        "CREATE TRIGGER fail_insert BEFORE INSERT ON events "
        "BEGIN SELECT RAISE(ABORT, 'simulated disk failure'); END"
    )
    with pytest.raises(sqlite3.IntegrityError):
        ledger.task("three", "task", "Approved")
    assert ledger.db.execute("SELECT count(*) FROM events").fetchone()[0] == 1
    assert not ledger.db.in_transaction
    with pytest.raises(PermissionError):
        ledger.append("four", "TASK", "editor", '["task","Approved"]')
    ledger.close()


def test_tamper_startup_and_append_only(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "ledger.db"
    ledger = AuditLedger(path, key, "sovereign")
    ledger.task("one", "task", "Pending")
    for statement in ["DELETE FROM events", "UPDATE events SET payload_hash='tampered'"]:
        with pytest.raises(sqlite3.IntegrityError):
            ledger.db.execute(statement)
    ledger.db.execute("DROP TRIGGER events_update")
    ledger.db.execute("UPDATE events SET payload_hash='tampered'")
    ledger.close()
    with pytest.raises(LedgerError, match="startup"):
        AuditLedger(path, key, "sovereign")


def test_cost_binding_and_concurrent_writers(tmp_path):
    path = tmp_path / "ledger.db"
    key = Ed25519PrivateKey.generate()
    ledger = AuditLedger(path, key, "sovereign")
    tracker = CostTracker(tmp_path / "cost.json", "local", Decimal(1), Decimal(1), 100, Decimal(1))
    record = tracker.record("prompt", "completion")
    ledger.cost("cost", record, tracker)
    with pytest.raises(PermissionError):
        ledger.cost("tampered", replace(record, estimated_cost="999"), tracker)
    ledger.close()

    def write(index):
        connection = AuditLedger(path, key, "sovereign")
        connection.append(str(index), "VERIFICATION", "reviewer", str(index))
        connection.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(write, range(12)))
    reopened = AuditLedger(path, key, "sovereign")
    assert reopened.db.execute("SELECT count(*) FROM events").fetchone()[0] == 13
    reopened.verify()
    reopened.close()


def test_sqlite_authorizer_denies_agent_access(tmp_path):
    ledger = AuditLedger(tmp_path / "access.db", Ed25519PrivateKey.generate(), "sovereign")
    ledger.task("task", "one", "Pending")
    for role in ["architect", "editor", "reviewer"]:
        connection = ledger.connection_for(role)
        for sql in ["SELECT * FROM events", "DELETE FROM events", "DROP TABLE events"]:
            with pytest.raises(sqlite3.DatabaseError):
                connection.execute(sql)
        connection.close()
    auditor = ledger.connection_for("auditor")
    assert len(auditor.execute("SELECT * FROM events").fetchall()) == 1
    with pytest.raises(sqlite3.DatabaseError):
        auditor.execute("DELETE FROM events")
    auditor.close()
    ledger.close()


def test_runtime_cost_capture_and_database_failure(tmp_path):
    tracker = CostTracker(tmp_path / "cost.json", "local", Decimal(1), Decimal(1), 10, Decimal(1))
    tracker.record("p", "c")
    database = tmp_path / "cost.json.sqlite3"
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT event_type FROM events").fetchone()[0] == "COST"
        connection.execute(
            "CREATE TRIGGER fail_runtime BEFORE INSERT ON events "
            "BEGIN SELECT RAISE(ABORT, 'failure'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        tracker.record("p", "c")
    assert tracker._tokens == 2
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT count(*) FROM events").fetchone()[0] == 1
