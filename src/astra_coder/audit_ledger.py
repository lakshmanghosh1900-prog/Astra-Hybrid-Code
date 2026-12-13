"""Transactional SQLite state with externally anchored Ed25519 audit verification."""

import base64
import hashlib
import json
import sqlite3
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .context_cost import CostRecord, CostTracker


class LedgerError(RuntimeError):
    """Durable evidence failed validation."""


def load_or_create_ledger_key(path: Path) -> Ed25519PrivateKey:
    """Provision a local signing key beside a ledger without logging key material."""
    try:
        with path.open("xb") as stream:
            stream.write(
                Ed25519PrivateKey.generate().private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            )
        path.chmod(0o600)
    except FileExistsError:
        pass
    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


class AuditLedger:
    def __init__(self, path: Path, key: Ed25519PrivateKey, principal: str):
        if principal not in {"sovereign", "auditor"}:
            raise PermissionError("unauthorized database principal")
        self.key = key
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(
            "CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, request TEXT UNIQUE, "
            "timestamp TEXT, event_type TEXT, actor_role TEXT, payload TEXT, payload_hash TEXT, "
            "previous_event_hash TEXT, signature TEXT, event_hash TEXT);"
            "CREATE TRIGGER IF NOT EXISTS events_update BEFORE UPDATE ON events "
            "BEGIN SELECT RAISE(ABORT, 'append-only'); END;"
            "CREATE TRIGGER IF NOT EXISTS events_delete BEFORE DELETE ON events "
            "BEGIN SELECT RAISE(ABORT, 'append-only'); END;"
        )
        self.verify()

    def connection_for(self, role: str) -> sqlite3.Connection:
        """Return a connection with SQLite enforcing the caller's read policy."""
        rows = self.db.execute("PRAGMA database_list").fetchall()
        connection = sqlite3.connect(str(rows[0][2]), cached_statements=0)

        def authorize(
            action: int,
            first: str | None,
            second: str | None,
            database: str | None,
            trigger: str | None,
        ) -> int:
            if role in {"sovereign", "auditor"} and action in {
                sqlite3.SQLITE_SELECT,
                sqlite3.SQLITE_READ,
                sqlite3.SQLITE_FUNCTION,
            }:
                return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY

        connection.set_authorizer(authorize)
        return connection

    def close(self) -> None:
        self.db.close()

    def task(self, request: str, task_id: str, state: str) -> str:
        return self.append(request, "TASK", "sovereign", json.dumps([task_id, state]))

    def bind_role(self, request: str, agent: str, role: str) -> str:
        if role not in {"architect", "editor", "reviewer"}:
            raise PermissionError("invalid role binding")
        return self.append(request, "RBAC", "sovereign", json.dumps([agent, role]))

    def cost(self, request: str, record: CostRecord, tracker: CostTracker) -> str:
        tracker.verify(record)
        return self.append(request, "COST", "sovereign", json.dumps(asdict(record), sort_keys=True))

    def task_state(self, task_id: str) -> str | None:
        """Return the latest signed TASK state for one identity."""
        state: str | None = None
        for (payload,) in self.db.execute(
            "SELECT payload FROM events WHERE event_type='TASK' ORDER BY id"
        ):
            identity, value = json.loads(str(payload))
            if identity == task_id:
                state = str(value)
        return state

    def safe_records(self) -> tuple[dict[str, object], ...]:
        """Expose event metadata without signatures or chain hash material."""
        records: list[dict[str, object]] = []
        rows = self.db.execute(
            "SELECT id, timestamp, event_type, actor_role, payload FROM events ORDER BY id"
        ).fetchall()
        for row in rows:
            event_id, timestamp, event_type, actor_role, payload = row
            try:
                decoded: object = json.loads(str(payload))
            except json.JSONDecodeError:
                decoded = None
            records.append(
                {
                    "id": int(event_id),
                    "timestamp": str(timestamp),
                    "event_type": str(event_type),
                    "actor_role": str(actor_role),
                    "payload": decoded,
                }
            )
        return tuple(records)

    def verify(self) -> None:
        previous = "0" * 64
        try:
            for row in self.db.execute("SELECT * FROM events ORDER BY id"):
                _, request, timestamp, kind, role, payload, digest, parent, signature, head = row
                body = json.dumps([request, timestamp, kind, role, payload, digest, parent])
                if parent != previous or hashlib.sha256(payload.encode()).hexdigest() != digest:
                    raise LedgerError("broken audit chain")
                self.key.public_key().verify(base64.b64decode(signature), body.encode())
                previous = hashlib.sha256((body + signature).encode()).hexdigest()
                if previous != head:
                    raise LedgerError("broken event hash")
        except Exception as exc:
            raise LedgerError("startup audit verification failed") from exc

    def append(self, request: str, event_type: str, actor_role: str, payload: str) -> str:
        if actor_role not in {"architect", "editor", "reviewer", "sovereign"}:
            raise PermissionError("unknown role")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.verify()
            old = self.db.execute("SELECT * FROM events WHERE request=?", (request,)).fetchone()
            if old:
                if (old[3], old[4], old[5]) != (event_type, actor_role, payload):
                    raise LedgerError("idempotency conflict")
                self.db.execute("COMMIT")
                return str(old[9])
            last = self.db.execute(
                "SELECT event_hash FROM events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if event_type in {"TASK", "RBAC"} and actor_role != "sovereign":
                raise PermissionError("sovereign authorization required")
            if event_type == "TASK":
                task_id, state = json.loads(payload)
                current = None
                for (value,) in self.db.execute(
                    "SELECT payload FROM events WHERE event_type='TASK' ORDER BY id"
                ):
                    identity, prior = json.loads(value)
                    if identity == task_id:
                        current = prior
                transitions = {
                    None: {"Pending"},
                    "Pending": {"Approved", "Failed"},
                    "Approved": {"Running", "Failed"},
                    "Running": {"Completed", "Failed"},
                }
                if state not in transitions.get(current, set()):
                    raise LedgerError("invalid task transition")
            parent = last[0] if last else "0" * 64
            timestamp = datetime.now(UTC).isoformat()
            digest = hashlib.sha256(payload.encode()).hexdigest()
            body = json.dumps([request, timestamp, event_type, actor_role, payload, digest, parent])
            signature = base64.b64encode(self.key.sign(body.encode())).decode()
            head = hashlib.sha256((body + signature).encode()).hexdigest()
            self.db.execute(
                "INSERT INTO events VALUES (NULL,?,?,?,?,?,?,?,?,?)",
                (
                    request,
                    timestamp,
                    event_type,
                    actor_role,
                    payload,
                    digest,
                    parent,
                    signature,
                    head,
                ),
            )
            self.db.execute("COMMIT")
            return head
        except BaseException:
            self.db.execute("ROLLBACK")
            raise


class StateReconstructor:
    def __init__(self, ledger: AuditLedger):
        self.ledger = ledger

    def rebuild(self) -> dict[str, str]:
        self.ledger.verify()
        state: dict[str, str] = {}
        for kind, payload in self.ledger.db.execute(
            "SELECT event_type,payload FROM events ORDER BY id"
        ):
            if kind in {"TASK", "RBAC"}:
                identity, value = json.loads(payload)
                state[f"{kind}:{identity}"] = str(value)
            else:
                state[str(kind)] = str(payload)
        return state
