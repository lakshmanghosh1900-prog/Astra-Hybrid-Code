"""Durable routing for runtime receipts; errors propagate to their producers."""

import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def capture(path: Path, event: dict[str, Any]) -> None:
    from .audit_ledger import AuditLedger

    key_path = path.with_suffix(path.suffix + ".ed25519")
    try:
        with key_path.open("xb") as stream:
            stream.write(
                Ed25519PrivateKey.generate().private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            )
        key_path.chmod(0o600)
    except FileExistsError:
        pass
    key = Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
    ledger = AuditLedger(path.with_suffix(path.suffix + ".sqlite3"), key, "sovereign")
    try:
        kind = str(event["event_type"])
        if kind == "STAGE_05B_GATE_EVALUATED" and event["decision"] == "APPROVED":
            kind = "REA_GATE_PASSED"
        elif kind == "STAGE10_REVIEWER":
            kind = (
                "VERIFICATION_SUCCESS" if event["decision"] == "APPROVED" else "VERIFICATION_FAILED"
            )
        elif kind == "STAGE10_EDITOR":
            kind = "REPAIR_ATTEMPT"
        elif kind == "STAGE11_COST":
            kind = "COST_LIMIT_HIT" if event["decision"] == "REJECTED" else "COST"
        ledger.append(
            str(event["idempotency_key"]), kind, "sovereign", json.dumps(event, sort_keys=True)
        )
    finally:
        ledger.close()
