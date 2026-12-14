"""Execution receipt builder and hash-chained audit log writer."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from ..paths import configured_file
from ..redaction import SecretRedactor
from .filelock import exclusive_file_lock
from .validation import parse_aware_utc

_EVENT_SHA_RE = re.compile(r"[0-9a-f]{64}")
_EVENT_REQUIRED_KEYS = (
    "event_id",
    "event_type",
    "stage",
    "actor_type",
    "actor_identity",
    "authorization_id",
    "timestamp_utc",
    "decision",
    "evidence_reference",
    "previous_event_hash",
    "event_sha256",
    "sequence",
    "idempotency_key",
    "operation_id",
)
_LEGACY_REQUIRED_KEYS = tuple(
    key
    for key in _EVENT_REQUIRED_KEYS
    if key not in {"sequence", "idempotency_key", "operation_id"}
)
_ACTOR_TYPES = frozenset({"HUMAN_OPERATOR", "SYSTEM_VERIFIER"})
_DECISIONS = frozenset({"PENDING", "APPROVED", "REJECTED", "REVOKED"})


def build_execution_receipt(
    *,
    receipt_id: str,
    receipt_kind: Literal["AUDIT_ONLY", "EXECUTION"],
    license_reference: str,
    resolution_status: Literal["RESOLVED", "UNRESOLVED", "FAILED"],
    resolved_target: str | None,
    digest_status: Literal["VERIFIED", "MISMATCH", "UNVERIFIED"],
    actual_sha256: str | None,
    expected_sha256: str | None,
    decision: Literal["ALLOW", "DENY", "ESCALATE"],
    authority: str,
    anchor_ref: str,
    signed: bool,
    key_id: str | None,
    revoked: bool = False,
    ntp_drift_seconds: float = 0.0,
    monotonic_sequence: int = 1,
    recorded_at_utc: str | None = None,
    expires_at_utc: str = "2027-05-18T00:00:00Z",
    handle_id: str = "vbh-stage05b-001",
) -> dict[str, Any]:
    """Build a dictionary conforming to docs/schemas/execution-receipt.schema.json."""
    if (
        receipt_kind not in {"EXECUTION", "AUDIT_ONLY"}
        or resolution_status not in {"RESOLVED", "UNRESOLVED", "FAILED"}
        or digest_status not in {"VERIFIED", "MISMATCH", "UNVERIFIED"}
        or decision not in {"ALLOW", "DENY", "ESCALATE"}
    ):
        raise ValueError("invalid receipt schema field")
    if receipt_kind == "EXECUTION" and (not signed or revoked):
        raise ValueError("EXECUTION receipt requires signed=True and revoked=False")
    if not (-2.0 <= ntp_drift_seconds <= 2.0):
        raise ValueError("ntp_drift_seconds must be within [-2, 2]")
    if type(monotonic_sequence) is not int or monotonic_sequence < 1:
        raise ValueError("monotonic_sequence must be >= 1")
    if digest_status == "VERIFIED" and (
        not isinstance(actual_sha256, str)
        or not _EVENT_SHA_RE.fullmatch(actual_sha256)
        or actual_sha256 != expected_sha256
    ):
        raise ValueError("verified receipt requires matching SHA-256 digests")
    redactor = SecretRedactor()
    if any(
        redactor.contains_secret(value)
        for value in (receipt_id, license_reference, resolved_target, authority, anchor_ref, key_id)
        if isinstance(value, str)
    ):
        raise ValueError("receipt contains credential-bearing fields")

    ts = recorded_at_utc or datetime.now(UTC).isoformat()
    if parse_aware_utc(ts) is None or parse_aware_utc(expires_at_utc) is None:
        raise ValueError("receipt timestamps must be timezone-aware")
    return {
        "receipt_id": receipt_id,
        "receipt_kind": receipt_kind,
        "recorded_at_utc": ts,
        "ntp_drift_seconds": ntp_drift_seconds,
        "monotonic_sequence": monotonic_sequence,
        "license_reference": license_reference,
        "verified_byte_handle": {
            "handle_id": handle_id,
            "immutable": True,
            "retention_days": 180,
            "expires_at_utc": expires_at_utc,
        },
        "obligations": {
            "reference_resolution": {
                "status": resolution_status,
                "resolved_target": resolved_target,
            },
            "sha256_digest_verification": {
                "status": digest_status,
                "actual_sha256": actual_sha256,
                "expected_sha256": expected_sha256,
            },
            "license_decision": {
                "decision": decision,
                "authority": authority,
                "decided_at_utc": ts,
            },
        },
        "anchor_record": {
            "append_only": True,
            "dual_authority_recovery": True,
            "anchor_ref": anchor_ref,
        },
        "signature": {
            "signed": signed,
            "key_id": key_id if signed else None,
            "key_rotation_days_max": 90,
            "revoked": revoked,
        },
    }


def _canonical_event_hash(event: Mapping[str, Any]) -> str:
    payload = {k: v for k, v in event.items() if k != "event_sha256"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def execution_receipt_digest(receipt: Mapping[str, Any]) -> str:
    canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_execution_receipt(
    receipt: Mapping[str, Any], expected_digest: str, *, previous_sequence: int = 0
) -> bool:
    if type(previous_sequence) is not int or previous_sequence < 0:
        return False
    if (
        not isinstance(receipt, Mapping)
        or not isinstance(expected_digest, str)
        or not _EVENT_SHA_RE.fullmatch(expected_digest)
    ):
        return False
    sequence = receipt.get("monotonic_sequence")
    if type(sequence) is not int or sequence != previous_sequence + 1:
        return False
    try:
        obligations = receipt["obligations"]
        resolution = obligations["reference_resolution"]
        digest = obligations["sha256_digest_verification"]
        decision = obligations["license_decision"]
        signature = receipt["signature"]
        handle = receipt["verified_byte_handle"]
        rebuilt = build_execution_receipt(
            receipt_id=receipt["receipt_id"],
            receipt_kind=receipt["receipt_kind"],
            license_reference=receipt["license_reference"],
            resolution_status=resolution["status"],
            resolved_target=resolution["resolved_target"],
            digest_status=digest["status"],
            actual_sha256=digest["actual_sha256"],
            expected_sha256=digest["expected_sha256"],
            decision=decision["decision"],
            authority=decision["authority"],
            anchor_ref=receipt["anchor_record"]["anchor_ref"],
            signed=signature["signed"],
            key_id=signature["key_id"],
            revoked=signature["revoked"],
            ntp_drift_seconds=receipt["ntp_drift_seconds"],
            monotonic_sequence=sequence,
            recorded_at_utc=receipt["recorded_at_utc"],
            expires_at_utc=handle["expires_at_utc"],
            handle_id=handle["handle_id"],
        )
        if "requirement_outcomes" in receipt:
            rows = receipt["requirement_outcomes"]
            ids = [row["requirement_id"] for row in rows]
            if ids != sorted(set(ids)) or (
                decision["decision"] == "ALLOW" and any(row["status"] != "passed" for row in rows)
            ):
                return False
            rebuilt["requirement_outcomes"] = rows
        if execution_receipt_digest(rebuilt) != execution_receipt_digest(receipt):
            return False
        if not schema_valid(receipt, "execution-receipt"):
            return False
        encoded = json.dumps(receipt, sort_keys=True, allow_nan=False)
        if SecretRedactor().contains_secret(encoded):
            return False
        return hmac.compare_digest(execution_receipt_digest(receipt), expected_digest)
    except (TypeError, ValueError, KeyError):
        return False


def schema_valid(
    document: Mapping[str, Any], name: Literal["execution-receipt", "rea-input-manifest"]
) -> bool:
    from jsonschema import Draft202012Validator, FormatChecker  # type: ignore[import-untyped]

    path = Path(__file__).resolve().parents[3] / "docs" / "schemas" / f"{name}.schema.json"
    try:
        schema = json.loads(path.read_bytes())
        return bool(Draft202012Validator(schema, format_checker=FormatChecker()).is_valid(document))
    except (OSError, ValueError, TypeError):
        return False


def verify_event_chain(events: Any, *, schema_version: str = "1.1.0") -> list[dict[str, Any]]:
    if schema_version not in {"1.0.0", "1.1.0"}:
        raise ValueError("unsupported audit schema version")
    if not isinstance(events, list):
        raise ValueError("audit log events must be a list")
    legacy = schema_version == "1.0.0"
    required_keys = _LEGACY_REQUIRED_KEYS if legacy else _EVENT_REQUIRED_KEYS
    verified: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_idempotency_keys: set[str] = set()
    prev_hash: str | None = None
    expected_sequence = 1

    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(f"audit log event at index {index} is not an object")
        missing = [k for k in required_keys if k not in event]
        if missing:
            raise ValueError(
                f"audit log event at index {index} is missing required fields: {missing}"
            )
        if set(event) != set(required_keys):
            raise ValueError("audit event contains unknown fields")
        if parse_aware_utc(event["timestamp_utc"]) is None:
            raise ValueError("audit event timestamp must be timezone-aware")
        if any(
            SecretRedactor().contains_secret(value)
            for value in event.values()
            if isinstance(value, str)
        ):
            raise ValueError("audit event contains credential-bearing fields")
        event_id = event["event_id"]
        if not isinstance(event_id, str) or not event_id:
            raise ValueError(f"audit log event at index {index} has invalid event_id")
        if event_id in seen_ids:
            raise ValueError("audit log contains duplicate event_id")
        seen_ids.add(event_id)

        if not legacy:
            sequence = event["sequence"]
            if (
                not isinstance(sequence, int)
                or isinstance(sequence, bool)
                or sequence != expected_sequence
            ):
                raise ValueError(f"audit log event at index {index} has invalid sequence")
            expected_sequence += 1

            idempotency_key = event["idempotency_key"]
            if not isinstance(idempotency_key, str) or not idempotency_key:
                raise ValueError(f"audit log event at index {index} has invalid idempotency_key")
            if idempotency_key in seen_idempotency_keys:
                raise ValueError("audit log contains duplicate idempotency_key")
            seen_idempotency_keys.add(idempotency_key)

            operation_id = event["operation_id"]
            if not isinstance(operation_id, str) or not operation_id:
                raise ValueError(f"audit log event at index {index} has invalid operation_id")

        if event["stage"] != "05b":
            raise ValueError(f"audit log event at index {index} has invalid stage")
        if event["actor_type"] not in _ACTOR_TYPES:
            raise ValueError(f"audit log event at index {index} has invalid actor_type")
        if event["decision"] not in _DECISIONS:
            raise ValueError(f"audit log event at index {index} has invalid decision")

        stored_prev = event["previous_event_hash"]
        if index == 0:
            if stored_prev is not None:
                raise ValueError("audit log first event must have null previous_event_hash")
        elif stored_prev != prev_hash:
            raise ValueError(f"audit log chain link broken at event index {index}")

        stored = event["event_sha256"]
        if not isinstance(stored, str) or not _EVENT_SHA_RE.fullmatch(stored):
            raise ValueError(f"audit log event at index {index} has invalid event_sha256 format")
        recomputed = _canonical_event_hash(event)
        if recomputed != stored:
            raise ValueError(
                f"audit log chain verification failed at event index {index}: "
                "stored event_sha256 does not match recomputed hash"
            )
        prev_hash = stored
        verified.append(event)
    return verified


def _atomic_write_json(target: Path, doc: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _replay_matches(existing: Mapping[str, Any], requested: Mapping[str, Any]) -> bool:
    fields = (
        "event_type",
        "stage",
        "actor_type",
        "actor_identity",
        "authorization_id",
        "decision",
        "evidence_reference",
        "operation_id",
    )
    return all(existing.get(field) == requested.get(field) for field in fields)


def append_audit_event(
    log_path: Path | str,
    *,
    event_id: str,
    event_type: str,
    actor_type: Literal["HUMAN_OPERATOR", "SYSTEM_VERIFIER"],
    actor_identity: str | None,
    authorization_id: str | None,
    decision: Literal["PENDING", "APPROVED", "REJECTED", "REVOKED"],
    evidence_reference: str | None,
    timestamp_utc: str | None = None,
    repository: str = "lakshmanghosh1900-prog/Astra-Hybrid-Code",
    sequence: int | None = None,
    idempotency_key: str | None = None,
    operation_id: str | None = None,
    lock_timeout: float = 5.0,
) -> dict[str, Any]:
    redactor = SecretRedactor()
    event_id, event_type = (redactor.redact(value) for value in (event_id, event_type))
    actor_identity = redactor.redact(actor_identity) if actor_identity is not None else None
    authorization_id = redactor.redact(authorization_id) if authorization_id is not None else None
    evidence_reference = (
        redactor.redact(evidence_reference) if evidence_reference is not None else None
    )
    idempotency_key = redactor.redact(idempotency_key) if idempotency_key is not None else None
    operation_id = redactor.redact(operation_id) if operation_id is not None else None
    target = configured_file(log_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    if sequence is not None and (
        not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1
    ):
        raise ValueError("sequence must be a positive integer or None")
    if idempotency_key is not None and (
        not isinstance(idempotency_key, str) or not idempotency_key
    ):
        raise ValueError("idempotency_key must be a non-empty string or None")
    if operation_id is not None and (not isinstance(operation_id, str) or not operation_id):
        raise ValueError("operation_id must be a non-empty string or None")

    lock_path = target.with_name(target.name + ".lock")
    with exclusive_file_lock(lock_path, timeout=lock_timeout):
        if target.exists():
            try:
                raw = target.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise ValueError(f"audit log could not be read ({type(exc).__name__})") from exc
            try:
                doc = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError("audit log is not valid JSON") from exc
            if not isinstance(doc, dict):
                raise ValueError("audit log root must be a JSON object")
            if "events" not in doc:
                raise ValueError("audit log is missing the events field")
            doc_version = doc.get("schema_version")
            if doc_version != "1.1.0":
                raise ValueError(
                    f"audit log schema_version {doc_version!r} is not appendable; "
                    "migrate to 1.1.0 explicitly"
                )
            verified_events = verify_event_chain(doc.get("events"), schema_version=doc_version)
        else:
            doc = {
                "schema_version": "1.1.0",
                "artifact_type": "ASTRA_CODER_AUTHORIZATION_AUDIT_LOG",
                "repository": repository,
                "events": [],
                "integrity": {
                    "append_only": True,
                    "tamper_evident": True,
                    "hash_algorithm": "SHA-256",
                    "verified": True,
                },
            }
            verified_events = []

        effective_idempotency_key = idempotency_key or event_id
        effective_operation_id = operation_id or event_id
        request_shape = {
            "event_type": event_type,
            "stage": "05b",
            "actor_type": actor_type,
            "actor_identity": actor_identity,
            "authorization_id": authorization_id,
            "decision": decision,
            "evidence_reference": evidence_reference,
            "operation_id": effective_operation_id,
        }

        for existing in verified_events:
            if existing["idempotency_key"] == effective_idempotency_key:
                if not _replay_matches(existing, request_shape):
                    raise ValueError(
                        "idempotency_key reused with a different operation: "
                        f"{effective_idempotency_key}"
                    )
                from ..audit_routing import capture

                capture(target, dict(existing))
                return dict(existing)

        expected_sequence = len(verified_events) + 1
        effective_sequence = sequence if sequence is not None else expected_sequence
        if effective_sequence != expected_sequence:
            raise ValueError(f"sequence must be {expected_sequence}")

        prev_hash = verified_events[-1]["event_sha256"] if verified_events else None
        ts = timestamp_utc or datetime.now(UTC).isoformat()
        event_payload = {
            **request_shape,
            "event_id": event_id,
            "timestamp_utc": ts,
            "previous_event_hash": prev_hash,
            "sequence": effective_sequence,
            "idempotency_key": effective_idempotency_key,
        }
        full_event = {**event_payload, "event_sha256": _canonical_event_hash(event_payload)}
        candidate_events = [*verified_events, full_event]
        verify_event_chain(candidate_events)

        doc["events"] = candidate_events
        doc["integrity"] = {
            "append_only": True,
            "tamper_evident": True,
            "hash_algorithm": "SHA-256",
            "verified": True,
        }

        from ..audit_routing import capture

        capture(target, full_event)
        _atomic_write_json(target, doc)
        return full_event
