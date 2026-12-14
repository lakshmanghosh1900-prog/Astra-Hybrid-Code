"""Phase 2 restricted canonical approval contract; no key provisioning."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from pydantic import BaseModel, ConfigDict, Field

from .auth import require_authenticated
from .hybrid_skill import ExecutionPlan, PatchRequest, execution_bundle_digest, plan_digest
from .paths import configured_file
from .policy import Actor

PROFILE = "ASTRA_ASCII_SORTED_JSON_V1"
DOMAIN = "ASTRA_STAGE07_HUMAN_EXECUTION_APPROVAL_V1"
REPOSITORY = "lakshmanghosh1900-prog/Astra-Hybrid-Code"


def canonical(value: object) -> bytes:
    """Only objects, arrays, printable ASCII strings and nonnegative integers.

    Bool/null/floats, duplicate keys and alternate serialized bytes are rejected.
    This profile is deliberately not RFC 8785 JCS.
    """

    def validate(item: object) -> None:
        if isinstance(item, str):
            if any(ord(c) < 32 or ord(c) > 126 for c in item):
                raise ValueError("noncanonical string")
        elif type(item) is int:
            if item < 0:
                raise ValueError("noncanonical integer")
        elif isinstance(item, list):
            for child in item:
                validate(child)
        elif isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str):
                    raise ValueError("noncanonical key")
                validate(key)
                validate(child)
        else:
            raise ValueError("noncanonical value")

    validate(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def strict_json(raw: bytes, *, canonical_bytes: bool = False) -> Any:
    if len(raw) > 4_000_000:
        raise ValueError("document too large")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate member")
            result[key] = value
        return result

    value = json.loads(raw.decode("ascii"), object_pairs_hook=pairs)
    if canonical_bytes and canonical(value) != raw:
        raise ValueError("alternate canonical bytes")
    return value


def digest(value: object, domain: str) -> str:
    return hashlib.sha256(domain.encode() + b"\n" + canonical(value)).hexdigest()


def utc(value: str) -> datetime:
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
        raise ValueError("invalid canonical timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


class ApprovalEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    domain: Literal["ASTRA_STAGE07_HUMAN_EXECUTION_APPROVAL_V1"]
    schema_version: Literal["1.0.0"]
    canonicalization: Literal["ASTRA_ASCII_SORTED_JSON_V1"]
    repository: Literal["lakshmanghosh1900-prog/Astra-Hybrid-Code"]
    target_branch: str = Field(min_length=1, max_length=256)
    baseline_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    approval_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    authorization_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    approver_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    key_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    plan_id: str = Field(min_length=1, max_length=128)
    step_id: str = Field(min_length=1, max_length=128)
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    diff_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    bundle_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    preimage_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    target_paths: list[str] = Field(min_length=1, max_length=1)
    issued_at: str
    expires_at: str
    nonce: str = Field(pattern=r"^[A-Za-z0-9_-]{32,128}$")
    signature_base64: str = Field(min_length=88, max_length=88)

    def payload(self) -> dict[str, Any]:
        return self.model_dump(exclude={"signature_base64"})

    @property
    def operation_id(self) -> str:
        return digest(self.payload(), "ASTRA_STAGE07_OPERATION_V1")


def parse_envelope(raw: bytes) -> ApprovalEnvelope:
    envelope = ApprovalEnvelope.model_validate(strict_json(raw, canonical_bytes=True))
    canonical(envelope.payload())
    return envelope


class ApprovalVerifier:
    """Host-configured external registry snapshots; caller cannot select paths."""

    def __init__(
        self, root: Path, branch: str, baseline: str, clock: Callable[[], datetime]
    ) -> None:
        self.root, self.branch, self.baseline, self.clock = root.resolve(), branch, baseline, clock

    def verify(
        self, envelope: ApprovalEnvelope, plan: ExecutionPlan, patch: PatchRequest, executor: Actor
    ) -> Callable[[], None]:
        try:
            return self._verify(envelope, plan, patch, executor)
        except Exception:
            raise PermissionError("approval verification denied") from None

    def _verify(
        self, envelope: ApprovalEnvelope, plan: ExecutionPlan, patch: PatchRequest, executor: Actor
    ) -> Callable[[], None]:
        import os

        require_authenticated(executor)
        if (
            executor.role != "executor"
            or executor.actor_id.strip().casefold() == envelope.approver_id.casefold()
        ):
            raise PermissionError("independent authenticated executor required")
        paths = [
            configured_file(os.environ[name])
            for name in ("ASTRA_REA_APPROVER_REGISTRY_PATH", "ASTRA_REA_TRUSTED_KEYS_PATH")
        ]
        if any(path.is_relative_to(self.root) for path in paths):
            raise PermissionError("external registries required")
        snapshots = [path.read_bytes() for path in paths]
        approvers = strict_json(snapshots[0])["approvers"]
        keys = strict_json(snapshots[1])["keys"]
        owners: dict[str, str] = {}
        for identity, record in approvers.items():
            ids = record.get("approval_signing_key_ids")
            if not isinstance(ids, list) or not ids or len(ids) != len(set(ids)):
                raise PermissionError("missing or ambiguous ownership")
            for key in ids:
                if key not in keys or key in owners:
                    raise PermissionError("missing or ambiguous ownership")
                owners[key] = identity
        record, key = approvers[envelope.approver_id], keys[envelope.key_id]
        now = self.clock()
        if now.tzinfo is None or now.utcoffset() != UTC.utcoffset(now):
            raise PermissionError("uncertain clock")
        for entry in (record, key):
            if entry["status"] != "ACTIVE":
                raise PermissionError("inactive authority")
            if entry.get("not_before") and now < utc(entry["not_before"]):
                raise PermissionError("authority not yet active")
            if entry.get("not_after") and now >= utc(entry["not_after"]):
                raise PermissionError("authority expired")
        if (
            record["role"] != "HUMAN_APPROVER"
            or owners[envelope.key_id] != envelope.approver_id
            or "RUN_REA_EXECUTION" not in record["allowed_actions"]
            or record["authorization_id"] != envelope.authorization_id
            or record["bundle_sha256"] != envelope.bundle_sha256
        ):
            raise PermissionError("ownership or authority mismatch")
        if not utc(envelope.issued_at) <= now < utc(envelope.expires_at):
            raise PermissionError("approval time denied")
        if (
            envelope.target_branch != self.branch
            or envelope.baseline_commit != self.baseline
            or envelope.plan_id != plan.plan_id
            or envelope.step_id != patch.step_id
            or envelope.plan_sha256 != plan_digest(plan)
            or patch.plan_sha256 != envelope.plan_sha256
            or patch.plan_id != plan.plan_id
            or hashlib.sha256(patch.diff.encode()).hexdigest() != envelope.diff_sha256
            or patch.diff_sha256 != envelope.diff_sha256
            or execution_bundle_digest(plan, patch) != envelope.bundle_sha256
        ):
            raise PermissionError("artifact scope mismatch")
        steps = [step for step in plan.steps if step.step_id == patch.step_id]
        if len(steps) != 1 or envelope.target_paths != [steps[0].target_path]:
            raise PermissionError("target scope mismatch")
        public = load_pem_public_key(key["public_key_pem"].encode())
        signature = base64.b64decode(envelope.signature_base64, validate=True)
        if not isinstance(public, Ed25519PublicKey) or len(signature) != 64:
            raise PermissionError("invalid signature type")
        public.verify(signature, canonical(envelope.payload()))

        def unchanged() -> None:
            if any(path.read_bytes() != raw for path, raw in zip(paths, snapshots, strict=True)):
                raise PermissionError("registry changed")
            current = self.clock()
            if not now <= current < utc(envelope.expires_at):
                raise PermissionError("clock rollback or expired approval")

        unchanged()
        return unchanged
