"""Shared W9.5 evidence fixtures; not itself a test module."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from astra_coder.audit_ledger import AuditLedger
from astra_coder.release_readiness import (
    ReleaseSignOffRequest,
    assess_release_readiness,
    compile_sign_off_request,
)
from astra_coder.sign_off_attestation import (
    NonceReplayStore,
    SignOffAttestation,
    SignOffVerification,
    TrustedSigner,
    create_sign_off_attestation,
    load_signer_registry,
    verify_sign_off_attestation,
)
from test_w9_release_readiness import approved_verification
from test_w9_synthesis import CODER

NOW = datetime(2026, 12, 16, 12, 0, 0, tzinfo=UTC)
KEY_ID = "sovereign-root-1"


def make_request(tmp_path: Path, *, prepared_by: str = CODER) -> ReleaseSignOffRequest:
    review, blueprint, feasibility = approved_verification()
    tmp_path.mkdir(parents=True, exist_ok=True)
    ledger = AuditLedger(
        tmp_path / f"fixture-{prepared_by}.db", Ed25519PrivateKey.generate(), "auditor"
    )
    try:
        package = assess_release_readiness(
            review, blueprint, feasibility, ledger, prepared_by=prepared_by
        )
    finally:
        ledger.close()
    return compile_sign_off_request(package, requested_by="owner")


def public_pem(key: Ed25519PrivateKey) -> str:
    return (
        key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )


def write_signer_registry(
    path: Path,
    key: Ed25519PrivateKey,
    *,
    key_id: str = KEY_ID,
    identity: str = "owner",
    status: Literal["ACTIVE", "REVOKED"] = "ACTIVE",
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    schema_version: str = "W9.5/1",
) -> Path:
    record: dict[str, object] = {
        "status": status,
        "identity": identity,
        "decision_owner": identity,
        "requested_by": identity,
        "public_key_pem": public_pem(key),
    }
    if not_before is not None:
        record["not_before"] = not_before.strftime("%Y-%m-%dT%H:%M:%SZ")
    if not_after is not None:
        record["not_after"] = not_after.strftime("%Y-%m-%dT%H:%M:%SZ")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"schema_version": schema_version, "signers": {key_id: record}}),
        encoding="utf-8",
    )
    return path


def sign_for_request(
    request: ReleaseSignOffRequest,
    key: Ed25519PrivateKey,
    *,
    key_id: str = KEY_ID,
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
    nonce: str | None = None,
) -> SignOffAttestation:
    issued = issued_at if issued_at is not None else NOW - timedelta(minutes=1)
    expires = expires_at if expires_at is not None else NOW + timedelta(hours=1)
    return create_sign_off_attestation(
        request,
        key=key,
        key_id=key_id,
        issued_at=issued,
        expires_at=expires,
        nonce=nonce,
    )


def verified_signature(
    tmp_path: Path,
    request: ReleaseSignOffRequest,
    *,
    key: Ed25519PrivateKey | None = None,
) -> tuple[SignOffVerification, Ed25519PrivateKey, NonceReplayStore, dict[str, TrustedSigner]]:
    signing_key = key if key is not None else Ed25519PrivateKey.generate()
    registry = write_signer_registry(tmp_path / "trust" / "signers.json", signing_key)
    signers = load_signer_registry(registry, repo_root=tmp_path / "repo")
    attestation = sign_for_request(request, signing_key)
    store = NonceReplayStore(tmp_path / "nonces.db")
    verification = verify_sign_off_attestation(
        attestation,
        request,
        signers=signers,
        replay_store=store,
        now=NOW,
    )
    return verification, signing_key, store, signers
