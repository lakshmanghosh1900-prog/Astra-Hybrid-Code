"""W9.5 out-of-band Ed25519 sign-off attestation tests."""

from __future__ import annotations

import json
from base64 import b64encode
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from astra_coder.sign_off_attestation import (
    MAX_ATTESTATION_LIFETIME_SECONDS,
    NonceReplayStore,
    SignOffAttestation,
    SignOffError,
    create_sign_off_attestation,
    load_signer_registry,
    new_nonce,
    verify_sign_off_attestation,
)
from w95_fixtures import (
    KEY_ID,
    NOW,
    make_request,
    sign_for_request,
    verified_signature,
    write_signer_registry,
)


def test_valid_signature_binds_request_and_never_authorizes(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    verification, key, store, signers = verified_signature(tmp_path, request)
    try:
        assert verification.human_signature_verified is True
        assert verification.replay_protected is True
        assert verification.release_authorized is False
        assert verification.stage17_authorized is False
        assert verification.production_authorized is False
        assert verification.key_id == KEY_ID
        assert verification.request_digest == request.digest()
        assert verification.binding_digest == request.binding_digest
        assert verification.target_branch == "stage13-control-plane"
        assert verification.release_target == "stage13-control-plane"
        assert verification.decision_owner == "owner"
        assert verification.requested_by == "owner"
        assert verification.verified_at == "2026-12-16T12:00:00Z"
        assert key.public_key().public_bytes_raw()
        assert signers[KEY_ID].active(NOW)
    finally:
        store.close()


def test_tampered_payload_and_signature_fail_closed(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    key = Ed25519PrivateKey.generate()
    registry = write_signer_registry(tmp_path / "trust" / "signers.json", key)
    signers = load_signer_registry(registry, repo_root=tmp_path / "repo")
    attestation = sign_for_request(request, key)
    store = NonceReplayStore(tmp_path / "nonces.db")
    try:
        forged_nonce = attestation.model_copy(update={"nonce": "A" * 43})
        with pytest.raises(SignOffError, match="signature_invalid"):
            verify_sign_off_attestation(
                forged_nonce, request, signers=signers, replay_store=store, now=NOW
            )
        forged_signature = attestation.model_copy(
            update={"signature_base64": b64encode(b"\x01" * 64).decode()}
        )
        with pytest.raises(SignOffError, match="signature_invalid"):
            verify_sign_off_attestation(
                forged_signature, request, signers=signers, replay_store=store, now=NOW
            )
        # A rejected attempt must not consume the nonce.
        verify_sign_off_attestation(
            attestation, request, signers=signers, replay_store=store, now=NOW
        )
        with pytest.raises(SignOffError, match="attestation_replayed"):
            verify_sign_off_attestation(
                attestation, request, signers=signers, replay_store=store, now=NOW
            )
    finally:
        store.close()


def test_replay_is_rejected_across_store_instances(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    key = Ed25519PrivateKey.generate()
    registry = write_signer_registry(tmp_path / "trust" / "signers.json", key)
    signers = load_signer_registry(registry, repo_root=tmp_path / "repo")
    attestation = sign_for_request(request, key)
    first = NonceReplayStore(tmp_path / "nonces.db")
    second = NonceReplayStore(tmp_path / "nonces.db")
    try:
        verify_sign_off_attestation(
            attestation, request, signers=signers, replay_store=first, now=NOW
        )
        with pytest.raises(SignOffError, match="attestation_replayed"):
            verify_sign_off_attestation(
                attestation, request, signers=signers, replay_store=second, now=NOW
            )
    finally:
        first.close()
        second.close()


def test_expiry_future_issuance_and_excessive_window_are_rejected(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    key = Ed25519PrivateKey.generate()
    registry = write_signer_registry(tmp_path / "trust" / "signers.json", key)
    signers = load_signer_registry(registry, repo_root=tmp_path / "repo")
    store = NonceReplayStore(tmp_path / "nonces.db")
    try:
        expired = sign_for_request(
            request,
            key,
            issued_at=NOW - timedelta(hours=2),
            expires_at=NOW - timedelta(hours=1),
        )
        with pytest.raises(SignOffError, match="attestation_expired"):
            verify_sign_off_attestation(
                expired, request, signers=signers, replay_store=store, now=NOW
            )
        future = sign_for_request(
            request,
            key,
            issued_at=NOW + timedelta(hours=1),
            expires_at=NOW + timedelta(hours=2),
        )
        with pytest.raises(SignOffError, match="attestation_not_yet_valid"):
            verify_sign_off_attestation(
                future, request, signers=signers, replay_store=store, now=NOW
            )
        with pytest.raises(ValidationError, match="attestation window too long"):
            sign_for_request(
                request,
                key,
                issued_at=NOW,
                expires_at=NOW + timedelta(seconds=MAX_ATTESTATION_LIFETIME_SECONDS + 1),
            )
    finally:
        store.close()


def test_untrusted_inactive_and_wrong_keys_are_rejected(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    trusted = Ed25519PrivateKey.generate()
    attacker = Ed25519PrivateKey.generate()
    registry = write_signer_registry(tmp_path / "trust" / "signers.json", trusted)
    signers = load_signer_registry(registry, repo_root=tmp_path / "repo")
    store = NonceReplayStore(tmp_path / "nonces.db")
    try:
        wrong_key = sign_for_request(request, attacker)
        with pytest.raises(SignOffError, match="signature_invalid"):
            verify_sign_off_attestation(
                wrong_key, request, signers=signers, replay_store=store, now=NOW
            )
        unknown_key = sign_for_request(request, trusted, key_id="unknown-root")
        with pytest.raises(SignOffError, match="untrusted_key"):
            verify_sign_off_attestation(
                unknown_key, request, signers=signers, replay_store=store, now=NOW
            )
    finally:
        store.close()

    revoked = write_signer_registry(tmp_path / "trust" / "revoked.json", trusted, status="REVOKED")
    revoked_signers = load_signer_registry(revoked, repo_root=tmp_path / "repo")
    revoked_store = NonceReplayStore(tmp_path / "revoked-nonces.db")
    try:
        with pytest.raises(SignOffError, match="signer_inactive"):
            verify_sign_off_attestation(
                sign_for_request(request, trusted),
                request,
                signers=revoked_signers,
                replay_store=revoked_store,
                now=NOW,
            )
    finally:
        revoked_store.close()

    future_key = write_signer_registry(
        tmp_path / "trust" / "future.json", trusted, not_before=NOW + timedelta(days=1)
    )
    future_signers = load_signer_registry(future_key, repo_root=tmp_path / "repo")
    future_store = NonceReplayStore(tmp_path / "future-nonces.db")
    try:
        with pytest.raises(SignOffError, match="signer_inactive"):
            verify_sign_off_attestation(
                sign_for_request(request, trusted),
                request,
                signers=future_signers,
                replay_store=future_store,
                now=NOW,
            )
    finally:
        future_store.close()


def test_identity_binding_and_cross_request_replay_are_rejected(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    key = Ed25519PrivateKey.generate()
    foreign_registry = write_signer_registry(
        tmp_path / "trust" / "foreign.json", key, identity="intruder"
    )
    foreign_signers = load_signer_registry(foreign_registry, repo_root=tmp_path / "repo")
    store = NonceReplayStore(tmp_path / "nonces.db")
    try:
        with pytest.raises(SignOffError, match="identity_mismatch"):
            verify_sign_off_attestation(
                sign_for_request(request, key),
                request,
                signers=foreign_signers,
                replay_store=store,
                now=NOW,
            )
    finally:
        store.close()

    other_request = make_request(tmp_path / "other", prepared_by="coder-2")
    registry = write_signer_registry(tmp_path / "trust" / "signers.json", key)
    signers = load_signer_registry(registry, repo_root=tmp_path / "repo")
    bound_store = NonceReplayStore(tmp_path / "bound-nonces.db")
    try:
        with pytest.raises(SignOffError, match="sign_off_binding_mismatch"):
            verify_sign_off_attestation(
                sign_for_request(request, key),
                other_request,
                signers=signers,
                replay_store=bound_store,
                now=NOW,
            )
    finally:
        bound_store.close()


def test_registry_must_be_external_strict_and_complete(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    inside = write_signer_registry(repo / "signers.json", key)
    with pytest.raises(SignOffError, match="trust_store_inside_repo"):
        load_signer_registry(inside, repo_root=repo)

    malformed = tmp_path / "trust" / "malformed.json"
    malformed.parent.mkdir(parents=True, exist_ok=True)
    malformed.write_text("{not-json", encoding="utf-8")
    with pytest.raises(SignOffError, match="trust_store_invalid"):
        load_signer_registry(malformed, repo_root=repo)

    schema = write_signer_registry(tmp_path / "trust" / "schema.json", key, schema_version="1")
    with pytest.raises(SignOffError, match="trust_store_invalid"):
        load_signer_registry(schema, repo_root=repo)

    payload = json.loads((tmp_path / "trust" / "schema.json").read_text(encoding="utf-8"))
    payload["schema_version"] = "W9.5/1"
    payload["signers"][KEY_ID]["public_key_pem"] = "not a key"
    (tmp_path / "trust" / "badenv.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(SignOffError, match="trust_store_invalid"):
        load_signer_registry(tmp_path / "trust" / "badenv.json", repo_root=repo)


def test_missing_registry_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ASTRA_W95_SIGNOFF_TRUST_PATH", raising=False)
    with pytest.raises(SignOffError, match="trust_store_unavailable"):
        load_signer_registry(repo_root=tmp_path)
    with pytest.raises(SignOffError, match="trust_store_unavailable"):
        load_signer_registry(tmp_path / "external" / "missing.json", repo_root=tmp_path / "repo")


def test_chat_text_and_unsigned_claims_are_not_attestations(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        SignOffAttestation.model_validate({"message": "the human approves the release"})
    with pytest.raises(ValidationError):
        SignOffAttestation.model_validate({"signature": "approved", "feature_flag": True})

    request = make_request(tmp_path / "request")
    key = Ed25519PrivateKey.generate()
    registry = write_signer_registry(tmp_path / "trust" / "signers.json", key)
    signers = load_signer_registry(registry, repo_root=tmp_path / "repo")
    store = NonceReplayStore(tmp_path / "nonces.db")
    try:
        unsigned = SignOffAttestation.model_construct()
        with pytest.raises(SignOffError, match="attestation_invalid"):
            verify_sign_off_attestation(
                unsigned, request, signers=signers, replay_store=store, now=NOW
            )
    finally:
        store.close()


def test_signature_requires_exact_scope_and_actors(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    key = Ed25519PrivateKey.generate()
    registry = write_signer_registry(tmp_path / "trust" / "signers.json", key)
    signers = load_signer_registry(registry, repo_root=tmp_path / "repo")
    store = NonceReplayStore(tmp_path / "nonces.db")
    try:
        attestation = sign_for_request(request, key)
        escaped = attestation.model_copy(update={"release_target": "main"})
        with pytest.raises(SignOffError, match="attestation_invalid"):
            verify_sign_off_attestation(
                escaped, request, signers=signers, replay_store=store, now=NOW
            )
        impostor = attestation.model_copy(update={"requested_by": "intruder"})
        with pytest.raises(SignOffError, match="attestation_invalid"):
            verify_sign_off_attestation(
                impostor, request, signers=signers, replay_store=store, now=NOW
            )
    finally:
        store.close()


def test_attestation_nonce_is_high_entropy_and_short_lived(tmp_path: Path) -> None:
    first = new_nonce()
    second = new_nonce()
    assert first != second
    assert 32 <= len(first) <= 128
    request = make_request(tmp_path / "request")
    key = Ed25519PrivateKey.generate()
    attestation = create_sign_off_attestation(
        request,
        key=key,
        key_id=KEY_ID,
        issued_at=NOW - timedelta(minutes=1),
        expires_at=NOW + timedelta(hours=1),
    )
    assert attestation.signed_bytes() == attestation.signed_bytes()
    assert attestation.signature() == attestation.signature()
