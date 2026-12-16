"""Out-of-band Ed25519 human sign-off attestation for W9.5.

This module is deliberately separate from :mod:`astra_coder.release_readiness`.
The readiness schema binds the *declared* release scope into a digest; it does
not, and must not, claim that a human key signed anything. Here an externally
produced Ed25519 signature is verified against a trust registry loaded from
outside the repository, bound to the decision owner and the requesting human,
and made single-use through a durable nonce registry so a captured signature
cannot be replayed.

Verification never grants release authority: every attested document keeps
``release_authorized``, ``stage17_authorized`` and ``production_authorized``
false. Chat text, an unsigned JSON claim, or an unverified feature flag is not
an attestation and cannot reach this verifier.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal, NoReturn, Self

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field, ValidationError, model_validator

from .discovery import Contract, Text
from .paths import configured_file
from .release_readiness import ReleaseSignOffRequest, require_release_target
from .synthesis import AgentId, Digest

DOMAIN = "ASTRA_W95_HUMAN_RELEASE_SIGNOFF_V1"
TRUST_STORE_ENV = "ASTRA_W95_SIGNOFF_TRUST_PATH"
MAX_ATTESTATION_LIFETIME_SECONDS = 24 * 60 * 60
MAX_CLOCK_SKEW_SECONDS = 60
_TIMESTAMP_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_NONCE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_SIGNATURE_SIZE = 64
_SIGNATURE_B64_SIZE = 88


class SignOffError(ValueError):
    """A sign-off attestation failed closed with a stable machine code."""


def _fail(code: str) -> NoReturn:
    raise SignOffError(code)


def parse_canonical_timestamp(value: str) -> datetime:
    """Parse the only accepted timestamp profile: UTC seconds, trailing ``Z``."""
    if not _TIMESTAMP_PATTERN.fullmatch(value):
        raise ValueError("invalid canonical timestamp")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def canonical_timestamp(value: datetime) -> str:
    """Render an aware datetime in the canonical unsigned profile."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must be timezone aware")
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_nonce() -> str:
    """Return a 256-bit URL-safe nonce suitable for the replay registry."""
    return secrets.token_urlsafe(32)


def _payload_bytes(payload: Mapping[str, object]) -> bytes:
    body = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return f"{DOMAIN}\n{body}".encode()


class SignOffAttestation(Contract):
    """A signed, bounded human decision over one W9.5 sign-off request.

    The payload binds the package, provenance, verification and scope-bound
    sign-off digests together with the two human identities, an issuance window
    and a nonce. The signature is the last computed field and is never part of
    the signed bytes.
    """

    version: Literal["W9.5/1"] = "W9.5/1"
    domain: Literal["ASTRA_W95_HUMAN_RELEASE_SIGNOFF_V1"] = "ASTRA_W95_HUMAN_RELEASE_SIGNOFF_V1"
    canonicalization: Literal["ASTRA_ASCII_SORTED_JSON_V1"] = "ASTRA_ASCII_SORTED_JSON_V1"
    key_id: str = Field(min_length=1, max_length=128)
    package_digest: Digest
    chain_digest: Digest
    verification_digest: Digest
    binding_digest: Digest
    decision_owner: Text
    requested_by: AgentId
    target_branch: str
    release_target: str
    issued_at: str
    expires_at: str
    nonce: str = Field(min_length=32, max_length=128)
    signature_base64: str = Field(min_length=_SIGNATURE_B64_SIZE, max_length=_SIGNATURE_B64_SIZE)
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def bounded_claim(self) -> Self:
        if not _KEY_ID_PATTERN.fullmatch(self.key_id):
            raise ValueError("invalid key id")
        if not _NONCE_PATTERN.fullmatch(self.nonce):
            raise ValueError("invalid attestation nonce")
        require_release_target(self.target_branch)
        require_release_target(self.release_target)
        issued = parse_canonical_timestamp(self.issued_at)
        expires = parse_canonical_timestamp(self.expires_at)
        if expires <= issued:
            raise ValueError("invalid attestation window")
        if (expires - issued) > timedelta(seconds=MAX_ATTESTATION_LIFETIME_SECONDS):
            raise ValueError("attestation window too long")
        try:
            signature = base64.b64decode(self.signature_base64, validate=True)
        except ValueError:
            raise ValueError("invalid signature encoding") from None
        if len(signature) != _SIGNATURE_SIZE:
            raise ValueError("invalid signature encoding")
        if self.decision_owner != self.requested_by:
            raise ValueError("attestation identities must agree")
        return self

    def signed_payload(self) -> dict[str, object]:
        """Return the canonical signed document without the signature."""
        return self.model_dump(mode="json", exclude={"signature_base64"})

    def signed_bytes(self) -> bytes:
        return _payload_bytes(self.signed_payload())

    def signature(self) -> bytes:
        return base64.b64decode(self.signature_base64, validate=True)


def create_sign_off_attestation(
    request: ReleaseSignOffRequest,
    *,
    key: Ed25519PrivateKey,
    key_id: str,
    issued_at: datetime,
    expires_at: datetime,
    nonce: str | None = None,
) -> SignOffAttestation:
    """Sign the current request out of band; signing does not authorize release."""
    validated = ReleaseSignOffRequest.model_validate(request.model_dump(by_alias=True))
    placeholder = base64.b64encode(b"\x00" * _SIGNATURE_SIZE).decode()
    unsigned = SignOffAttestation(
        key_id=key_id,
        package_digest=validated.package_digest,
        chain_digest=validated.chain_digest,
        verification_digest=validated.verification_digest,
        binding_digest=validated.binding_digest,
        decision_owner=validated.decision_owner,
        requested_by=validated.requested_by,
        target_branch=validated.target_branch,
        release_target=validated.release_target,
        issued_at=canonical_timestamp(issued_at),
        expires_at=canonical_timestamp(expires_at),
        nonce=nonce if nonce is not None else new_nonce(),
        signature_base64=placeholder,
    )
    signature = key.sign(unsigned.signed_bytes())
    return unsigned.model_copy(update={"signature_base64": base64.b64encode(signature).decode()})


@dataclass(frozen=True)
class TrustedSigner:
    """One approved human sovereign root identity and its Ed25519 public key."""

    key_id: str
    identity: str
    decision_owner: str
    requested_by: str
    public_key_pem: bytes
    status: str
    not_before: datetime | None
    not_after: datetime | None

    def active(self, now: datetime) -> bool:
        if self.status != "ACTIVE":
            return False
        reference = now.astimezone(UTC)
        if self.not_before is not None and reference < (
            self.not_before - timedelta(seconds=MAX_CLOCK_SKEW_SECONDS)
        ):
            return False
        if self.not_after is not None and reference > (
            self.not_after + timedelta(seconds=MAX_CLOCK_SKEW_SECONDS)
        ):
            return False
        return True


_REQUIRED_SIGNER_FIELDS = frozenset(
    {"status", "identity", "decision_owner", "requested_by", "public_key_pem"}
)
_OPTIONAL_SIGNER_FIELDS = frozenset({"not_before", "not_after"})
_MAX_TRUST_STORE_BYTES = 1_000_000


def _require_text(raw: object, label: str, limit: int = 256) -> str:
    if not isinstance(raw, str) or not raw.strip() or raw != raw.strip() or len(raw) > limit:
        raise ValueError(f"invalid {label}")
    return raw


def load_signer_registry(
    path: str | Path | None = None,
    *,
    repo_root: Path | None = None,
) -> dict[str, TrustedSigner]:
    """Load the external human-root trust registry; never fall back in code.

    The registry must live outside the repository, be a regular non-aliased
    file, and contain only explicit ACTIVE or revoked signer records. A
    missing, unreadable, aliased, oversized or malformed registry fails closed.
    """
    raw = path if path is not None else os.environ.get(TRUST_STORE_ENV)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        _fail("trust_store_unavailable")
    try:
        registry_path = configured_file(raw)
    except (OSError, ValueError):
        _fail("trust_store_unavailable")
    if repo_root is not None:
        # A not-yet-created repository root cannot contain a real trust file,
        # so a lexical comparison is sufficient and avoids a spurious OSError.
        root = repo_root.resolve()
        if registry_path.is_relative_to(root):
            _fail("trust_store_inside_repo")
    try:
        if not registry_path.is_file() or registry_path.stat().st_size > _MAX_TRUST_STORE_BYTES:
            _fail("trust_store_unavailable")
        document = json.loads(registry_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        _fail("trust_store_invalid")
    if not isinstance(document, dict) or document.get("schema_version") != "W9.5/1":
        _fail("trust_store_invalid")
    records = document.get("signers")
    if not isinstance(records, dict) or not records:
        _fail("trust_store_invalid")
    signers: dict[str, TrustedSigner] = {}
    for key_id, record in records.items():
        if not isinstance(key_id, str) or not _KEY_ID_PATTERN.fullmatch(key_id):
            _fail("trust_store_invalid")
        if not isinstance(record, dict):
            _fail("trust_store_invalid")
        fields = frozenset(record)
        if not _REQUIRED_SIGNER_FIELDS.issubset(fields) or not fields.issubset(
            _REQUIRED_SIGNER_FIELDS | _OPTIONAL_SIGNER_FIELDS
        ):
            _fail("trust_store_invalid")
        try:
            identity = _require_text(record["identity"], "signer identity")
            decision_owner = _require_text(record["decision_owner"], "decision owner")
            requested_by = _require_text(record["requested_by"], "requested by")
            if not (identity == decision_owner == requested_by):
                _fail("trust_store_identity_mismatch")
            not_before = _optional_timestamp(record.get("not_before"))
            not_after = _optional_timestamp(record.get("not_after"))
            if not_before is not None and not_after is not None and not_after <= not_before:
                _fail("trust_store_invalid")
            public_pem = record["public_key_pem"]
            if not isinstance(public_pem, str) or not public_pem.strip():
                _fail("trust_store_invalid")
            loaded = serialization.load_pem_public_key(public_pem.encode("utf-8"))
            if not isinstance(loaded, Ed25519PublicKey):
                _fail("trust_store_invalid")
            status = record["status"]
            if not isinstance(status, str) or status not in {"ACTIVE", "REVOKED"}:
                _fail("trust_store_invalid")
        except (TypeError, ValueError):
            _fail("trust_store_invalid")
        signers[key_id] = TrustedSigner(
            key_id=key_id,
            identity=identity,
            decision_owner=decision_owner,
            requested_by=requested_by,
            public_key_pem=public_pem.encode("utf-8"),
            status=status,
            not_before=not_before,
            not_after=not_after,
        )
    return signers


def _optional_timestamp(raw: object) -> datetime | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError("invalid signer validity timestamp")
    return parse_canonical_timestamp(raw)


@dataclass(frozen=True)
class SignOffVerification:
    """Successful cryptographic verification of one human sign-off."""

    key_id: str
    attestation_digest: str
    request_digest: str
    package_digest: str
    chain_digest: str
    verification_digest: str
    binding_digest: str
    decision_owner: str
    requested_by: str
    target_branch: str
    release_target: str
    verified_at: str
    human_signature_verified: Literal[True] = True
    replay_protected: Literal[True] = True
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class NonceReplayStore:
    """Durable, single-use nonce registry for sign-off attestations.

    A nonce is consumed only after the signature, actor binding and validity
    window pass. Re-presenting the same ``(key_id, nonce)`` is rejected even on
    a different process or after a restart.
    """

    def __init__(self, path: str | Path) -> None:
        target = path if isinstance(path, str) else str(path)
        self.db = sqlite3.connect(target, timeout=30, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS consumed_nonces ("
            "key_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at TEXT NOT NULL, "
            "consumed_at TEXT NOT NULL, PRIMARY KEY (key_id, nonce));"
        )

    def close(self) -> None:
        self.db.close()

    def consume(
        self,
        key_id: str,
        nonce: str,
        *,
        expires_at: datetime,
        now: datetime,
    ) -> None:
        self.db.execute("BEGIN IMMEDIATE")
        try:
            existing = self.db.execute(
                "SELECT 1 FROM consumed_nonces WHERE key_id=? AND nonce=?",
                (key_id, nonce),
            ).fetchone()
            if existing is not None:
                _fail("attestation_replayed")
            self.db.execute(
                "INSERT INTO consumed_nonces VALUES (?,?,?,?)",
                (
                    key_id,
                    nonce,
                    canonical_timestamp(expires_at),
                    canonical_timestamp(now),
                ),
            )
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise


def _require_matching_digests(
    attestation: SignOffAttestation, request: ReleaseSignOffRequest
) -> None:
    if (
        attestation.package_digest != request.package_digest
        or attestation.chain_digest != request.chain_digest
        or attestation.verification_digest != request.verification_digest
        or attestation.binding_digest != request.binding_digest
    ):
        _fail("sign_off_binding_mismatch")


def _require_matching_scope(
    attestation: SignOffAttestation, request: ReleaseSignOffRequest
) -> None:
    try:
        require_release_target(attestation.target_branch)
        require_release_target(attestation.release_target)
    except ValueError:
        _fail("scope_escape")
    if (
        attestation.target_branch != request.target_branch
        or attestation.release_target != request.release_target
    ):
        _fail("scope_escape")


def verify_sign_off_attestation(
    attestation: SignOffAttestation,
    request: ReleaseSignOffRequest,
    *,
    signers: Mapping[str, TrustedSigner],
    replay_store: NonceReplayStore,
    now: datetime | None = None,
) -> SignOffVerification:
    """Verify a human Ed25519 signature bound to the current sign-off request.

    Failure is fail-closed and raises :class:`SignOffError` with one of the
    stable codes: ``attestation_invalid``, ``scope_escape``,
    ``sign_off_binding_mismatch``, ``identity_mismatch``, ``untrusted_key``,
    ``signer_inactive``, ``attestation_not_yet_valid``,
    ``attestation_expired``, ``signature_invalid`` or ``attestation_replayed``.
    """
    try:
        validated = SignOffAttestation.model_validate(attestation.model_dump(by_alias=True))
        validated_request = ReleaseSignOffRequest.model_validate(request.model_dump(by_alias=True))
    except (ValueError, ValidationError):
        _fail("attestation_invalid")
    reference = (now if now is not None else datetime.now(UTC)).astimezone(UTC)
    _require_matching_scope(validated, validated_request)
    _require_matching_digests(validated, validated_request)
    if (
        validated.decision_owner != validated_request.decision_owner
        or validated.requested_by != validated_request.requested_by
        or validated.decision_owner != validated.requested_by
    ):
        _fail("identity_mismatch")
    signer = signers.get(validated.key_id)
    if signer is None:
        _fail("untrusted_key")
    if not signer.active(reference):
        _fail("signer_inactive")
    if not (
        signer.identity
        == validated.decision_owner
        == validated.requested_by
        == signer.decision_owner
        and signer.requested_by == validated.requested_by
    ):
        _fail("identity_mismatch")
    issued = parse_canonical_timestamp(validated.issued_at)
    expires = parse_canonical_timestamp(validated.expires_at)
    if reference + timedelta(seconds=MAX_CLOCK_SKEW_SECONDS) < issued:
        _fail("attestation_not_yet_valid")
    if reference >= expires:
        _fail("attestation_expired")
    if (expires - issued) > timedelta(seconds=MAX_ATTESTATION_LIFETIME_SECONDS):
        _fail("attestation_invalid")
    try:
        public_key = serialization.load_pem_public_key(signer.public_key_pem)
    except (TypeError, ValueError):
        _fail("signature_invalid")
    if not isinstance(public_key, Ed25519PublicKey):
        _fail("untrusted_key")
    try:
        public_key.verify(validated.signature(), validated.signed_bytes())
    except InvalidSignature:
        _fail("signature_invalid")
    except (TypeError, ValueError):
        _fail("signature_invalid")
    replay_store.consume(
        validated.key_id,
        validated.nonce,
        expires_at=expires,
        now=reference,
    )
    return SignOffVerification(
        key_id=validated.key_id,
        attestation_digest=validated.digest(),
        request_digest=validated_request.digest(),
        package_digest=validated.package_digest,
        chain_digest=validated.chain_digest,
        verification_digest=validated.verification_digest,
        binding_digest=validated.binding_digest,
        decision_owner=validated.decision_owner,
        requested_by=validated.requested_by,
        target_branch=validated.target_branch,
        release_target=validated.release_target,
        verified_at=canonical_timestamp(reference),
    )
