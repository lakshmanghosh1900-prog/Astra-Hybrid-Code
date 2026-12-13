"""Stage 08 trusted Git mutation boundary.

Mutation approvals are Ed25519-signed, bound to one operation, branch, and
commit, and carry a unique nonce. Consumed nonces are recorded in an append-only
ledger under an exclusive file lock so an approval cannot be replayed. Worktree
destruction additionally requires signed merge or sovereign-discard evidence.
"""

from __future__ import annotations

import base64
import json
import os
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .hybrid_approval import canonical, digest, strict_json, utc
from .rea.filelock import exclusive_file_lock
from .rea.trust import TrustedKeyLoadResult, key_is_active, load_trusted_keys_detailed

MUTATION_DOMAIN = "ASTRA_STAGE08_GIT_MUTATION_V1"
CLEANUP_DOMAIN = "ASTRA_STAGE08_CLEANUP_EVIDENCE_V1"
PROFILE = "ASTRA_ASCII_SORTED_JSON_V1"
OPERATIONS = frozenset({"GIT_COMMIT", "GIT_DISCARD"})


class GitMutationDenied(RuntimeError):
    """A Git mutation token, nonce, or cleanup evidence was rejected."""


class GitRunner(Protocol):
    def run(self, argv: Sequence[str], cwd: Path) -> Any: ...


class NonceConsumption(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    nonce: str
    operation: str
    operation_id: str
    target_branch: str
    commit_sha: str
    consumed_at: str
    kind: Literal["MUTATION", "CLEANUP"]


class GitOperationToken(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    domain: Literal["ASTRA_STAGE08_GIT_MUTATION_V1"]
    schema_version: Literal["1.0.0"]
    canonicalization: Literal["ASTRA_ASCII_SORTED_JSON_V1"]
    operation: Literal["GIT_COMMIT", "GIT_DISCARD"]
    target_branch: str = Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9._/-]+$")
    commit_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    nonce: str = Field(pattern=r"^[A-Za-z0-9_-]{32,128}$")
    issued_at: str
    expires_at: str
    approver_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    key_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    signature_base64: str = Field(min_length=88, max_length=88)

    def payload(self) -> dict[str, Any]:
        return self.model_dump(exclude={"signature_base64"})

    @property
    def operation_id(self) -> str:
        return digest(self.payload(), "ASTRA_STAGE08_GIT_OPERATION_V1")


class CleanupEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    domain: Literal["ASTRA_STAGE08_CLEANUP_EVIDENCE_V1"]
    schema_version: Literal["1.0.0"]
    canonicalization: Literal["ASTRA_ASCII_SORTED_JSON_V1"]
    kind: Literal["MERGED", "HUMAN_DISCARD"]
    target_branch: str = Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9._/-]+$")
    worktree_commit_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    merged_into: str = Field(default="", max_length=256, pattern=r"^[A-Za-z0-9._/-]*$")
    nonce: str = Field(pattern=r"^[A-Za-z0-9_-]{32,128}$")
    issued_at: str
    expires_at: str
    approver_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    key_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    signature_base64: str = Field(min_length=88, max_length=88)

    @model_validator(mode="after")
    def validate_kind_scope(self) -> CleanupEvidence:
        if self.kind == "MERGED" and not self.merged_into:
            raise ValueError("merge evidence requires merged_into")
        if self.kind == "HUMAN_DISCARD" and self.merged_into:
            raise ValueError("discard evidence must not name a merge target")
        return self

    def payload(self) -> dict[str, Any]:
        return self.model_dump(exclude={"signature_base64"})

    @property
    def operation_id(self) -> str:
        return digest(self.payload(), "ASTRA_STAGE08_CLEANUP_OPERATION_V1")


def parse_operation_token(raw: bytes) -> GitOperationToken:
    try:
        token = GitOperationToken.model_validate(strict_json(raw, canonical_bytes=True))
        canonical(token.payload())
    except Exception:
        raise GitMutationDenied("operation token is malformed") from None
    return token


def parse_cleanup_evidence(raw: bytes) -> CleanupEvidence:
    try:
        evidence = CleanupEvidence.model_validate(strict_json(raw, canonical_bytes=True))
        canonical(evidence.payload())
    except Exception:
        raise GitMutationDenied("cleanup evidence is malformed") from None
    return evidence


class NonceLedger:
    """Append-only, fsynced nonce ledger guarded by an exclusive file lock."""

    def __init__(self, path: str | Path, *, clock: Callable[[], datetime] | None = None) -> None:
        self.path = Path(path).absolute()
        if ".." in self.path.parts:
            raise GitMutationDenied("invalid nonce ledger path")
        self.lock_path = Path(f"{self.path}.lock")
        self._clock = clock or (lambda: datetime.now(UTC))

    def _consumed_at(self) -> str:
        now = self._clock()
        if now.tzinfo is None or now.utcoffset() != UTC.utcoffset(now):
            raise GitMutationDenied("uncertain ledger clock")
        return now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _load(self) -> tuple[set[str], set[str]]:
        if not self.path.exists():
            return set(), set()
        raw = self.path.read_bytes()
        if not raw:
            return set(), set()
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            raise GitMutationDenied("nonce ledger is not canonical ASCII") from None
        nonces: set[str] = set()
        operation_ids: set[str] = set()
        for line in text.splitlines():
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                raise GitMutationDenied("nonce ledger is corrupt") from None
            if not isinstance(record, dict):
                raise GitMutationDenied("nonce ledger is corrupt")
            nonce = record.get("nonce")
            operation_id = record.get("operation_id")
            if not isinstance(nonce, str) or not isinstance(operation_id, str):
                raise GitMutationDenied("nonce ledger is corrupt")
            if nonce in nonces or operation_id in operation_ids:
                raise GitMutationDenied("nonce ledger contains a duplicate identity")
            nonces.add(nonce)
            operation_ids.add(operation_id)
        return nonces, operation_ids

    def consume(
        self,
        *,
        nonce: str,
        operation: str,
        operation_id: str,
        target_branch: str,
        commit_sha: str,
        kind: Literal["MUTATION", "CLEANUP"],
    ) -> NonceConsumption:
        try:
            with exclusive_file_lock(self.lock_path):
                nonces, operation_ids = self._load()
                if nonce in nonces or operation_id in operation_ids:
                    raise GitMutationDenied("approval nonce has already been consumed")
                record = NonceConsumption(
                    nonce=nonce,
                    operation=operation,
                    operation_id=operation_id,
                    target_branch=target_branch,
                    commit_sha=commit_sha,
                    consumed_at=self._consumed_at(),
                    kind=kind,
                )
                payload = canonical(record.model_dump()) + b"\n"
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("ab") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                if os.name != "nt":
                    directory = os.open(self.path.parent, os.O_RDONLY)
                    try:
                        os.fsync(directory)
                    finally:
                        os.close(directory)
                return record
        except GitMutationDenied:
            raise
        except (OSError, ValueError) as exc:
            raise GitMutationDenied(f"nonce ledger write failed: {type(exc).__name__}") from None


class TrustedGitMutationService:
    """Verify signed operations/evidence and durably consume their nonces."""

    def __init__(
        self,
        ledger: NonceLedger,
        *,
        target_branch: str = "main",
        required_approver_id: str | None = None,
        key_loader: Callable[[], TrustedKeyLoadResult] = load_trusted_keys_detailed,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.ledger = ledger
        self.target_branch = target_branch
        self.required_approver_id = required_approver_id
        self._key_loader = key_loader
        self._clock = clock or (lambda: datetime.now(UTC))

    def _verify(self, signed: GitOperationToken | CleanupEvidence) -> None:
        try:
            load = self._key_loader()
            if load.error is not None or not load.keys:
                raise GitMutationDenied("trusted key registry unavailable")
            key = load.keys.get(signed.key_id)
            if key is None:
                raise GitMutationDenied("unknown signing key")
            now = self._clock()
            if now.tzinfo is None or now.utcoffset() != UTC.utcoffset(now):
                raise GitMutationDenied("uncertain approval clock")
            if not key_is_active(key, now):
                raise GitMutationDenied("signing key is not active")
            if not utc(signed.issued_at) <= now < utc(signed.expires_at):
                raise GitMutationDenied("approval is not valid at this time")
            if self.required_approver_id is not None:
                if signed.approver_id != self.required_approver_id:
                    raise GitMutationDenied("approval is not from the required principal")
            public = load_pem_public_key(key.public_key)
            if not isinstance(public, Ed25519PublicKey):
                raise GitMutationDenied("signing key is not Ed25519")
            signature = base64.b64decode(signed.signature_base64, validate=True)
            if len(signature) != 64:
                raise GitMutationDenied("malformed signature")
            public.verify(signature, canonical(signed.payload()))
        except GitMutationDenied:
            raise
        except (InvalidSignature, ValueError, TypeError):
            raise GitMutationDenied("signature verification failed") from None

    def authorize(
        self,
        token: GitOperationToken | bytes,
        *,
        operation: str,
        commit_sha: str,
    ) -> NonceConsumption:
        parsed = parse_operation_token(token) if isinstance(token, bytes) else token
        if operation not in OPERATIONS:
            raise GitMutationDenied("unsupported Git operation")
        self._verify(parsed)
        if parsed.operation != operation:
            raise GitMutationDenied("approval operation does not match the requested operation")
        if parsed.target_branch != self.target_branch:
            raise GitMutationDenied("approval target branch does not match")
        if parsed.commit_sha != commit_sha:
            raise GitMutationDenied("approval commit does not match the worktree HEAD")
        return self.ledger.consume(
            nonce=parsed.nonce,
            operation=parsed.operation,
            operation_id=parsed.operation_id,
            target_branch=parsed.target_branch,
            commit_sha=parsed.commit_sha,
            kind="MUTATION",
        )

    def authorize_cleanup(
        self,
        evidence: CleanupEvidence | bytes,
        *,
        workspace: Path,
        repo_root: Path,
        runner: GitRunner,
    ) -> NonceConsumption:
        parsed = parse_cleanup_evidence(evidence) if isinstance(evidence, bytes) else evidence
        self._verify(parsed)
        if parsed.target_branch != self.target_branch:
            raise GitMutationDenied("cleanup target branch does not match")
        head = runner.run(["rev-parse", "HEAD"], workspace)
        if head.returncode != 0 or head.stdout.strip() != parsed.worktree_commit_sha:
            raise GitMutationDenied("cleanup commit does not match the worktree HEAD")
        if parsed.kind == "MERGED":
            branch = runner.run(
                ["rev-parse", "--verify", f"refs/heads/{parsed.merged_into}"], repo_root
            )
            if branch.returncode != 0:
                raise GitMutationDenied("cleanup merge target branch is missing")
            ancestry = runner.run(
                ["merge-base", "--is-ancestor", parsed.worktree_commit_sha, parsed.merged_into],
                repo_root,
            )
            if ancestry.returncode != 0:
                raise GitMutationDenied("worktree commit is not merged into the target branch")
        return self.ledger.consume(
            nonce=parsed.nonce,
            operation="GIT_DISCARD",
            operation_id=parsed.operation_id,
            target_branch=parsed.target_branch,
            commit_sha=parsed.worktree_commit_sha,
            kind="CLEANUP",
        )
