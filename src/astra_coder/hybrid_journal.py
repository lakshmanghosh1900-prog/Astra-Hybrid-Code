"""External anchored single-use journal. Runtime never provisions or repairs it."""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Protocol

from .hybrid_approval import PROFILE, ApprovalEnvelope, canonical, digest, strict_json, utc
from .paths import configured_file
from .rea.filelock import exclusive_file_lock

DOMAIN = "ASTRA_STAGE07_APPROVAL_JOURNAL_V1"
GENESIS = "0" * 64


class TamperDetectedError(PermissionError):
    pass


class ReplayError(PermissionError):
    pass


class AnchorService(Protocol):
    """Independently administered authority; no initialize/reset/repair API.

    Host administrator controlling both services is outside the anti-rollback
    boundary. Production injection must use separate service credentials/ACLs.
    No network transport or infrastructure is provisioned by this package.
    """

    def read(self, scope: str) -> tuple[int, str]: ...
    def compare_and_swap(
        self, scope: str, previous: tuple[int, str], updated: tuple[int, str]
    ) -> bool: ...


class ValidatedAnchor:
    """Validate the v1 sequence/digest CAS contract around a host-owned service.

    Backend authority and atomicity remain the independently administered service's
    responsibility. This adapter has no provisioning/reset interface.
    """

    def __init__(self, service: AnchorService) -> None:
        self.service = service

    @staticmethod
    def _head(head: tuple[int, str]) -> None:
        import re

        if (
            not isinstance(head, tuple)
            or len(head) != 2
            or type(head[0]) is not int
            or head[0] < 0
            or not isinstance(head[1], str)
            or re.fullmatch(r"[0-9a-f]{64}", head[1]) is None
            or (head[0] == 0) != (head[1] == GENESIS)
        ):
            raise TamperDetectedError("invalid anchor v1 head")

    def read(self, scope: str) -> tuple[int, str]:
        head = self.service.read(scope)
        self._head(head)
        return head

    def compare_and_swap(
        self, scope: str, previous: tuple[int, str], updated: tuple[int, str]
    ) -> bool:
        self._head(previous)
        self._head(updated)
        if updated[0] != previous[0] + 1 or updated[1] == previous[1]:
            raise TamperDetectedError("anchor must advance exactly one generation")
        if self.read(scope) != previous:
            return False
        if self.service.compare_and_swap(scope, previous, updated) is not True:
            return False
        if self.read(scope) != updated:
            raise TamperDetectedError("anchor acknowledgement mismatch")
        return True


class DurableFiles:
    """POSIX file fsync + rename + parent fsync; Windows explicitly disabled."""

    def preflight(self, paths: list[Path]) -> None:
        if os.name != "posix":
            raise PermissionError("unsupported platform durability")
        for path in paths:
            directory = path if path.is_dir() else path.parent
            descriptor = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    def replace(self, path: Path, content: bytes) -> None:
        self.preflight([path])
        if path.exists() and path.stat().st_nlink != 1:
            raise PermissionError("hard-link alias")
        descriptor, temporary = tempfile.mkstemp(prefix=".astra-phase2-", dir=path.parent)
        candidate = Path(temporary)
        try:
            if path.exists():
                candidate.chmod(stat.S_IMODE(path.stat().st_mode))
            with os.fdopen(descriptor, "wb") as stream:
                if stream.write(content) != len(content):
                    raise OSError("incomplete durable write")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(candidate, path)
            self.preflight([path])
        finally:
            candidate.unlink(missing_ok=True)


class ApprovalJournal:
    def __init__(
        self,
        root: Path,
        journal: Path,
        lock: Path,
        scope: str,
        anchor: AnchorService,
        durability: DurableFiles,
    ) -> None:
        self.root = root.resolve(strict=True)
        self.path, self.lock = configured_file(journal), configured_file(lock)
        self.scope, self.anchor, self.durability = scope, ValidatedAnchor(anchor), durability
        if any(path.is_relative_to(self.root) for path in (self.path, self.lock)):
            raise PermissionError("external journal and lock required")

    def _host_binding(self) -> None:
        expected = {
            "ASTRA_PHASE2_ROOT": str(self.root),
            "ASTRA_PHASE2_JOURNAL": str(self.path),
            "ASTRA_PHASE2_LOCK": str(self.lock),
            "ASTRA_PHASE2_SCOPE": self.scope,
        }
        if any(os.environ.get(key) != value for key, value in expected.items()):
            raise PermissionError("authoritative host binding required")

    def _paths(self) -> None:
        self._host_binding()
        for path in (self.path, self.lock):
            if configured_file(path) != path or not path.is_file() or path.stat().st_nlink != 1:
                raise TamperDetectedError("missing or aliased journal/lock")
        self.durability.preflight([self.path, self.lock])

    @contextmanager
    def locked(self) -> Iterator[None]:
        self._paths()
        with exclusive_file_lock(self.lock):
            entries = self.load()
            pending = {e["operation_id"] for e in entries if e["state"] == "RESERVED"}
            pending -= {e["operation_id"] for e in entries if e["state"] != "RESERVED"}
            if pending or any(e["event_type"] == "CRITICAL_ROLLBACK_FAILED" for e in entries):
                raise TamperDetectedError("workspace requires human reconciliation")
            yield

    def load(self) -> list[dict[str, Any]]:
        self._paths()
        document = strict_json(self.path.read_bytes(), canonical_bytes=True)
        if not isinstance(document, dict) or set(document) != {"entries", "scope"}:
            raise TamperDetectedError("invalid journal schema")
        if document["scope"] != self.scope or not isinstance(document["entries"], list):
            raise TamperDetectedError("foreign journal")
        entries = document["entries"]
        previous = GENESIS
        states: dict[str, str] = {}
        replay: set[str] = set()
        for seq, entry in enumerate(entries, 1):
            required = {
                "seq",
                "timestamp_utc",
                "event_type",
                "approval_id",
                "operation_id",
                "authorization_id",
                "nonce",
                "bundle_sha256",
                "envelope_sha256",
                "state",
                "prev_entry_hash",
                "entry_hash",
                "domain",
                "canonicalization",
                "schema_version",
                "scope",
                "preimage_sha256",
                "postimage_sha256",
            }
            if not isinstance(entry, dict) or set(entry) != required:
                raise TamperDetectedError("invalid entry schema")
            utc(entry["timestamp_utc"])
            for field in ("bundle_sha256", "envelope_sha256", "preimage_sha256", "entry_hash"):
                value = entry[field]
                if (
                    not isinstance(value, str)
                    or len(value) != 64
                    or any(c not in "0123456789abcdef" for c in value)
                ):
                    raise TamperDetectedError("invalid digest")
            payload = {key: value for key, value in entry.items() if key != "entry_hash"}
            if (
                type(entry["seq"]) is not int
                or entry["seq"] != seq
                or entry["prev_entry_hash"] != previous
                or entry["domain"] != DOMAIN
                or entry["canonicalization"] != PROFILE
                or entry["schema_version"] != "1.0.0"
                or entry["scope"] != self.scope
                or digest(payload, DOMAIN) != entry["entry_hash"]
            ):
                raise TamperDetectedError("journal chain mismatch")
            identity = entry["operation_id"]
            if entry["state"] == "RESERVED":
                ids = [
                    f"{field}:{entry[field]}"
                    for field in ("approval_id", "operation_id", "authorization_id", "nonce")
                ]
                if any(value in replay for value in ids) or entry["event_type"] != "RESERVED":
                    raise TamperDetectedError("duplicate reservation")
                replay.update(ids)
                states[identity] = "RESERVED"
            elif (
                entry["state"] not in {"CONSUMED_SUCCESS", "CONSUMED_FAILED"}
                or states.get(identity) != "RESERVED"
                or entry["event_type"]
                not in {"COMPLETED", "ROLLED_BACK", "FAILED", "CRITICAL_ROLLBACK_FAILED"}
            ):
                raise TamperDetectedError("illegal transition")
            else:
                if (entry["state"] == "CONSUMED_SUCCESS") != (entry["event_type"] == "COMPLETED"):
                    raise TamperDetectedError("terminal event mismatch")
                first = next(
                    item for item in entries[: seq - 1] if item["operation_id"] == identity
                )
                for field in (
                    "approval_id",
                    "authorization_id",
                    "nonce",
                    "bundle_sha256",
                    "envelope_sha256",
                    "preimage_sha256",
                ):
                    if entry[field] != first[field]:
                        raise TamperDetectedError("transition identity mismatch")
                states[identity] = entry["state"]
            previous = entry["entry_hash"]
        if self.anchor.read(self.scope) != (len(entries), previous):
            raise TamperDetectedError("journal/anchor mismatch; human reconciliation required")
        return list(entries)

    def append(
        self,
        envelope: ApprovalEnvelope,
        state: str,
        event: str,
        timestamp: str,
        postimage: str = "",
    ) -> None:
        entries = self.load()
        if state != "RESERVED":
            matching = [e for e in entries if e["operation_id"] == envelope.operation_id]
            if (
                len(matching) != 1
                or matching[0]["state"] != "RESERVED"
                or state not in {"CONSUMED_SUCCESS", "CONSUMED_FAILED"}
            ):
                raise ReplayError("illegal terminal transition")
        if state == "RESERVED" and any(
            entry[field] == getattr(envelope, field)
            for entry in entries
            for field in ("approval_id", "authorization_id", "nonce")
        ):
            raise ReplayError("approval already consumed")
        operation = envelope.operation_id
        if state == "RESERVED" and any(e["operation_id"] == operation for e in entries):
            raise ReplayError("operation already consumed")
        previous = (len(entries), entries[-1]["entry_hash"] if entries else GENESIS)
        entry: dict[str, Any] = {
            "seq": len(entries) + 1,
            "timestamp_utc": timestamp,
            "event_type": event,
            "approval_id": envelope.approval_id,
            "operation_id": operation,
            "authorization_id": envelope.authorization_id,
            "nonce": envelope.nonce,
            "bundle_sha256": envelope.bundle_sha256,
            "envelope_sha256": hashlib.sha256(canonical(envelope.payload())).hexdigest(),
            "state": state,
            "prev_entry_hash": previous[1],
            "domain": DOMAIN,
            "canonicalization": PROFILE,
            "schema_version": "1.0.0",
            "scope": self.scope,
            "preimage_sha256": envelope.preimage_sha256,
            "postimage_sha256": postimage,
        }
        entry["entry_hash"] = digest(entry, DOMAIN)
        self.durability.replace(
            self.path, canonical({"scope": self.scope, "entries": entries + [entry]})
        )
        if not self.anchor.compare_and_swap(
            self.scope, previous, (len(entries) + 1, entry["entry_hash"])
        ):
            raise TamperDetectedError("anchor CAS failed; human reconciliation required")
        self.load()
