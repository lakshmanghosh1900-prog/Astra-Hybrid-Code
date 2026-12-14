"""Opt-in Phase 2 Mode A coordinator; no provider or infrastructure defaults."""

from __future__ import annotations

import hashlib
import os
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from .call_bounds import BoundedCall
from .hybrid_approval import ApprovalEnvelope, ApprovalVerifier, parse_envelope, strict_json, utc
from .hybrid_journal import ApprovalJournal, DurableFiles
from .hybrid_skill import PROTECTED, ExecutionPlan, PatchRequest, patched_text
from .paths import contained_path
from .policy import Actor
from .rea.enforcement import require_stage05b_execution
from .rea.receipt import append_audit_event
from .tools import RunCommandInput
from .verification import VerificationReport


@dataclass(frozen=True)
class RecoveryPolicy:
    """Host adapter attestation; this record does not implement a vault/ACL."""

    scope: str
    encrypted: bool
    access_controlled: bool
    retention_seconds: int
    cleanup: str

    def validate(self, scope: str) -> None:
        if (
            self.scope != scope
            or self.encrypted is not True
            or self.access_controlled is not True
            or type(self.retention_seconds) is not int
            or self.retention_seconds <= 0
            or self.cleanup != "human_authorized_after_reconciliation"
        ):
            raise PermissionError("recovery policy denied")


class RecoveryStore(Protocol):
    """Separately administered, encrypted, durable external preimage vault.

    No production backend is ratified/provisioned here. Deployment must supply
    protected retention/access/cleanup policy; default absence denies execution.
    """

    policy: RecoveryPolicy

    def preflight(self, scope: str) -> bool: ...
    def save(self, operation: str, original: bytes) -> None: ...
    def read(self, operation: str) -> bytes: ...


class SandboxVerifier(Protocol):
    """Host-owned Docker adapter, daemon/image/isolation checked without mutation.

    Implementations must use existing typed DockerSandbox/RunCommandInput
    boundaries. A CLI path or provider assertion alone is not an attestation.
    """

    def preflight(self, root: Path) -> bool: ...
    def verify(self, root: Path, commands: tuple[RunCommandInput, ...]) -> bool: ...


@dataclass(frozen=True)
class ExecutionDecision:
    status: str
    operation_id: str = ""
    preimage_sha256: str = ""
    postimage_sha256: str = ""

    def report(self) -> VerificationReport:
        return VerificationReport.resolve(
            self.status == "COMPLETED", self.status != "COMPLETED", self.postimage_sha256
        )


class CriticalRollbackError(PermissionError):
    pass


class HybridEnterpriseRunner:
    def __init__(
        self,
        *,
        root: Path,
        branch: str,
        baseline: str,
        journal: ApprovalJournal,
        audit: Path,
        clock: Callable[[], datetime],
        sandbox: SandboxVerifier | None = None,
        recovery: RecoveryStore | None = None,
        durability: DurableFiles | None = None,
        coder: Callable[[PatchRequest], PatchRequest] | None = None,
    ) -> None:
        self.root = root.resolve(strict=True)
        self.journal, self.audit, self.clock = journal, audit, clock
        self.sandbox, self.recovery = sandbox, recovery
        self.durability = durability or DurableFiles()
        self.coder = coder
        self.verifier = ApprovalVerifier(self.root, branch, baseline, clock)
        if journal.root != self.root or audit.resolve().is_relative_to(self.root):
            raise PermissionError("authoritative external configuration required")

    def platform_supported(self) -> bool:
        return os.name == "posix"

    def _stamp(self) -> str:
        return self.clock().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _audit(
        self,
        envelope: ApprovalEnvelope,
        event: str,
        outcome: str | VerificationReport,
    ) -> None:
        report = outcome if isinstance(outcome, VerificationReport) else None
        approved = report.verification_status == "PASS" if report else outcome == "ok"
        append_audit_event(
            self.audit,
            event_id=f"{envelope.operation_id}:{event}",
            event_type=event,
            actor_type="SYSTEM_VERIFIER",
            actor_identity="stage07-phase2",
            authorization_id=envelope.authorization_id,
            decision="APPROVED" if approved else "REJECTED",
            evidence_reference=report.model_dump_json() if report else envelope.operation_id,
            operation_id=envelope.operation_id,
            timestamp_utc=self._stamp(),
        )

    def _gate(self, envelope: ApprovalEnvelope, executor: Actor) -> None:
        result = require_stage05b_execution(
            repo_root=self.root,
            actor_id=executor.actor_id,
            role="EXECUTOR",
            approver_id=envelope.approver_id,
        )
        if not result.allowed:
            raise PermissionError("central REA gate denied")
        authorization = strict_json((self.root / "authorization.json").read_bytes())
        if (
            authorization["authorization"]["authorization_id"] != envelope.authorization_id
            or authorization["bundle_sha256"] != envelope.bundle_sha256
        ):
            raise PermissionError("R1 bundle mismatch")
        # Core REA verifies its own expiry; envelope may never outlive it.
        expiry = authorization["authorization"].get("expires_at_utc")
        if not isinstance(expiry, str) or utc(envelope.expires_at) > utc(expiry):
            raise PermissionError("approval outlives authorization")

    def run(
        self,
        *,
        approval: bytes,
        plan: ExecutionPlan,
        patch: PatchRequest,
        executor: Actor,
        mode: str = "A",
    ) -> ExecutionDecision:
        # All preflight denials precede lock creation, reservation and provider calls.
        if mode != "A":
            return ExecutionDecision("DENIED_MODE")
        if not self.platform_supported():
            return ExecutionDecision("DENIED_DURABILITY")
        if self.sandbox is None or not self.sandbox.preflight(self.root):
            return ExecutionDecision("DENIED_NO_SANDBOX")
        if self.recovery is None or not self.recovery.preflight(self.journal.scope):
            return ExecutionDecision("DENIED_RECOVERY_STORE")
        policy = getattr(self.recovery, "policy", None)
        if not isinstance(policy, RecoveryPolicy):
            return ExecutionDecision("DENIED_RECOVERY_POLICY")
        policy.validate(self.journal.scope)
        envelope = parse_envelope(approval)
        unchanged = self.verifier.verify(envelope, plan, patch, executor)
        name = envelope.target_paths[0]
        target = contained_path(self.root, name)
        if (
            name not in plan.allowed_target_paths
            or target.stat().st_nlink != 1
            or name != target.relative_to(self.root).as_posix()
            or any(
                name.casefold() == p.casefold() or name.casefold().startswith(p.casefold() + "/")
                for p in (*PROTECTED, *plan.excluded_paths)
            )
        ):
            raise PermissionError("protected target")
        commands = tuple(
            RunCommandInput(argv=shlex.split(command))
            for step in plan.steps
            if step.step_id == patch.step_id
            for command in step.verification_commands
        )
        if not commands:
            raise PermissionError("verification commands required")
        self.durability.preflight([target, self.audit, self.journal.path])
        with self.journal.locked():
            unchanged()
            self._gate(envelope, executor)
            authority = {
                name: contained_path(self.root, name).read_bytes()
                for name in ("authorization.json", "license-check.json", "rea-input-manifest.json")
            }
            original = target.read_bytes()
            if hashlib.sha256(original).hexdigest() != envelope.preimage_sha256:
                raise PermissionError("preimage mismatch")
            updated = patched_text(original.decode(), patch.diff, name).encode()
            postimage = hashlib.sha256(updated).hexdigest()
            self.journal.append(envelope, "RESERVED", "RESERVED", self._stamp())
            applied = False
            try:
                policy.validate(self.journal.scope)
                if self.recovery.policy != policy or not self.recovery.preflight(
                    self.journal.scope
                ):
                    raise PermissionError("recovery authority changed")
                self.recovery.save(envelope.operation_id, original)
                if self.recovery.read(envelope.operation_id) != original:
                    raise PermissionError("recovery readback mismatch")
                if self.coder is not None:
                    coder = self.coder
                    candidate = BoundedCall().run(lambda: coder(patch), 30.0)
                    if candidate != patch:
                        raise PermissionError("coder changed approved patch")
                unchanged()
                self._gate(envelope, executor)
                self._audit(envelope, "STAGE07_PHASE2_INTENT", "ok")
                if contained_path(self.root, name) != target or target.read_bytes() != original:
                    raise PermissionError("target changed")
                applied = True  # replace may succeed then raise during directory fsync
                self.durability.replace(target, updated)
                if self.sandbox.verify(self.root, commands) is not True:
                    raise PermissionError("sandbox verification failed")
                if self.recovery.policy != policy or not self.recovery.preflight(
                    self.journal.scope
                ):
                    raise PermissionError("recovery authority changed")
                unchanged()
                # R3 binds the approved preimage, so rerunning it on the intentional
                # postimage would deny every valid patch. Preserve its authority
                # snapshot and recheck live registry/time/revocation instead.
                if any(
                    contained_path(self.root, n).read_bytes() != raw for n, raw in authority.items()
                ):
                    raise PermissionError("REA authority changed after apply")
                if target.read_bytes() != updated:
                    raise PermissionError("postimage mismatch")
                decision = ExecutionDecision(
                    "COMPLETED", envelope.operation_id, envelope.preimage_sha256, postimage
                )
                self._audit(envelope, "STAGE07_PHASE2_COMPLETED", decision.report())
                self.journal.append(
                    envelope, "CONSUMED_SUCCESS", "COMPLETED", self._stamp(), postimage
                )
                return decision
            except Exception:
                if applied:
                    try:
                        if contained_path(self.root, name) != target:
                            raise PermissionError("rollback path changed")
                        actual = target.read_bytes()
                        if actual not in (original, updated):
                            raise PermissionError("foreign writer; refusing rollback")
                        if self.recovery.policy != policy or not self.recovery.preflight(
                            self.journal.scope
                        ):
                            raise PermissionError("recovery authority changed")
                        recovered = self.recovery.read(envelope.operation_id)
                        if hashlib.sha256(recovered).hexdigest() != envelope.preimage_sha256:
                            raise PermissionError("recovery hash mismatch")
                        self.durability.replace(target, recovered)
                        if target.read_bytes() != original:
                            raise PermissionError("rollback hash mismatch")
                        self._audit(
                            envelope,
                            "STAGE07_PHASE2_ROLLED_BACK",
                            ExecutionDecision("CONSUMED_FAILED").report(),
                        )
                        self.journal.append(
                            envelope,
                            "CONSUMED_FAILED",
                            "ROLLED_BACK",
                            self._stamp(),
                            envelope.preimage_sha256,
                        )
                    except Exception:
                        raise CriticalRollbackError(
                            "CRITICAL_ROLLBACK_FAILED; workspace blocked for human reconciliation"
                        ) from None
                else:
                    self.journal.append(envelope, "CONSUMED_FAILED", "FAILED", self._stamp())
                return ExecutionDecision("CONSUMED_FAILED", envelope.operation_id)
