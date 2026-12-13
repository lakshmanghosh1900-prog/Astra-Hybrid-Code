"""Isolated verification and authenticated evidence-driven repair coordination."""

import hashlib
import hmac
import json
import secrets
import tempfile
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path

from .hybrid_skill import contained
from .rea.enforcement import require_stage05b_execution
from .rea.receipt import append_audit_event
from .role_capabilities import role_context
from .role_workflow import Plan
from .verification import GateSpec, SubprocessVerificationRunner, VerificationEngine


class RepairExhausted(PermissionError):
    """Human Sovereign Root escalation required after exhausted repairs."""


@dataclass(frozen=True)
class AttemptEvidence:
    operation: str
    attempt: int
    code_sha256: str
    output: str
    passed: bool
    signature: str


class ClosedLoopVerification:
    """Trusted host commands run against disposable copies, never the checkout.

    Temporary directories isolate ordinary command side effects, not hostile
    native code. Production hosts must supply OS sandboxing for hostile code.
    Tests and command specifications are trusted host inputs, not model output.
    """

    def __init__(
        self, root: Path, audit: Path, approver: str, gates: tuple[GateSpec, ...], repairs: int = 3
    ):
        if type(repairs) is not int or not 0 <= repairs <= 3 or not gates:
            raise ValueError("invalid verification policy")
        self.root, self.audit = root.resolve(), audit.resolve()
        if self.audit.is_relative_to(self.root):
            raise PermissionError("external audit required")
        self.approver, self.gates, self.repairs = approver, gates, repairs
        self._key = secrets.token_bytes(32)
        self._operation = uuid.uuid4().hex

    def _signature(self, evidence: AttemptEvidence) -> str:
        payload = asdict(evidence)
        del payload["signature"]
        return hmac.new(
            self._key, json.dumps(payload, sort_keys=True).encode(), hashlib.sha256
        ).hexdigest()

    def authenticate(self, evidence: AttemptEvidence, code: str, attempt: int) -> None:
        if (
            evidence.operation != self._operation
            or evidence.attempt != attempt
            or evidence.code_sha256 != hashlib.sha256(code.encode()).hexdigest()
            or not hmac.compare_digest(evidence.signature, self._signature(evidence))
        ):
            raise PermissionError("tampered verification evidence")

    def _gate(self, role: str) -> None:
        result = require_stage05b_execution(
            repo_root=self.root,
            actor_id=f"stage10-{role}",
            role="REVIEWER" if role == "reviewer" else "EXECUTOR",
            action="RUN_AUDIT_ONLY" if role == "reviewer" else "RUN_REA_EXECUTION",
            approver_id=self.approver,
            audit_log_path=self.audit,
        )
        if not result.allowed:
            raise PermissionError("REA denied verification loop")

    def _receipt(self, role: str, attempt: int, output: str, passed: bool) -> None:
        append_audit_event(
            self.audit,
            event_id=uuid.uuid4().hex,
            event_type=f"STAGE10_{role.upper()}",
            actor_type="SYSTEM_VERIFIER",
            actor_identity=f"stage10-{role}",
            authorization_id=None,
            decision="APPROVED" if passed else "REJECTED",
            evidence_reference=output,
            operation_id=f"{self._operation}:{attempt}",
        )

    def verify(
        self, plan: Plan, code: str, fixtures: Mapping[str, str], attempt: int = 0
    ) -> AttemptEvidence:
        plan.validate()
        self._gate("reviewer")
        with tempfile.TemporaryDirectory(prefix="astra-stage10-") as directory:
            workspace = Path(directory)
            for name, content in fixtures.items():
                if name == plan.target:
                    raise PermissionError("tests cannot replace candidate")
                path = contained(workspace, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            target = contained(workspace, plan.target)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(code, encoding="utf-8")
            before = {
                p: p.read_bytes() for p in workspace.rglob("*") if p.is_file() and p != target
            }
            summary = VerificationEngine(SubprocessVerificationRunner(), self.gates).run(workspace)
            unchanged = all(p.exists() and p.read_bytes() == b for p, b in before.items())
            output = json.dumps([g.model_dump(mode="json") for g in summary.gates], sort_keys=True)
            passed = summary.passed and unchanged
            if not unchanged:
                output += "\ntrusted test fixture modified"
        evidence = AttemptEvidence(
            self._operation, attempt, hashlib.sha256(code.encode()).hexdigest(), output, passed, ""
        )
        evidence = AttemptEvidence(
            evidence.operation,
            attempt,
            evidence.code_sha256,
            output,
            passed,
            self._signature(evidence),
        )
        self._receipt("reviewer", attempt, output, passed)
        return evidence

    def run(
        self,
        plan: Plan,
        code: str,
        fixtures: Mapping[str, str],
        repair: Callable[[Plan, str, AttemptEvidence], str],
    ) -> str:
        snapshot = dict(fixtures)
        for attempt in range(self.repairs + 1):
            evidence = self.verify(plan, code, snapshot, attempt)
            self.authenticate(evidence, code, attempt)
            if evidence.passed:
                return code
            if attempt == self.repairs:
                raise RepairExhausted("Human Sovereign Root escalation: three repairs exhausted")
            self._gate("editor")
            with role_context():
                code = repair(plan, code, evidence)
            if not isinstance(code, str):
                raise PermissionError("repair must return code data")
            self._receipt("editor", attempt + 1, evidence.output, False)
        raise AssertionError("unreachable")
