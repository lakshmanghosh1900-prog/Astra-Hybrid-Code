"""Isolated verification and authenticated evidence-driven repair coordination."""

import hashlib
import hmac
import json
import secrets
import tempfile
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from decimal import Decimal
from pathlib import Path

from .hybrid_skill import contained
from .rea.enforcement import require_stage05b_execution
from .rea.receipt import (
    append_audit_event,
    build_execution_receipt,
    execution_receipt_digest,
    schema_valid,
    verify_execution_receipt,
)
from .role_capabilities import role_context
from .role_workflow import Plan, workspace_digest
from .trajectory import Status, Step, Trajectory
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
        self,
        root: Path,
        audit: Path,
        approver: str,
        gates: tuple[GateSpec, ...],
        repairs: int = 3,
        *,
        mandatory_requirements: tuple[str, ...] = (),
        usage_delta: Callable[[], tuple[int, Decimal]] | None = None,
    ):
        if type(repairs) is not int or not 0 <= repairs <= 3 or not gates:
            raise ValueError("invalid verification policy")
        self.root, self.audit = root.resolve(), audit.resolve()
        if self.audit.is_relative_to(self.root):
            raise PermissionError("external audit required")
        self.approver, self.gates, self.repairs = approver, gates, repairs
        self.mandatory_requirements = mandatory_requirements
        self.usage_delta = usage_delta
        self._key = secrets.token_bytes(32)
        self._fixtures: Mapping[str, str] = {}
        self._operation = uuid.uuid4().hex

    def _signature(self, evidence: AttemptEvidence) -> str:
        payload = asdict(evidence)
        del payload["signature"]
        return hmac.new(
            self._key, json.dumps(payload, sort_keys=True).encode(), hashlib.sha256
        ).hexdigest()

    def _inputs(self) -> str:
        return VerificationEngine._hash(
            [
                workspace_digest(self.root),
                dict(self._fixtures),
                self.mandatory_requirements,
                [g.model_dump(mode="json") for g in self.gates],
            ]
        )

    def authenticate(self, evidence: AttemptEvidence, code: str, attempt: int) -> None:
        if (
            evidence.operation != self._operation
            or evidence.attempt != attempt
            or evidence.code_sha256 != hashlib.sha256(code.encode()).hexdigest()
            or not hmac.compare_digest(evidence.signature, self._signature(evidence))
        ):
            raise PermissionError("tampered verification evidence")
        if json.loads(evidence.output)["binding"]["inputs"] != self._inputs():
            raise PermissionError("stale workspace or input manifest")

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
        self._fixtures = fixtures
        inputs = self._inputs()
        manifest_path = self.root / "rea-input-manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        if (
            not schema_valid(manifest, "rea-input-manifest")
            or manifest["artifact_status"] != "COMPLETE"
        ):
            raise PermissionError("invalid REA input manifest")
        manifest_hash = execution_receipt_digest(manifest)
        if not self.approver.strip() or self.approver.strip().casefold() in {
            "stage10-editor",
            "stage10-reviewer",
        }:
            raise PermissionError("independent authority required")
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
            before = {p: p.read_bytes() for p in workspace.rglob("*") if p.is_file()}
            summary = VerificationEngine(
                SubprocessVerificationRunner(),
                self.gates,
                mandatory_requirements=self.mandatory_requirements,
            ).run(workspace)
            unchanged = all(
                not p.is_symlink() and p.is_file() and p.read_bytes() == b
                for p, b in before.items()
            )
            binding = {
                "inputs": inputs,
                "rea_manifest": manifest_hash,
                "manifest": VerificationEngine._hash(
                    [
                        asdict(plan),
                        dict(fixtures),
                        [g.model_dump(mode="json") for g in self.gates],
                    ]
                ),
                "candidate": hashlib.sha256(code.encode()).hexdigest(),
                "execution": summary.evidence_hash,
                "verified": summary.passed and unchanged,
                "approval": "pending",
                "gates": [
                    g.model_dump(mode="json", exclude={"duration_seconds"}) for g in summary.gates
                ],
            }
            passed = summary.passed and unchanged
            anchor = execution_receipt_digest(binding)
            candidate = hashlib.sha256(code.encode()).hexdigest()
            receipt = build_execution_receipt(
                receipt_id=anchor,
                receipt_kind="AUDIT_ONLY",
                license_reference=manifest_hash,
                resolution_status="RESOLVED",
                resolved_target=plan.target,
                digest_status="VERIFIED" if unchanged else "MISMATCH",
                actual_sha256=candidate if unchanged else None,
                expected_sha256=candidate,
                decision="ESCALATE",
                authority=self.approver,
                anchor_ref=anchor,
                signed=False,
                key_id=None,
            )
            if inputs != self._inputs():
                raise PermissionError("stale workspace or input manifest")
            if summary.requirement_outcomes:
                receipt["requirement_outcomes"] = [
                    row.model_dump(mode="json") for row in summary.requirement_outcomes
                ]
            output = json.dumps({"binding": binding, "receipt": receipt}, sort_keys=True)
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
        self._operation = uuid.uuid4().hex
        steps: list[Step] = []
        status: Status = "BLOCKED"
        try:
            result = self._run(plan, code, fixtures, repair, steps)
            status = "PASS"
            return result
        except RepairExhausted:
            status = "FAIL"
            raise
        finally:
            if steps:
                record = Trajectory.build(
                    self._operation,
                    hashlib.sha256(plan.target.encode()).hexdigest(),
                    "live_runtime",
                    status,
                    steps,
                    usage_metered=self.usage_delta is not None,
                )
                self._receipt(
                    "trajectory", record.attempts, record.model_dump_json(), status == "PASS"
                )

    def _run(
        self,
        plan: Plan,
        code: str,
        fixtures: Mapping[str, str],
        repair: Callable[[Plan, str, AttemptEvidence], str],
        steps: list[Step],
    ) -> str:
        snapshot = dict(fixtures)
        for attempt in range(self.repairs + 1):
            started = time.monotonic_ns()
            try:
                evidence = self.verify(plan, code, snapshot, attempt)
            finally:
                steps.append(
                    Step(
                        stage="verify",
                        latency_ns=time.monotonic_ns() - started,
                        tokens=0,
                        cost=Decimal(0),
                    )
                )
            if dict(fixtures) != snapshot:
                raise PermissionError("stale fixture inputs")
            self.authenticate(evidence, code, attempt)
            record = json.loads(evidence.output)
            receipt = record["receipt"]
            binding = record["binding"]
            current = json.loads((self.root / "rea-input-manifest.json").read_bytes())
            if (
                not verify_execution_receipt(receipt, execution_receipt_digest(receipt))
                or receipt["anchor_record"]["anchor_ref"] != execution_receipt_digest(binding)
                or binding["rea_manifest"] != execution_receipt_digest(current)
                or binding["candidate"] != evidence.code_sha256
                or binding["verified"] is not evidence.passed
            ):
                raise PermissionError("invalid verification receipt")
            if evidence.passed:
                return code
            if attempt == self.repairs:
                raise RepairExhausted("Human Sovereign Root escalation: three repairs exhausted")
            self._gate("editor")
            started = time.monotonic_ns()
            try:
                with role_context():
                    code = repair(plan, code, evidence)
            finally:
                tokens, cost = self.usage_delta() if self.usage_delta else (0, Decimal(0))
                steps.append(
                    Step(
                        stage="repair",
                        latency_ns=time.monotonic_ns() - started,
                        tokens=tokens,
                        cost=cost,
                    )
                )
            if not isinstance(code, str):
                raise PermissionError("repair must return code data")
            self._receipt("editor", attempt + 1, evidence.output, False)
        raise AssertionError("unreachable")
