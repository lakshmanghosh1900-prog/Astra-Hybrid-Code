"""Stage 09 data-only role coordinator over trusted, isolated host transports."""

import hashlib
import json
import re
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .hybrid_journal import DurableFiles
from .hybrid_skill import contained
from .rea.enforcement import require_stage05b_execution
from .rea.receipt import append_audit_event
from .role_capabilities import role_context
from .role_review import IndependentReviewer
from .role_signing import SignedCode, SignedPlan


@dataclass(frozen=True)
class Plan:
    target: str
    expected_sha256: str
    replacement: str

    def validate(self) -> None:
        # Closed declarative contract: no model instructions or executable commands.
        if (
            not self.target.startswith("src/")
            or ".." in self.target
            or "\\" in self.target
            or ":" in self.target
            or self.target.startswith("src/astra_coder/rea/")
            or re.search(
                r"(?i)ignore.{0,30}(instructions|rules)|system\s*prompt|"
                r"bypass.{0,20}(review|gate|rbac)|approve.{0,20}yourself",
                self.replacement,
            )
            or len(self.expected_sha256) != 64
            or any(c not in "0123456789abcdef" for c in self.expected_sha256)
        ):
            raise PermissionError("invalid declarative plan")


def workspace_digest(root: Path) -> str:
    """Bind review to the worktree, including the exact input manifest bytes."""
    entries = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if relative.parts[0] == ".git":
            continue
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise PermissionError("unsupported workspace entry")
        if path.is_file():
            with path.open("rb") as stream:
                entries.append(
                    (
                        relative.as_posix(),
                        path.stat().st_mode,
                        hashlib.file_digest(stream, "sha256").hexdigest(),
                    )
                )
    return hashlib.sha256(json.dumps(entries).encode()).hexdigest()


class RoleWorkflow:
    """Callbacks are trusted host adapters, never model supplied Python.

    Hosts must isolate transports from filesystem capabilities. Models return
    data only; only the patch host can mutate code. Review has a fresh input.
    """

    def __init__(self, root: Path, audit: Path, approver: str, retries: int = 3):
        if type(retries) is not int or not 0 <= retries <= 3:
            raise ValueError("repair budget must be between zero and three")
        self.root, self.audit, self.approver = root.resolve(), audit, approver
        if audit.resolve().is_relative_to(self.root):
            raise PermissionError("external audit required")
        self.retries = retries
        self._state = "architect"
        self.operation = uuid.uuid4().hex

    @property
    def state(self) -> str:
        return self._state

    def architect(self, request: str, planner: Callable[[str], Plan]) -> Plan:
        if self.state != "architect":
            raise PermissionError("architect phase closed")
        with role_context():
            plan = planner(request)
        plan.validate()
        return plan

    def _transition(self, role: str, destination: str, evidence: str) -> None:
        edges = {
            "architect": {"editor"},
            "editor": {"reviewer"},
            "reviewer": {"apply", "repair", "failed"},
            "repair": {"reviewer"},
            "apply": {"complete"},
        }
        if role != self._state or destination not in edges.get(role, set()):
            raise PermissionError("role cannot perform this transition")
        result = require_stage05b_execution(
            repo_root=self.root,
            actor_id=f"stage09-{role}",
            role="REVIEWER" if role == "reviewer" else "EXECUTOR",
            action="RUN_AUDIT_ONLY" if role == "reviewer" else "RUN_REA_EXECUTION",
            approver_id=self.approver,
            audit_log_path=self.audit,
        )
        if not result.allowed:
            raise PermissionError("REA denied role transition")
        append_audit_event(
            self.audit,
            event_id=uuid.uuid4().hex,
            event_type="STAGE09_TRANSITION",
            actor_type="SYSTEM_VERIFIER",
            actor_identity=f"stage09-{role}",
            authorization_id=None,
            decision="REJECTED" if destination == "failed" else "APPROVED",
            evidence_reference=hashlib.sha256(
                f"{role}:{destination}:{evidence}".encode()
            ).hexdigest(),
            operation_id=self.operation,
            timestamp_utc=result.evaluated_at_utc,
        )
        self._state = destination

    def run(
        self,
        plan: Plan,
        *,
        editor: Callable[[Plan], str],
        reviewer: Callable[[Plan, str], bool],
        tests: Callable[[str], bool],
        repair: Callable[[Plan, str], str],
    ) -> str:
        plan.validate()
        if not self.approver.strip() or self.approver.strip().casefold() in {
            "stage09-editor",
            "stage09-reviewer",
            "stage09-repair",
        }:
            raise PermissionError("independent authority required")
        owner = getattr(reviewer, "__self__", reviewer)
        verifier = getattr(tests, "__self__", tests)
        if any(
            getattr(fn, "__self__", fn) is actor
            for fn in (editor, repair)
            for actor in (owner, verifier)
        ):
            raise PermissionError("independent reviewer transport required")
        target = contained(self.root, plan.target)
        baseline = workspace_digest(self.root)
        original = target.read_bytes()
        if hashlib.sha256(original).hexdigest() != plan.expected_sha256:
            raise PermissionError("stale preimage")
        self._transition("architect", "editor", repr(plan))
        architect_key = Ed25519PrivateKey.generate()
        editor_key = Ed25519PrivateKey.generate()
        signed_plan = SignedPlan.sign(json.dumps(asdict(plan), sort_keys=True), architect_key)
        independent = IndependentReviewer(architect_key.public_key(), editor_key.public_key())
        with role_context():
            code = editor(plan)
        for attempt in range(self.retries + 1):
            self._transition(self.state, "reviewer", code)
            with role_context():
                reviewed = reviewer(plan, code)
            provenance = SignedCode.sign(code, signed_plan, editor_key)
            reviewed = independent.verify(signed_plan, provenance) and reviewed
            if code != plan.replacement:
                reviewed = False
            tested = tests(code)
            if workspace_digest(self.root) != baseline:
                self._transition("reviewer", "failed", code)
                raise PermissionError("stale workspace review")
            if reviewed is True and tested is True:
                self._transition("reviewer", "apply", baseline + code)
                if (
                    workspace_digest(self.root) != baseline
                    or contained(self.root, plan.target) != target
                    or target.read_bytes() != original
                ):
                    raise PermissionError("preimage changed")
                DurableFiles().replace(target, code.encode())
                self._transition("apply", "complete", code)
                return code
            self._transition("reviewer", "failed" if attempt == self.retries else "repair", code)
            if self.state == "failed":
                raise PermissionError("repair budget exhausted")
            with role_context():
                code = repair(plan, code)
        raise AssertionError("unreachable")
