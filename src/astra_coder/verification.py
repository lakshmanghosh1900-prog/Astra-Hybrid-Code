"""Independent verification gates and machine-readable evidence."""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from .process_bounds import run_bounded


class GateName(StrEnum):
    TESTS = "tests"
    LINT = "lint"
    TYPECHECK = "typecheck"
    SEMGREP = "semgrep"
    GITLEAKS = "gitleaks"


class GateStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    UNAVAILABLE = "unavailable"
    TIMED_OUT = "timed_out"


class GateSpec(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: GateName
    argv: tuple[str, ...] = Field(min_length=1)
    timeout_seconds: float = Field(default=600.0, gt=0, le=3_600)


class ProcessResult(BaseModel):
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    unavailable: bool = False
    timed_out: bool = False


class GateResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: GateName
    status: GateStatus
    argv: tuple[str, ...]
    exit_code: int | None
    stdout: str
    stderr: str
    duration_seconds: float = Field(ge=0)
    findings: tuple[str, ...] = ()
    evidence_hash: str


class VerificationSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    workspace: str
    gates: tuple[GateResult, ...]
    evidence_hash: str
    required_gates: tuple[GateName, ...] = tuple(GateName)

    @property
    def passed(self) -> bool:
        required = set(self.required_gates)
        return (
            bool(required)
            and len(self.gates) == len(required) == len(self.required_gates)
            and {gate.name for gate in self.gates} == required
            and all(
                g.status is GateStatus.PASSED
                and g.exit_code == 0
                and bool(g.argv)
                and g.evidence_hash
                == VerificationEngine._hash(
                    g.model_dump(
                        mode="json", exclude={"duration_seconds", "findings", "evidence_hash"}
                    )
                )
                for g in self.gates
            )
            and self.evidence_hash
            == VerificationEngine._hash([g.evidence_hash for g in self.gates])
        )

    @property
    def failed_or_unavailable(self) -> tuple[GateResult, ...]:
        return tuple(gate for gate in self.gates if gate.status is not GateStatus.PASSED)


class VerificationRunner(Protocol):
    def run(self, argv: Sequence[str], cwd: Path, timeout_seconds: float) -> ProcessResult: ...


class UnavailableRunner:
    """Default runner; verification never silently executes on the host."""

    def run(self, argv: Sequence[str], cwd: Path, timeout_seconds: float) -> ProcessResult:
        del argv, cwd, timeout_seconds
        return ProcessResult(unavailable=True, stderr="sandbox verification runner unavailable")


class SubprocessVerificationRunner:
    """Explicit local runner for CI/development; production should inject a sandbox runner."""

    def run(self, argv: Sequence[str], cwd: Path, timeout_seconds: float) -> ProcessResult:
        try:
            completed = run_bounded(argv, timeout_seconds, cwd=cwd)
        except (OSError, ValueError):
            return ProcessResult(unavailable=True, stderr="verification command could not start")
        if completed.timed_out or completed.truncated:
            return ProcessResult(
                exit_code=completed.returncode,
                timed_out=completed.timed_out,
                unavailable=completed.truncated and not completed.timed_out,
                stderr="verification timed out" if completed.timed_out else "output limit exceeded",
            )
        return ProcessResult(
            exit_code=completed.returncode, stdout=completed.stdout, stderr=completed.stderr
        )


def default_gates() -> tuple[GateSpec, ...]:
    return (
        GateSpec(name=GateName.TESTS, argv=("python", "-m", "pytest")),
        GateSpec(name=GateName.LINT, argv=("ruff", "check", "src", "tests")),
        GateSpec(name=GateName.TYPECHECK, argv=("mypy", "src")),
        GateSpec(name=GateName.SEMGREP, argv=("semgrep", "--config", "semgrep.yml", "--error")),
        GateSpec(
            name=GateName.GITLEAKS,
            argv=("gitleaks-scan", "detect", "--no-banner", "--redact"),
        ),
    )


class VerificationIncomplete(RuntimeError):
    """Raised when callers try to claim success without passing all gates."""


class VerificationEngine:
    def __init__(
        self, runner: VerificationRunner | None = None, gates: tuple[GateSpec, ...] | None = None
    ) -> None:
        self.runner = runner or UnavailableRunner()
        self.gates = default_gates() if gates is None else gates
        if not self.gates:
            raise ValueError("empty verification profile")

    def run(self, workspace: str | Path) -> VerificationSummary:
        root = Path(workspace).resolve()
        if not root.is_dir():
            raise ValueError("verification workspace must be a directory")
        results: list[GateResult] = []
        for spec in self.gates:
            started = time.monotonic()
            process = self.runner.run(spec.argv, root, spec.timeout_seconds)
            duration = max(0.0, time.monotonic() - started)
            status = self._status(process)
            if len(process.stdout) > 100_000 or len(process.stderr) > 100_000:
                status = GateStatus.FAILED
            if (
                spec.name is GateName.TESTS
                and status is GateStatus.PASSED
                and re.search(
                    r"\b[1-9]\d*\s+(?:skipped|deselected|xfailed)\b|no tests ran",
                    process.stdout + "\n" + process.stderr,
                    re.I,
                )
            ):
                status = GateStatus.FAILED
            findings = self._findings(process)
            evidence_hash = self._hash(
                {
                    "name": spec.name,
                    "argv": spec.argv,
                    "status": status,
                    "exit_code": process.exit_code,
                    "stdout": process.stdout[:100_000],
                    "stderr": process.stderr[:100_000],
                }
            )
            results.append(
                GateResult(
                    name=spec.name,
                    status=status,
                    argv=spec.argv,
                    exit_code=process.exit_code,
                    stdout=process.stdout[:100_000],
                    stderr=process.stderr[:100_000],
                    duration_seconds=duration,
                    findings=findings,
                    evidence_hash=evidence_hash,
                )
            )
        overall = self._hash([result.evidence_hash for result in results])
        summary = VerificationSummary(
            workspace=str(root),
            gates=tuple(results),
            evidence_hash=overall,
            required_gates=tuple(spec.name for spec in self.gates),
        )
        from .rea.receipt import append_audit_event

        append_audit_event(
            root / ".astra-verification-audit.json",
            event_id=uuid.uuid4().hex,
            event_type="VERIFICATION_SUCCESS" if summary.passed else "VERIFICATION_FAILED",
            actor_type="SYSTEM_VERIFIER",
            actor_identity="verification-engine",
            authorization_id=None,
            decision="APPROVED" if summary.passed else "REJECTED",
            evidence_reference=summary.model_dump_json(),
        )
        return summary

    def require_success(self, summary: VerificationSummary) -> None:
        if len(summary.gates) != len(summary.required_gates):
            raise VerificationIncomplete("incomplete gate results")
        if tuple((g.name, g.argv) for g in summary.gates) != tuple(
            (s.name, s.argv) for s in self.gates
        ):
            raise VerificationIncomplete("verification profile does not match required gates")
        if not summary.passed:
            detail = ", ".join(
                f"{gate.name}={gate.status}" for gate in summary.failed_or_unavailable
            )
            raise VerificationIncomplete(
                f"verification did not pass: {detail or 'incomplete gate results'}"
            )

    @staticmethod
    def _status(process: ProcessResult) -> GateStatus:
        if process.unavailable:
            return GateStatus.UNAVAILABLE
        if process.timed_out:
            return GateStatus.TIMED_OUT
        return GateStatus.PASSED if process.exit_code == 0 else GateStatus.FAILED

    @staticmethod
    def _findings(process: ProcessResult) -> tuple[str, ...]:
        if process.exit_code in (None, 0):
            return ()
        lines = (process.stdout + "\n" + process.stderr).splitlines()
        return tuple(line.strip()[:500] for line in lines if line.strip())[:50]

    @staticmethod
    def _hash(value: object) -> str:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()
