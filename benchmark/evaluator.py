"""Independent checks for the trusted, locally generated Python modules."""

import sys
from pathlib import Path

from astra_coder.verification import (
    GateName,
    GateSpec,
    SubprocessVerificationRunner,
    VerificationEngine,
)


def evaluator(root: Path, cases: list[list[object]]) -> VerificationEngine:
    lines = ["from solution import solve", "", "", "def test_contract() -> None:"]
    for inputs, expected in cases:
        lines.append(f"    assert solve(*{inputs!r}) == {expected!r}")
    (root / "test_contract.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    commands = {
        GateName.TESTS: ("pytest", "-q", "test_contract.py"),
        GateName.LINT: ("ruff", "check", "--isolated", "solution.py"),
        GateName.TYPECHECK: ("mypy", "--strict", "solution.py"),
    }
    gates = tuple(
        GateSpec(name=name, argv=(sys.executable, "-m", *args), timeout_seconds=45)
        for name, args in commands.items()
    )
    return VerificationEngine(SubprocessVerificationRunner(), gates)
