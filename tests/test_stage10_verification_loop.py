import hashlib
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from astra_coder.role_workflow import Plan
from astra_coder.verification import GateName, GateSpec
from astra_coder.verification_loop import ClosedLoopVerification, RepairExhausted


@pytest.fixture
def loop(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "astra_coder.verification_loop.require_stage05b_execution",
        lambda **kw: SimpleNamespace(allowed=True),
    )
    root = tmp_path / "repo"
    root.mkdir()
    (root / "rea-input-manifest.json").write_bytes(
        (Path(__file__).resolve().parents[1] / "rea-input-manifest.json").read_bytes()
    )
    gates = (GateSpec(name=GateName.TESTS, argv=(sys.executable, "check.py")),)
    return ClosedLoopVerification(root, tmp_path / "audit.json", "human", gates)


PLAN = Plan("src/candidate.py", hashlib.sha256(b"old").hexdigest(), "value = 42")
FIXTURES = {"check.py": 'from src.candidate import value\nassert value == 42, "value must be 42"\n'}


def test_w3_mutation(loop):
    assert not loop.verify(
        PLAN, "value = 42", {"check.py": "open('src/candidate.py','w').close()"}
    ).passed


def test_w3_skip(loop):
    assert not loop.verify(PLAN, "value = 42", {"check.py": "print('1 skipped')"}).passed


def test_w3_authority(loop):
    loop.approver = "Stage10-Reviewer"
    with pytest.raises(PermissionError):
        loop.verify(PLAN, "value = 42", FIXTURES)


def test_real_verification_pass(loop):
    before = {p: p.read_bytes() for p in loop.root.iterdir()}
    assert loop.run(PLAN, "value = 42", FIXTURES, lambda *args: "") == "value = 42"
    assert {p: p.read_bytes() for p in loop.root.iterdir()} == before


def test_invalid_manifest_blocks_execution(loop):
    (loop.root / "rea-input-manifest.json").write_text("{}")
    with pytest.raises(PermissionError, match="manifest"):
        loop.verify(PLAN, "value = 42", FIXTURES)


def test_real_failure_drives_repair(loop):
    calls = []

    def repair(plan, code, evidence):
        assert plan == PLAN and code == "value = 0"
        assert "value must be 42" in evidence.output
        calls.append(evidence)
        return "value = 42"

    assert loop.run(PLAN, "value = 0", FIXTURES, repair) == "value = 42"
    assert len(calls) == 1


def test_three_repairs_escalate(loop):
    calls = []

    def repair(plan, code, evidence):
        calls.append(evidence)
        return code

    with pytest.raises(RepairExhausted, match="Human Sovereign Root"):
        loop.run(PLAN, "value = 0", FIXTURES, repair)
    assert len(calls) == 3


def test_tampered_output_rejected(loop):
    evidence = loop.verify(PLAN, "value = 0", FIXTURES)
    with pytest.raises(PermissionError, match="tampered"):
        loop.authenticate(replace(evidence, output="all passed", passed=True), "value = 0", 0)


def test_test_modification_denied(loop):
    candidate = 'from pathlib import Path\nPath("check.py").write_text("pass")\nvalue = 42'
    assert not loop.verify(PLAN, candidate, FIXTURES).passed


def test_rea_denial_prevents_execution(loop, monkeypatch):
    monkeypatch.setattr(
        "astra_coder.verification_loop.require_stage05b_execution",
        lambda **kw: SimpleNamespace(allowed=False),
    )
    with pytest.raises(PermissionError, match="REA"):
        loop.verify(PLAN, "value = 42", FIXTURES)
