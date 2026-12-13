import json
from pathlib import Path

import pytest
from sqlalchemy import update

from astra_coder.optimization import ProjectMemory
from astra_coder.paths import contained_path
from astra_coder.persistence import AuditLog, AuditRecord, StateStore
from astra_coder.rea.receipt import append_audit_event, verify_event_chain


def test_report_paths_validated_before_first_write(tmp_path: Path) -> None:
    from astra_coder.benchmark import BenchmarkHarness, contract_smoke_evaluator, write_report

    root = tmp_path / "reports"
    root.mkdir()
    report = BenchmarkHarness().run(contract_smoke_evaluator, "test")
    with pytest.raises(ValueError):
        write_report(report, root / "report.json", tmp_path / "escape.md", output_root=root)
    assert not (root / "report.json").exists()


def test_process_diagnostics_redact_credentials(tmp_path: Path) -> None:
    import sys

    from astra_coder.process_bounds import run_bounded

    result = run_bounded([sys.executable, "-c", "print('authorization=synthetic-value')"], 3)
    assert "synthetic-value" not in result.stdout


def test_receipt_digest_and_sequence_are_bound() -> None:
    from astra_coder.rea.receipt import (
        build_execution_receipt,
        execution_receipt_digest,
        verify_execution_receipt,
    )

    receipt = build_execution_receipt(
        receipt_id="test",
        receipt_kind="AUDIT_ONLY",
        license_reference="SPDX:MIT",
        resolution_status="RESOLVED",
        resolved_target="spdx://MIT",
        digest_status="VERIFIED",
        actual_sha256="a" * 64,
        expected_sha256="a" * 64,
        decision="ALLOW",
        authority="test",
        anchor_ref="anchor:test",
        signed=False,
        key_id=None,
    )
    digest = execution_receipt_digest(receipt)
    assert verify_execution_receipt(receipt, digest)
    assert not verify_execution_receipt(receipt, digest, previous_sequence=2)
    receipt["receipt_id"] = "tampered"
    assert not verify_execution_receipt(receipt, digest)


@pytest.mark.parametrize(
    "name", ["../outside", "nested/../memory", "/outside", "C:\\outside", "nested\\file"]
)
def test_project_memory_denies_untrusted_paths(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError):
        ProjectMemory(tmp_path, name).load()


def test_contained_memory_positive(tmp_path: Path) -> None:
    (tmp_path / "ASTRA.md").write_text("bounded", encoding="utf-8")
    assert ProjectMemory(tmp_path).load() == "bounded"
    assert contained_path(tmp_path, "ASTRA.md").parent == tmp_path


def test_junction_escape_denied(tmp_path: Path) -> None:
    import os

    outside = tmp_path / "outside"
    root = tmp_path / "root"
    outside.mkdir()
    root.mkdir()
    link = root / "alias"
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(outside), str(link))
    else:
        link.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError):
        contained_path(root, "alias/secret")


def test_database_sequence_tamper_and_redaction() -> None:
    state = StateStore("sqlite:///:memory:")
    audit = AuditLog(state)
    first = audit.append("authorization=synthetic-value", "read", "task", "allowed")
    assert "synthetic-value" not in first.actor
    assert audit.verify_chain()
    with state.sessions.begin() as session:
        session.execute(update(AuditRecord).values(sequence=7))
    assert not audit.verify_chain()


@pytest.mark.parametrize(
    "field,value", [("sequence", 2), ("event_sha256", "0" * 64), ("previous_event_hash", "0" * 64)]
)
def test_receipt_chain_rejects_tampering(tmp_path: Path, field: str, value: object) -> None:
    target = tmp_path / "audit.json"
    append_audit_event(
        target,
        event_id="event-1",
        event_type="CHECK",
        actor_type="SYSTEM_VERIFIER",
        actor_identity="test",
        authorization_id=None,
        decision="APPROVED",
        evidence_reference="authorization=synthetic-value",
    )
    events = json.loads(target.read_text(encoding="utf-8"))["events"]
    assert "synthetic-value" not in target.read_text(encoding="utf-8")
    assert verify_event_chain(events)
    events[0][field] = value
    with pytest.raises(ValueError):
        verify_event_chain(events)
