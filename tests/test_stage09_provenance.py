import json
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from astra_coder.role_review import IndependentReviewer
from astra_coder.role_signing import SignedCode, SignedPlan


def test_w3_g02_builder_pass_string_is_not_verified(tmp_path, monkeypatch):
    import hashlib
    from types import SimpleNamespace

    from astra_coder.role_workflow import Plan, RoleWorkflow

    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    target = root / "src/example.py"
    target.write_bytes(b"old")
    monkeypatch.setattr(
        "astra_coder.role_workflow.require_stage05b_execution",
        lambda **kw: SimpleNamespace(allowed=True, evaluated_at_utc="2026-12-13T00:00:00Z"),
    )
    workflow = RoleWorkflow(root, tmp_path / "audit.json", "human", 0)
    plan = Plan("src/example.py", hashlib.sha256(b"old").hexdigest(), "answer = 42")
    with pytest.raises(PermissionError, match="repair budget exhausted"):
        workflow.run(
            plan,
            editor=lambda p: p.replacement,
            reviewer=lambda *_: True,
            tests=lambda _: "PASS",
            repair=lambda *_: pytest.fail("unexpected repair"),
        )
    assert workflow.state == "failed"
    assert target.read_bytes() == b"old"


def test_same_signing_key_denied():
    key = Ed25519PrivateKey.generate()
    plan = SignedPlan.sign(json.dumps({"replacement": "answer = 42"}), key)
    code = SignedCode.sign("answer = 42", plan, key)
    assert not IndependentReviewer(key.public_key(), key.public_key()).verify(plan, code)


@pytest.mark.parametrize("tamper", ["none", "plan", "code", "reference", "key"])
def test_independent_signed_review(tamper, monkeypatch):
    architect = Ed25519PrivateKey.generate()
    editor = Ed25519PrivateKey.generate()
    plan = SignedPlan.sign(json.dumps({"replacement": "answer = 42"}), architect)
    code = SignedCode.sign("answer = 42", plan, editor)
    reviewer = IndependentReviewer(architect.public_key(), editor.public_key())
    monkeypatch.setenv("PYTHONPATH", "/editor/injected")
    monkeypatch.setenv("ASTRA_EDITOR_APPROVE", "true")
    if tamper == "plan":
        plan = replace(plan, payload=json.dumps({"replacement": "answer = 0"}))
    elif tamper == "code":
        code = replace(code, code="answer = 0")
    elif tamper == "reference":
        code = replace(code, plan_signature="forged")
    elif tamper == "key":
        reviewer = IndependentReviewer(
            Ed25519PrivateKey.generate().public_key(), editor.public_key()
        )
    assert reviewer.verify(plan, code) is (tamper == "none")


def test_editor_globals_do_not_reach_reviewer(monkeypatch):
    import astra_coder.role_signing as signing

    architect = Ed25519PrivateKey.generate()
    editor = Ed25519PrivateKey.generate()
    plan = SignedPlan.sign(json.dumps({"replacement": "x = 1"}), architect)
    code = replace(SignedCode.sign("x = 1", plan, editor), code="x = 2")
    monkeypatch.setattr(signing.SignedCode, "verify", lambda *args: None)
    reviewer = IndependentReviewer(architect.public_key(), editor.public_key())
    assert not reviewer.verify(plan, code)


@pytest.mark.parametrize("success", [True, False])
def test_w3_g08_worker_cli_api_hybrid_reports(tmp_path, success):
    import sys
    from types import SimpleNamespace

    from astra_coder.agents import ReviewResult
    from astra_coder.control_plane import Stage13ControlPlane
    from astra_coder.hybrid_enterprise import ExecutionDecision
    from astra_coder.orchestrator import OrchestrationResult
    from astra_coder.runtime import Task, TaskState
    from astra_coder.verification import (
        GateName,
        GateSpec,
        SubprocessVerificationRunner,
        VerificationEngine,
    )

    gate = GateSpec(
        name=GateName.TESTS, argv=(sys.executable, "-c", f"raise SystemExit({int(not success)})")
    )
    summary = VerificationEngine(SubprocessVerificationRunner(), (gate,)).run(tmp_path)
    task = Task(
        prompt="check",
        repo_path=str(tmp_path),
        state=TaskState.SUCCEEDED if success else TaskState.FAILED,
    )
    result = OrchestrationResult(
        task=task, verification=summary, review=ReviewResult(accepted=success, reason="review")
    )
    payload = result.model_dump(mode="json")
    store = SimpleNamespace(get_execution_result=lambda _: payload)
    plane = SimpleNamespace(service=SimpleNamespace(store=store))
    hybrid = ExecutionDecision(
        "COMPLETED" if success else "CONSUMED_FAILED", postimage_sha256=summary.evidence_hash
    )
    expected = "PASS" if success else "BLOCKED"
    assert hybrid.report() == result.report()
    for model in (None, "api"):
        view = Stage13ControlPlane.task_view(plane, task, model)
        assert view.verification_status == expected
        assert view.provenance_sha256 == summary.evidence_hash
    payload["verification"]["evidence_hash"] = "bad"
    assert Stage13ControlPlane.task_view(plane, task).verification_status == "BLOCKED"


@pytest.mark.parametrize("mapped", [True, False])
def test_w3_g09_worker_to_api_and_cli(tmp_path, monkeypatch, mapped):
    from fastapi.testclient import TestClient
    from typer.testing import CliRunner

    from astra_coder import cli, worker_main
    from astra_coder.api import create_app
    from astra_coder.persistence import AuditLog
    from astra_coder.worker import TaskWorker
    from stage13_fixtures import TOKENS, build_stage13_fixture
    from test_orchestrator import orchestrator

    settings, rea_root, repo = build_stage13_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    auth = "Bearer " + next(k for k, v in TOKENS.items() if v["role"] == "admin")
    monkeypatch.setenv("ASTRA_AUTHORIZATION", auth)
    with TestClient(create_app(settings=settings), headers={"Authorization": auth}) as client:
        created = client.post(
            "/api/v1/tasks", json={"prompt": "verify requirements", "repo_path": str(repo)}
        )
        assert created.status_code == 201
        identifier = created.json()["id"]
        binding = client.get(f"/tasks/{identifier}/binding/request_execution").json()["binding"]
        assert (
            client.post(
                f"/tasks/{identifier}/execute", headers={"X-Astra-Binding": binding}
            ).status_code
            == 202
        )
        store = worker_main.build_worker_store(settings)
        host = orchestrator()
        host.verifier.mandatory_requirements = ("PRD-1",)
        if mapped:
            host.verifier.gates = (
                host.verifier.gates[0].model_copy(update={"requirement_ids": ("PRD-1",)}),
            )
        worker = TaskWorker(lambda _: host, lambda _: repo, store=store, audit=AuditLog(store))
        result = worker.run_next(lambda _: "verify requirements")
        assert result is not None
        api = client.get(f"/api/v1/tasks/{identifier}").json()
        status = CliRunner().invoke(
            cli.app, ["task", "status", identifier, "--rea-root", str(rea_root), "--json"]
        )
        assert status.exit_code == 0
        command = json.loads(status.stdout.strip().splitlines()[-1])
        expected = "PASS" if mapped else "BLOCKED"
        assert result.report().verification_status == expected
        for name, value in result.report().model_dump().items():
            assert api[name] == command[name] == value
        if not mapped:
            assert not (repo / "generated.txt").exists()
