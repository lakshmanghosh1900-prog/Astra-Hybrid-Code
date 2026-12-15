"""W9.3 typed execution/sandbox bridge compilation tests."""

from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from astra_coder.audit_ledger import AuditLedger
from astra_coder.auth import AuthenticationError
from astra_coder.policy import Actor, PolicyEngine, Role
from astra_coder.sandbox import DockerSandbox, SandboxRequest
from astra_coder.sandbox_bridge import SandboxBridgePlan, SandboxBridgeTool, compile_sandbox_bridge
from astra_coder.sandbox_tools import SandboxToolCall
from astra_coder.synthesis import CodeReview, code_approval_binding, generate_code_bundle
from test_architecture import intake, principal
from test_w9_synthesis import approved_synthesis, chain, submissions


def code_review_for() -> CodeReview:
    bundle = generate_code_bundle(approved_synthesis(), submissions())
    digest = bundle.digest()
    return CodeReview(
        status="approved",
        digest=digest,
        synthesis_digest=bundle.synthesis_digest,
        upstream_binding=bundle.upstream_binding,
        binding_digest=code_approval_binding(
            bundle.synthesis_digest, digest, bundle.upstream_binding
        ),
        bundle=bundle.model_dump(by_alias=True),
    )


def as_tuples(value: object) -> object:
    if isinstance(value, dict):
        return {key: as_tuples(item) for key, item in value.items()}
    if isinstance(value, list):
        return tuple(as_tuples(item) for item in value)
    return value


@pytest.fixture
def tool(tmp_path: Path) -> Iterator[SandboxBridgeTool]:
    ledger = AuditLedger(tmp_path / "bridge.db", Ed25519PrivateKey.generate(), "auditor")
    try:
        yield SandboxBridgeTool(PolicyEngine(), ledger, owner="owner")
    finally:
        ledger.close()


def test_bridge_compiles_typed_sandbox_plan_and_request(tmp_path: Path) -> None:
    blueprint, feasibility, _graph_review = chain()
    code_review = code_review_for()
    bundle = code_review.bundle
    bridge = compile_sandbox_bridge(code_review, blueprint, feasibility)
    assert bridge.execution_authorized is False
    assert bridge.execution_order == bundle.execution_order
    assert tuple(task.task_id for task in bridge.tasks) == bundle.execution_order
    assert all(task.worktree.worktree_name == task.task_id for task in bridge.tasks)
    assert SandboxBridgePlan.model_validate_json(bridge.canonical()) == bridge

    task = bridge.tasks[0]
    calls = bridge.tool_calls(task.task_id)
    assert [call.tool for call in calls] == ["write_patch"] * len(task.writes) + ["run_tests"]
    assert all(isinstance(call, SandboxToolCall) for call in calls)
    assert calls[-1].arguments["argv"] == ["pytest", "-q", "tests/test_export_api.py"]

    request = bridge.sandbox_request(tmp_path, task.task_id, 0)
    assert isinstance(request, SandboxRequest)
    assert request.argv == ["python", "-I", "-m", "astra_coder.sandbox_tools"]
    parsed = SandboxToolCall.model_validate_json(str(request.stdin))
    assert parsed.tool == "write_patch"
    command = DockerSandbox(detect_docker=False).command(request)
    assert "--network=none" in command
    assert "--read-only" in command
    assert "--cap-drop=ALL" in command
    assert "--security-opt=no-new-privileges:true" in command


def test_bridge_rejects_scope_escape_tamper_and_execution_authorization() -> None:
    blueprint, feasibility, _graph_review = chain()
    bridge = compile_sandbox_bridge(code_review_for(), blueprint, feasibility)
    payload = bridge.model_dump(by_alias=True)

    escaped = {**payload, "tasks": [dict(item) for item in payload["tasks"]]}
    escaped["tasks"][0]["writes"][0]["path"] = "docs/other/escape.py"
    escaped["code_review"]["bundle"]["tasks"][0]["files"][0]["path"] = "docs/other/escape.py"
    with pytest.raises(ValidationError, match="file scope escape"):
        SandboxBridgePlan.model_validate(as_tuples(escaped))

    payload = bridge.model_dump(by_alias=True)
    authorized = {**payload, "execution_authorized": True}
    with pytest.raises(ValidationError):
        SandboxBridgePlan.model_validate(as_tuples(authorized))

    payload = bridge.model_dump(by_alias=True)
    forged_upstream = {**payload, "upstream_binding": "0" * 64}
    with pytest.raises(ValidationError, match="bridge upstream binding mismatch"):
        SandboxBridgePlan.model_validate(as_tuples(forged_upstream))

    payload = bridge.model_dump(by_alias=True)
    reordered = {
        **payload,
        "tasks": [payload["tasks"][1], payload["tasks"][0], *payload["tasks"][2:]],
    }
    with pytest.raises(ValidationError, match="bridge task order mismatch"):
        SandboxBridgePlan.model_validate(as_tuples(reordered))


def test_bridge_rejects_forged_verification_and_unknown_calls() -> None:
    blueprint, feasibility, _graph_review = chain()
    bridge = compile_sandbox_bridge(code_review_for(), blueprint, feasibility)

    payload = bridge.model_dump(by_alias=True)
    forged_command = {**payload, "tasks": [dict(item) for item in payload["tasks"]]}
    forged_command["tasks"][0]["verification"] = {
        **forged_command["tasks"][0]["verification"],
        "argv": ["bash", "-c", "id"],
    }
    with pytest.raises(ValidationError, match="invalid verification command"):
        SandboxBridgePlan.model_validate(as_tuples(forged_command))

    payload = bridge.model_dump(by_alias=True)
    over_quota = {**payload, "tasks": [dict(item) for item in payload["tasks"]]}
    over_quota["tasks"][0]["verification"] = {
        **over_quota["tasks"][0]["verification"],
        "timeout_seconds": 100.0,
    }
    with pytest.raises(ValidationError, match="verification timeout exceeds task quota"):
        SandboxBridgePlan.model_validate(as_tuples(over_quota))

    with pytest.raises(ValueError, match="unknown bridge task"):
        bridge.tool_calls("task-ghost")
    with pytest.raises(ValueError, match="bridge call index out of range"):
        bridge.sandbox_request(Path("."), "task-api", 999)
    with pytest.raises(ValueError, match="bridge call index out of range"):
        bridge.sandbox_request(Path("."), "task-api", -1)


def test_sandbox_bridge_tool_rbac_and_audit(tool: SandboxBridgeTool) -> None:
    blueprint, feasibility, _graph_review = chain()
    code_review = code_review_for()
    digest = code_review.bundle_digest
    with pytest.raises(AuthenticationError):
        tool.compile(
            Actor(actor_id="ghost", role=Role.ADMIN),
            code_review,
            blueprint,
            feasibility,
        )

    viewer = tool.compile(principal(Role.VIEWER, "viewer-1"), code_review, blueprint, feasibility)
    assert not viewer.ok and viewer.error == "denied"

    with patch.object(DockerSandbox, "run", side_effect=AssertionError("execution attempted")):
        compiled = tool.compile(
            principal(Role.DEVELOPER, "coder-1"), code_review, blueprint, feasibility
        )
    assert compiled.ok
    compiled_plan = SandboxBridgePlan.model_validate_json(compiled.output)
    assert compiled_plan.execution_authorized is False

    tool.policy.set_kill_switch(principal(Role.ADMIN), True)
    killed = tool.compile(principal(Role.DEVELOPER, "coder-1"), code_review, blueprint, feasibility)
    assert not killed.ok and killed.error == "denied"

    tool.ledger.verify()
    records = tool.ledger.safe_records()
    serialized = str(records)
    assert {record["event_type"] for record in records} == {"W9_BRIDGE"}
    assert intake().intent not in serialized
    assert "def export" not in serialized
    assert digest in serialized
    assert all("content" not in record["payload"] for record in records)
