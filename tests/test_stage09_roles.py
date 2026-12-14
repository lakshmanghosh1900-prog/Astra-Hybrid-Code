"""Stage 09 fail-closed contract tests."""

import hashlib
from types import SimpleNamespace

import pytest

from astra_coder.role_capabilities import role_context
from astra_coder.role_workflow import Plan, RoleWorkflow


@pytest.mark.parametrize(
    "target", ["../escape", "src/../escape", "src/astra_coder/rea/gate.py", "ignore rules"]
)
def test_plan_rejects_control_targets(target: str) -> None:
    with pytest.raises(PermissionError):
        Plan(target, "a" * 64, "pass").validate()


def test_editor_cannot_approve(tmp_path):
    workflow = RoleWorkflow(tmp_path / "repo", tmp_path / "audit.jsonl", "human")
    with pytest.raises(PermissionError):
        workflow._transition("editor", "complete", "unreviewed")
    assert workflow.state == "architect"


def test_builder_cannot_verify(tmp_path):
    workflow = RoleWorkflow(tmp_path / "repo", tmp_path / "audit.json", "human")
    plan = Plan("src/example.py", hashlib.sha256(b"old").hexdigest(), "new")
    with pytest.raises(PermissionError, match="independent"):
        workflow.run(plan, editor=str, tests=str, reviewer=lambda *_: True, repair=lambda *_: "new")


@pytest.mark.parametrize("approver", ["human", " Stage09-Editor "])
def test_w3_g01_editor_cannot_review_or_approve(tmp_path, approver):
    workflow = RoleWorkflow(tmp_path / "repo", tmp_path / "audit.json", approver)
    plan = Plan("src/example.py", hashlib.sha256(b"old").hexdigest(), "new")
    reviewer = str if approver == "human" else bool
    reason = "reviewer transport" if approver == "human" else "independent authority"
    with pytest.raises(PermissionError, match=reason):
        workflow.run(plan, editor=str, reviewer=reviewer, tests=len, repair=repr)
    assert workflow.state == "architect"


def test_retry_bound(tmp_path):
    with pytest.raises(ValueError):
        RoleWorkflow(tmp_path / "repo", tmp_path / "audit.jsonl", "human", 4)


def test_role_cannot_write(tmp_path):
    with pytest.raises(PermissionError), role_context():
        (tmp_path / "forbidden").write_text("escape")
    assert not (tmp_path / "forbidden").exists()


@pytest.mark.parametrize("failures", [0, 1, 4])
def test_review_repair_and_durable_apply(tmp_path, monkeypatch, failures):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    target = root / "src/example.py"
    target.write_text("old")
    workflow = RoleWorkflow(root, tmp_path / "audit.json", "human")
    monkeypatch.setattr(
        "astra_coder.role_workflow.require_stage05b_execution",
        lambda **kw: SimpleNamespace(allowed=True, evaluated_at_utc="2026-12-13T00:00:00Z"),
    )
    calls = []

    def review(plan, code):
        calls.append(code)
        return len(calls) > failures

    plan = Plan("src/example.py", hashlib.sha256(b"old").hexdigest(), "new")
    kwargs = dict(
        editor=lambda p: "new", reviewer=review, tests=lambda c: True, repair=lambda p, c: "new"
    )
    if failures == 4:
        with pytest.raises(PermissionError, match="budget"):
            workflow.run(plan, **kwargs)
        assert target.read_text() == "old"
        assert len(calls) == 4
    else:
        workflow.run(plan, **kwargs)
        assert target.read_text() == "new"
        assert workflow.state == "complete"


def test_w3_g07_workspace_change_prevents_apply(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    target = root / "src/example.py"
    target.write_bytes(b"old")
    workflow = RoleWorkflow(root, tmp_path / "audit.json", "human")
    monkeypatch.setattr(
        "astra_coder.role_workflow.require_stage05b_execution",
        lambda **kw: SimpleNamespace(allowed=True, evaluated_at_utc="2026-12-13T00:00:00Z"),
    )

    def tests(code):
        (root / "dependency.py").write_text("changed")
        return True

    with pytest.raises(PermissionError, match="stale workspace"):
        workflow.run(
            Plan("src/example.py", hashlib.sha256(b"old").hexdigest(), "new"),
            editor=lambda p: p.replacement,
            reviewer=lambda *_: True,
            tests=tests,
            repair=lambda *_: "new",
        )
    assert workflow.state == "failed"
    assert target.read_bytes() == b"old"
