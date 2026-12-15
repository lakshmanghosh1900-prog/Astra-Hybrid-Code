"""W9.3 multi-agent synthesis, code generation, and governance tests."""

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from astra_coder.architecture import BlueprintReview
from astra_coder.audit_ledger import AuditLedger
from astra_coder.auth import AuthenticationError
from astra_coder.feasibility import ReviewOutput
from astra_coder.policy import Actor, PolicyEngine, Role
from astra_coder.scheduler import TaskGraphReview, synthesize_task_graph
from astra_coder.synthesis import (
    CodeBundle,
    CodeReview,
    GeneratedFile,
    SynthesisPlan,
    SynthesisReview,
    SynthesisTool,
    TaskCodeSubmission,
    code_approval_binding,
    generate_code_bundle,
    require_approved_code,
    require_approved_synthesis,
    synthesis_approval_binding,
    synthesize_synthesis_plan,
    verify_synthesis_plan_chain,
)
from test_architecture import approved, intake, principal
from test_scheduler import blueprint_review_for, sprint_plan

PLANNER = "planner-1"
CODER = "coder-1"


def chain() -> tuple[BlueprintReview, ReviewOutput, TaskGraphReview]:
    source = intake()
    blueprint = blueprint_review_for(source)
    feasibility = approved(source)
    graph = synthesize_task_graph(blueprint, feasibility, sprint_plan())
    review = TaskGraphReview(
        status="approved",
        digest=graph.digest(),
        prd_digest=graph.prd_digest,
        feasibility_digest=graph.feasibility_digest,
        blueprint_digest=graph.blueprint_digest,
        blueprint_binding=graph.blueprint_binding,
        upstream_binding=graph.upstream_binding,
        graph=graph,
    )
    return blueprint, feasibility, review


def plan_for(planner_id: str = PLANNER, coder_id: str = CODER) -> SynthesisPlan:
    blueprint, feasibility, graph_review = chain()
    return synthesize_synthesis_plan(
        graph_review,
        blueprint,
        feasibility,
        planner_id=planner_id,
        coder_id=coder_id,
    )


def approved_synthesis() -> SynthesisReview:
    plan = plan_for()
    digest = plan.digest()
    return SynthesisReview(
        status="approved",
        digest=digest,
        prd_digest=plan.prd_digest,
        feasibility_digest=plan.feasibility_digest,
        blueprint_digest=plan.blueprint_digest,
        blueprint_binding=plan.blueprint_binding,
        graph_digest=plan.graph_digest,
        graph_upstream_binding=plan.graph_upstream_binding,
        upstream_binding=plan.upstream_binding,
        binding_digest=synthesis_approval_binding(plan.upstream_binding, digest),
        plan=plan,
    )


def submission_for(task_id: str, path: str, content: str) -> TaskCodeSubmission:
    return TaskCodeSubmission(
        task_id=task_id,
        author_id=CODER,
        files=(GeneratedFile(path=path, content=content),),
        estimated_tokens=100,
        estimated_cost_cents=1,
        estimated_time_seconds=1,
    )


def submissions() -> tuple[TaskCodeSubmission, ...]:
    return (
        submission_for("task-api", "src/export/service.py", "def export(): return 1"),
        submission_for("task-ui", "src/ui/index.ts", "export const ui = 1;"),
        submission_for("task-contract", "tests/contracts/export.json", '{"ok": true}'),
        submission_for("task-runbook", "docs/runbook/export.md", "# export runbook"),
    )


@pytest.fixture
def tool(tmp_path: Path) -> Iterator[SynthesisTool]:
    ledger = AuditLedger(tmp_path / "synthesis.db", Ed25519PrivateKey.generate(), "auditor")
    try:
        yield SynthesisTool(PolicyEngine(), ledger, owner="owner")
    finally:
        ledger.close()


def test_synthesis_plan_wave_order_and_hash_chain() -> None:
    blueprint, feasibility, graph_review = chain()
    plan = synthesize_synthesis_plan(
        graph_review,
        blueprint,
        feasibility,
        planner_id=PLANNER,
        coder_id=CODER,
    )
    assert plan.execution_order == graph_review.graph.execution_order
    assert tuple(assignment.task_id for assignment in plan.assignments) == plan.execution_order
    assert [assignment.wave for assignment in plan.assignments] == [
        task.wave for task in plan.graph.tasks
    ]
    assert all(
        len({assignment.planner_id, assignment.coder_id, assignment.reviewer_id}) == 3
        for assignment in plan.assignments
    )
    assert all(assignment.reviewer_id == "owner" for assignment in plan.assignments)
    assert plan.upstream_binding == synthesis_upstream_binding_for(plan)
    assert SynthesisPlan.model_validate_json(plan.canonical()) == plan

    digest = plan.digest()
    review = SynthesisReview(
        status="approved",
        digest=digest,
        prd_digest=plan.prd_digest,
        feasibility_digest=plan.feasibility_digest,
        blueprint_digest=plan.blueprint_digest,
        blueprint_binding=plan.blueprint_binding,
        graph_digest=plan.graph_digest,
        graph_upstream_binding=plan.graph_upstream_binding,
        upstream_binding=plan.upstream_binding,
        binding_digest=synthesis_approval_binding(plan.upstream_binding, digest),
        plan=plan,
    )
    assert SynthesisReview.model_validate_json(review.canonical()) == review
    assert require_approved_synthesis(review) == review
    verified, assessment, verified_blueprint = verify_synthesis_plan_chain(
        review.plan, blueprint, feasibility
    )
    assert verified.digest() == digest
    assert assessment.prd.digest() == plan.prd_digest
    assert verified_blueprint.blueprint_digest == plan.blueprint_digest


def synthesis_upstream_binding_for(plan: SynthesisPlan) -> str:
    from astra_coder.synthesis import synthesis_upstream_binding

    return synthesis_upstream_binding(
        plan.prd_digest,
        plan.feasibility_digest,
        plan.blueprint_digest,
        plan.blueprint_binding,
        plan.graph_digest,
        plan.graph_upstream_binding,
    )


def test_upstream_digest_tamper_and_role_separation_fail_closed() -> None:
    blueprint, feasibility, graph_review = chain()
    plan = plan_for()

    forged_payload = {**plan.model_dump(by_alias=True), "prd_digest": "0" * 64}
    with pytest.raises(ValidationError, match="upstream digest mismatch"):
        SynthesisPlan.model_validate(forged_payload)

    tampered_blueprint = blueprint.model_copy(update={"binding_digest": "0" * 64})
    with pytest.raises(ValueError, match="blueprint_rejected"):
        synthesize_synthesis_plan(
            graph_review,
            tampered_blueprint,
            feasibility,
            planner_id=PLANNER,
            coder_id=CODER,
        )

    draft_feasibility = feasibility.model_copy(update={"status": "draft"})
    with pytest.raises(ValueError, match="feasibility_rejected"):
        synthesize_synthesis_plan(
            graph_review,
            blueprint,
            draft_feasibility,
            planner_id=PLANNER,
            coder_id=CODER,
        )

    with pytest.raises(ValueError, match="agent roles must be distinct and independent"):
        synthesize_synthesis_plan(
            graph_review,
            blueprint,
            feasibility,
            planner_id="owner",
            coder_id=CODER,
        )

    with pytest.raises(ValueError, match="agent roles must be distinct and independent"):
        synthesize_synthesis_plan(
            graph_review,
            blueprint,
            feasibility,
            planner_id=PLANNER,
            coder_id=PLANNER,
        )


def test_wave_order_scope_and_quota_fail_closed() -> None:
    approved_review = approved_synthesis()
    original = submissions()

    reordered = (original[2], original[0], original[1], original[3])
    with pytest.raises(ValueError, match="wave ordering violation"):
        generate_code_bundle(approved_review, reordered)

    missing_dependency = (original[1], original[2], original[3])
    with pytest.raises(ValueError, match="unmet task dependency"):
        generate_code_bundle(approved_review, missing_dependency)

    escaped = (
        TaskCodeSubmission(
            task_id="task-api",
            author_id=CODER,
            files=(GeneratedFile(path="docs/other/escape.py", content="x"),),
            estimated_tokens=100,
            estimated_cost_cents=1,
            estimated_time_seconds=1,
        ),
        *original[1:],
    )
    with pytest.raises(ValueError, match="file scope escape"):
        generate_code_bundle(approved_review, escaped)

    token_overflow = (
        original[0].model_copy(update={"estimated_tokens": 1001}),
        *original[1:],
    )
    with pytest.raises(ValueError, match="task token quota exceeded"):
        generate_code_bundle(approved_review, token_overflow)

    cost_overflow = (
        original[0].model_copy(update={"estimated_cost_cents": 31}),
        *original[1:],
    )
    with pytest.raises(ValueError, match="task cost quota exceeded"):
        generate_code_bundle(approved_review, cost_overflow)

    time_overflow = (
        original[0].model_copy(update={"estimated_time_seconds": 11}),
        *original[1:],
    )
    with pytest.raises(ValueError, match="task time quota exceeded"):
        generate_code_bundle(approved_review, time_overflow)


def test_code_bundle_hash_bound_and_code_review() -> None:
    approved_review = approved_synthesis()
    bundle = generate_code_bundle(approved_review, submissions())
    assert bundle.execution_order == approved_review.plan.execution_order
    assert bundle.total_tokens <= approved_review.plan.graph.total_tokens
    assert bundle.total_cost_cents <= approved_review.plan.graph.total_cost_cents
    assert bundle.total_time_seconds <= approved_review.plan.graph.total_time_seconds
    assert CodeBundle.model_validate_json(bundle.canonical()) == bundle

    forged_payload = {**bundle.model_dump(by_alias=True), "upstream_binding": "0" * 64}
    with pytest.raises(ValidationError, match="synthesis upstream mismatch"):
        CodeBundle.model_validate(forged_payload)

    digest = bundle.digest()
    review = CodeReview(
        status="approved",
        digest=digest,
        synthesis_digest=bundle.synthesis_digest,
        upstream_binding=bundle.upstream_binding,
        binding_digest=code_approval_binding(
            bundle.synthesis_digest, digest, bundle.upstream_binding
        ),
        bundle=bundle.model_dump(by_alias=True),
    )
    assert CodeReview.model_validate_json(review.canonical()) == review
    assert require_approved_code(review) == review

    draft = review.model_copy(update={"status": "draft"})
    with pytest.raises(ValueError, match="approved code review required"):
        require_approved_code(draft)

    with pytest.raises(ValidationError, match="code approval binding mismatch"):
        CodeReview.model_validate({**review.model_dump(by_alias=True), "binding_digest": "0" * 64})
    tampered = CodeReview.model_construct(
        status=review.status,
        bundle_digest=review.bundle_digest,
        synthesis_digest=review.synthesis_digest,
        upstream_binding=review.upstream_binding,
        binding_digest="0" * 64,
        bundle=review.bundle,
    )
    with pytest.raises(ValueError, match="code approval binding mismatch"):
        require_approved_code(tampered)


def test_synthesis_tool_rbac_non_self_approval_and_ledger(tool: SynthesisTool) -> None:
    blueprint, feasibility, graph_review = chain()
    with pytest.raises(AuthenticationError):
        tool.plan(
            Actor(actor_id="ghost", role=Role.ADMIN),
            graph_review,
            blueprint,
            feasibility,
            coder_id=CODER,
        )

    viewer = tool.plan(
        principal(Role.VIEWER, "viewer-1"),
        graph_review,
        blueprint,
        feasibility,
        coder_id=CODER,
    )
    assert not viewer.ok and viewer.error == "denied"

    draft_result = tool.plan(
        principal(Role.DEVELOPER, PLANNER),
        graph_review,
        blueprint,
        feasibility,
        coder_id=CODER,
    )
    assert draft_result.ok
    draft = SynthesisReview.model_validate_json(draft_result.output)
    assert draft.status == "draft"
    assert draft.plan.decision_owner == "owner"

    wrong_approver = tool.approve_plan(
        principal(Role.REVIEWER, "reviewer-2"),
        draft,
        blueprint,
        feasibility,
        plan_digest=draft.synthesis_digest,
    )
    assert not wrong_approver.ok and wrong_approver.error == "owner_mismatch"

    stale_plan = tool.approve_plan(
        principal(Role.REVIEWER),
        draft,
        blueprint,
        feasibility,
        plan_digest="0" * 64,
    )
    assert not stale_plan.ok and stale_plan.error == "stale"

    approved_plan = tool.approve_plan(
        principal(Role.REVIEWER),
        draft,
        blueprint,
        feasibility,
        plan_digest=draft.synthesis_digest,
    )
    assert approved_plan.ok
    approved_review = SynthesisReview.model_validate_json(approved_plan.output)
    assert approved_review.status == "approved"
    assert approved_review.synthesis_digest == draft.synthesis_digest

    owner_coder = tool.generate_code(
        principal(Role.ADMIN),
        approved_review,
        blueprint,
        feasibility,
        submissions(),
    )
    assert not owner_coder.ok and owner_coder.error == "role_conflict"

    planner_coder = tool.generate_code(
        principal(Role.DEVELOPER, PLANNER),
        approved_review,
        blueprint,
        feasibility,
        submissions(),
    )
    assert not planner_coder.ok and planner_coder.error == "role_mismatch"

    draft_code_result = tool.generate_code(
        principal(Role.DEVELOPER, CODER),
        approved_review,
        blueprint,
        feasibility,
        submissions(),
    )
    assert draft_code_result.ok
    draft_code = CodeReview.model_validate_json(draft_code_result.output)
    assert draft_code.status == "draft"
    assert draft_code.bundle.synthesis_digest == approved_review.synthesis_digest

    wrong_code_approver = tool.approve_code(
        principal(Role.REVIEWER, "reviewer-2"),
        draft_code,
        blueprint,
        feasibility,
        bundle_digest=draft_code.bundle_digest,
    )
    assert not wrong_code_approver.ok and wrong_code_approver.error == "owner_mismatch"

    stale_code = tool.approve_code(
        principal(Role.REVIEWER),
        draft_code,
        blueprint,
        feasibility,
        bundle_digest="0" * 64,
    )
    assert not stale_code.ok and stale_code.error == "stale"

    approved_code = tool.approve_code(
        principal(Role.REVIEWER),
        draft_code,
        blueprint,
        feasibility,
        bundle_digest=draft_code.bundle_digest,
    )
    assert approved_code.ok
    final_review = CodeReview.model_validate_json(approved_code.output)
    assert final_review.status == "approved"
    assert final_review.bundle_digest == draft_code.bundle_digest

    tool.ledger.verify()
    records = tool.ledger.safe_records()
    serialized = str(records)
    assert {record["event_type"] for record in records} == {"W9_SYNTHESIS"}
    assert intake().intent not in serialized
    assert "def export" not in serialized
    assert "export const ui" not in serialized
    assert approved_review.synthesis_digest in serialized
    assert final_review.bundle_digest in serialized
    assert all("content" not in record["payload"] for record in records)


def test_kill_switch_and_ledger_failure_fail_closed(tool: SynthesisTool) -> None:
    blueprint, feasibility, graph_review = chain()
    tool.policy.set_kill_switch(principal(Role.ADMIN), True)
    denied = tool.plan(
        principal(Role.DEVELOPER, PLANNER),
        graph_review,
        blueprint,
        feasibility,
        coder_id=CODER,
    )
    assert not denied.ok and denied.error == "denied"

    tool.ledger.close()
    with pytest.raises(sqlite3.ProgrammingError):
        tool.plan(
            principal(Role.DEVELOPER, PLANNER),
            graph_review,
            blueprint,
            feasibility,
            coder_id=CODER,
        )


def test_unapproved_and_tampered_task_graph_rejected(tool: SynthesisTool) -> None:
    blueprint, feasibility, graph_review = chain()

    draft_graph = graph_review.model_copy(update={"status": "draft"})
    with pytest.raises(ValueError, match="graph_rejected"):
        synthesize_synthesis_plan(
            draft_graph,
            blueprint,
            feasibility,
            planner_id=PLANNER,
            coder_id=CODER,
        )

    forged_digest = graph_review.model_copy(update={"graph_digest": "0" * 64})
    with pytest.raises(ValueError, match="graph_rejected"):
        synthesize_synthesis_plan(
            forged_digest,
            blueprint,
            feasibility,
            planner_id=PLANNER,
            coder_id=CODER,
        )

    forged_upstream = graph_review.model_copy(update={"upstream_binding": "0" * 64})
    with pytest.raises(ValueError, match="graph_rejected"):
        synthesize_synthesis_plan(
            forged_upstream,
            blueprint,
            feasibility,
            planner_id=PLANNER,
            coder_id=CODER,
        )

    tool_result = tool.plan(
        principal(Role.DEVELOPER, PLANNER),
        forged_digest,
        blueprint,
        feasibility,
        coder_id=CODER,
    )
    assert not tool_result.ok and tool_result.error == "graph_rejected"


def test_kill_switch_blocks_approval_and_code_paths(tool: SynthesisTool) -> None:
    blueprint, feasibility, graph_review = chain()
    admin = principal(Role.ADMIN)
    draft = SynthesisReview.model_validate_json(
        tool.plan(
            principal(Role.DEVELOPER, PLANNER),
            graph_review,
            blueprint,
            feasibility,
            coder_id=CODER,
        ).output
    )

    tool.policy.set_kill_switch(admin, True)
    denied_plan = tool.approve_plan(
        principal(Role.REVIEWER),
        draft,
        blueprint,
        feasibility,
        plan_digest=draft.synthesis_digest,
    )
    assert not denied_plan.ok and denied_plan.error == "denied"

    tool.policy.set_kill_switch(admin, False)
    approved_plan = tool.approve_plan(
        principal(Role.REVIEWER),
        draft,
        blueprint,
        feasibility,
        plan_digest=draft.synthesis_digest,
    )
    assert approved_plan.ok
    approved_review = SynthesisReview.model_validate_json(approved_plan.output)

    tool.policy.set_kill_switch(admin, True)
    denied_code = tool.generate_code(
        principal(Role.DEVELOPER, CODER),
        approved_review,
        blueprint,
        feasibility,
        submissions(),
    )
    assert not denied_code.ok and denied_code.error == "denied"

    tool.policy.set_kill_switch(admin, False)
    draft_code = CodeReview.model_validate_json(
        tool.generate_code(
            principal(Role.DEVELOPER, CODER),
            approved_review,
            blueprint,
            feasibility,
            submissions(),
        ).output
    )

    tool.policy.set_kill_switch(admin, True)
    denied_code_approval = tool.approve_code(
        principal(Role.REVIEWER),
        draft_code,
        blueprint,
        feasibility,
        bundle_digest=draft_code.bundle_digest,
    )
    assert not denied_code_approval.ok and denied_code_approval.error == "denied"

    tool.policy.set_kill_switch(admin, False)
    approved_code = tool.approve_code(
        principal(Role.REVIEWER),
        draft_code,
        blueprint,
        feasibility,
        bundle_digest=draft_code.bundle_digest,
    )
    assert approved_code.ok


def test_submission_author_unknown_and_duplicate_fail_closed() -> None:
    approved_review = approved_synthesis()
    original = submissions()

    wrong_author = (original[0].model_copy(update={"author_id": "intruder"}), *original[1:])
    with pytest.raises(ValueError, match="code submission author mismatch"):
        generate_code_bundle(approved_review, wrong_author)

    ghost = (submission_for("task-ghost", "src/x/y.py", "x"), *original[1:])
    with pytest.raises(ValueError, match="unknown synthesis task"):
        generate_code_bundle(approved_review, ghost)

    with pytest.raises(ValidationError, match="duplicate artifact path"):
        TaskCodeSubmission(
            task_id="task-api",
            author_id=CODER,
            files=(
                GeneratedFile(path="src/export/service.py", content="one"),
                GeneratedFile(path="src/export/service.py", content="two"),
            ),
            estimated_tokens=100,
            estimated_cost_cents=1,
            estimated_time_seconds=1,
        )


def test_owner_mismatch_and_draft_synthesis_fail_closed(
    tool: SynthesisTool,
) -> None:
    blueprint, feasibility, graph_review = chain()
    other_owner = SynthesisTool(tool.policy, tool.ledger, owner="someone-else")
    mismatch = other_owner.plan(
        principal(Role.DEVELOPER, PLANNER),
        graph_review,
        blueprint,
        feasibility,
        coder_id=CODER,
    )
    assert not mismatch.ok and mismatch.error == "owner_mismatch"

    draft = SynthesisReview.model_validate_json(
        tool.plan(
            principal(Role.DEVELOPER, PLANNER),
            graph_review,
            blueprint,
            feasibility,
            coder_id=CODER,
        ).output
    )
    unapproved = tool.generate_code(
        principal(Role.DEVELOPER, CODER),
        draft,
        blueprint,
        feasibility,
        submissions(),
    )
    assert not unapproved.ok and unapproved.error == "synthesis_rejected"


def test_tampered_synthesis_review_rejected(tool: SynthesisTool) -> None:
    blueprint, feasibility, graph_review = chain()
    draft_result = tool.plan(
        principal(Role.DEVELOPER, PLANNER),
        graph_review,
        blueprint,
        feasibility,
        coder_id=CODER,
    )
    draft = SynthesisReview.model_validate_json(draft_result.output)
    tampered = SynthesisReview.model_construct(
        status=draft.status,
        synthesis_digest=draft.synthesis_digest,
        prd_digest=draft.prd_digest,
        feasibility_digest=draft.feasibility_digest,
        blueprint_digest=draft.blueprint_digest,
        blueprint_binding=draft.blueprint_binding,
        graph_digest=draft.graph_digest,
        graph_upstream_binding=draft.graph_upstream_binding,
        upstream_binding="0" * 64,
        binding_digest=draft.binding_digest,
        plan=draft.plan,
    )
    rejected = tool.approve_plan(
        principal(Role.REVIEWER),
        tampered,
        blueprint,
        feasibility,
        plan_digest=tampered.synthesis_digest,
    )
    assert not rejected.ok and rejected.error == "synthesis_rejected"
