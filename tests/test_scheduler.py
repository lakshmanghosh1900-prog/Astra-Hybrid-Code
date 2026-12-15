import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from astra_coder.architecture import (
    BlueprintReview,
    blueprint_binding,
    synthesize_blueprint,
)
from astra_coder.audit_ledger import AuditLedger
from astra_coder.auth import AuthenticationError
from astra_coder.discovery import Discovery, generate_prd
from astra_coder.feasibility import ReviewOutput, assess
from astra_coder.policy import Actor, PolicyEngine, Role
from astra_coder.scheduler import (
    SprintPlan,
    TaskGraph,
    TaskGraphReview,
    TaskGraphTool,
    TaskSpec,
    synthesize_task_graph,
    task_graph_binding,
)
from test_architecture import approved, intake, principal, sample_design


def blueprint_review_for(source: Discovery) -> BlueprintReview:
    blueprint = synthesize_blueprint(approved(source), sample_design(source))
    digest = blueprint.digest()
    return BlueprintReview(
        status="approved",
        digest=digest,
        prd_digest=blueprint.prd_digest,
        feasibility_digest=blueprint.feasibility_digest,
        binding_digest=blueprint_binding(
            blueprint.prd_digest, blueprint.feasibility_digest, digest
        ),
        blueprint=blueprint,
    )


def sprint_plan() -> SprintPlan:
    requirement_ids = generate_prd(intake()).requirement_ids
    first, second = requirement_ids
    return SprintPlan(
        tasks=(
            TaskSpec(
                id="task-api",
                component="export-api",
                title="Build tenant-scoped export endpoint",
                requirement_ids=(first,),
                depends_on=(),
                file_scopes=("src/export",),
                token_quota=1000,
                cost_quota_cents=30,
                time_quota_seconds=10,
                rollback_checkpoint="Remove export endpoint migration",
                verification_gate="tests/test_export_api.py",
            ),
            TaskSpec(
                id="task-ui",
                component="web-ui",
                title="Build month selector and download action",
                requirement_ids=(second,),
                depends_on=(),
                file_scopes=("src/ui",),
                token_quota=1000,
                cost_quota_cents=30,
                time_quota_seconds=30,
                rollback_checkpoint="Revert export UI route",
                verification_gate="tests/test_web_ui.py",
            ),
            TaskSpec(
                id="task-contract",
                component="export-api",
                title="Bind export contract to tenant boundary",
                requirement_ids=(first, second),
                depends_on=("task-api", "task-ui"),
                file_scopes=("tests/contracts",),
                token_quota=1000,
                cost_quota_cents=20,
                time_quota_seconds=20,
                rollback_checkpoint="Drop contract fixture migration",
                verification_gate="tests/test_export_contract.py",
            ),
            TaskSpec(
                id="task-runbook",
                component="web-ui",
                title="Document export recovery runbook",
                requirement_ids=(second,),
                depends_on=("task-contract",),
                file_scopes=("docs/runbook",),
                token_quota=1000,
                cost_quota_cents=20,
                time_quota_seconds=60,
                rollback_checkpoint="Restore prior runbook snapshot",
                verification_gate="tests/test_runbook.py",
            ),
        ),
        token_budget=4000,
        cost_budget_cents=100,
        time_budget_seconds=200,
    )


@pytest.fixture
def tool(tmp_path: Path) -> Iterator[TaskGraphTool]:
    ledger = AuditLedger(tmp_path / "schedule.db", Ed25519PrivateKey.generate(), "auditor")
    try:
        yield TaskGraphTool(PolicyEngine(), ledger, owner="owner")
    finally:
        ledger.close()


def test_task_graph_waves_critical_path_and_binding() -> None:
    source = intake()
    review = blueprint_review_for(source)
    feasibility = approved(source)
    graph = synthesize_task_graph(review, feasibility, sprint_plan())
    assert graph.waves == (("task-api", "task-ui"), ("task-contract",), ("task-runbook",))
    assert graph.execution_order == (
        "task-api",
        "task-ui",
        "task-contract",
        "task-runbook",
    )
    assert graph.critical_path == ("task-ui", "task-contract", "task-runbook")
    assert graph.critical_path_time_seconds == 110
    assert graph.total_tokens == 4000
    assert graph.total_cost_cents == 100
    assert graph.total_time_seconds == 120
    assert [task.critical_path for task in graph.tasks] == [False, True, True, True]
    assert all(task.wave >= 1 for task in graph.tasks)
    assert [checkpoint.task_id for checkpoint in graph.rollback_checkpoints] == [
        task.id for task in graph.tasks
    ]
    assert all(
        checkpoint.owner == graph.rollback_owner
        and checkpoint.verification == graph.rollback_verification
        for checkpoint in graph.rollback_checkpoints
    )
    assert TaskGraph.model_validate_json(graph.canonical()) == graph
    expected_binding = task_graph_binding(
        graph.prd_digest,
        graph.feasibility_digest,
        graph.blueprint_digest,
        graph.blueprint_binding,
    )
    assert graph.upstream_binding == expected_binding
    assert graph.upstream_binding != task_graph_binding(
        "0" * 64,
        graph.feasibility_digest,
        graph.blueprint_digest,
        graph.blueprint_binding,
    )


def test_cycle_invalid_dependency_and_scope_rejection() -> None:
    source = intake()
    review = blueprint_review_for(source)
    feasibility = approved(source)
    requirement_ids = generate_prd(source).requirement_ids
    with pytest.raises(ValidationError):
        TaskSpec.model_validate(
            {
                "id": "self",
                "component": "export-api",
                "title": "Self",
                "requirement_ids": (requirement_ids[0],),
                "depends_on": ("self",),
                "file_scopes": ("src/a",),
                "token_quota": 1,
                "cost_quota_cents": 1,
                "time_quota_seconds": 1,
                "rollback_checkpoint": "revert",
                "verification_gate": "gate",
            }
        )
    with pytest.raises(ValidationError):
        SprintPlan.model_validate(
            {
                "tasks": (
                    {
                        "id": "a",
                        "component": "export-api",
                        "title": "A",
                        "requirement_ids": (requirement_ids[0],),
                        "depends_on": ("b",),
                        "file_scopes": ("src/a",),
                        "token_quota": 1,
                        "cost_quota_cents": 1,
                        "time_quota_seconds": 1,
                        "rollback_checkpoint": "revert",
                        "verification_gate": "gate",
                    },
                    {
                        "id": "b",
                        "component": "export-api",
                        "title": "B",
                        "requirement_ids": (requirement_ids[0],),
                        "depends_on": ("a",),
                        "file_scopes": ("src/b",),
                        "token_quota": 1,
                        "cost_quota_cents": 1,
                        "time_quota_seconds": 1,
                        "rollback_checkpoint": "revert",
                        "verification_gate": "gate",
                    },
                ),
                "token_budget": 2,
                "cost_budget_cents": 2,
                "time_budget_seconds": 2,
            }
        )
    with pytest.raises(ValidationError):
        TaskSpec.model_validate(
            {
                "id": "scope",
                "component": "export-api",
                "title": "Scope",
                "requirement_ids": (requirement_ids[0],),
                "depends_on": (),
                "file_scopes": ("../outside",),
                "token_quota": 1,
                "cost_quota_cents": 1,
                "time_quota_seconds": 1,
                "rollback_checkpoint": "revert",
                "verification_gate": "gate",
            }
        )
    overlapping = sprint_plan()
    first_task = overlapping.tasks[0].model_copy(update={"file_scopes": ("src/ui",)})
    changed = overlapping.model_copy(update={"tasks": (first_task, *overlapping.tasks[1:])})
    with pytest.raises(ValidationError):
        SprintPlan.model_validate(changed.model_dump())
    first = TaskSpec.model_construct(
        id="a",
        component="export-api",
        title="A",
        requirement_ids=(requirement_ids[0],),
        depends_on=("b",),
        file_scopes=("src/a",),
        token_quota=1,
        cost_quota_cents=1,
        time_quota_seconds=1,
        rollback_checkpoint="revert",
        verification_gate="gate",
    )
    second = TaskSpec.model_construct(
        id="b",
        component="export-api",
        title="B",
        requirement_ids=(requirement_ids[0],),
        depends_on=("a",),
        file_scopes=("src/b",),
        token_quota=1,
        cost_quota_cents=1,
        time_quota_seconds=1,
        rollback_checkpoint="revert",
        verification_gate="gate",
    )
    malformed = SprintPlan.model_construct(
        tasks=(first, second),
        token_budget=2,
        cost_budget_cents=2,
        time_budget_seconds=2,
    )
    with pytest.raises(ValidationError):
        synthesize_task_graph(review, feasibility, malformed)


def test_quota_overflow_and_feasibility_limit_refusal() -> None:
    source = intake()
    review = blueprint_review_for(source)
    feasibility = approved(source)
    plan = sprint_plan()
    with pytest.raises(ValidationError, match="token quota exceeds sprint budget"):
        SprintPlan.model_validate(plan.model_dump() | {"token_budget": 1})
    with pytest.raises(ValueError, match="cost budget exceeds approved feasibility limit"):
        synthesize_task_graph(
            review,
            feasibility,
            plan.model_copy(update={"cost_budget_cents": 200}),
        )
    with pytest.raises(ValueError, match="time budget exceeds approved feasibility capacity"):
        synthesize_task_graph(
            review,
            feasibility,
            plan.model_copy(update={"time_budget_seconds": 10_000}),
        )


def test_unapproved_or_mismatched_upstream_fails_closed(tool: TaskGraphTool) -> None:
    source = intake()
    review = blueprint_review_for(source)
    feasibility = approved(source)
    plan = sprint_plan()
    draft = BlueprintReview(
        status="draft",
        digest=review.blueprint_digest,
        prd_digest=review.prd_digest,
        feasibility_digest=review.feasibility_digest,
        binding_digest=review.binding_digest,
        blueprint=review.blueprint,
    )
    result = tool.review(principal(Role.DEVELOPER), draft, feasibility, plan)
    assert not result.ok and result.error == "blueprint_rejected"

    infeasible = source.model_copy(
        update={"plan": source.plan.model_copy(update={"legal_clearance": False})}
    )
    blocked = ReviewOutput(
        status="blocked", digest=assess(infeasible).digest(), assessment=assess(infeasible)
    )
    result = tool.review(principal(Role.DEVELOPER), review, blocked, plan)
    assert not result.ok and result.error == "feasibility_rejected"

    tampered = review.model_copy(update={"prd_digest": "0" * 64})
    result = tool.review(principal(Role.DEVELOPER), tampered, feasibility, plan)
    assert not result.ok and result.error == "blueprint_rejected"

    changed = intake().model_copy(update={"hosting": "Regional"})
    mismatch = tool.review(
        principal(Role.DEVELOPER),
        review,
        approved(changed),
        plan,
    )
    assert not mismatch.ok and mismatch.error == "upstream_mismatch"
    tool.ledger.verify()
    assert len(tool.ledger.safe_records()) == 4


def test_task_graph_policy_rbac_and_audit(tool: TaskGraphTool) -> None:
    source = intake()
    review = blueprint_review_for(source)
    feasibility = approved(source)
    plan = sprint_plan()
    graph = synthesize_task_graph(review, feasibility, plan)
    digest = graph.digest()
    with pytest.raises(AuthenticationError):
        tool.review(Actor(actor_id="owner", role=Role.ADMIN), review, feasibility, plan)
    viewer = tool.review(principal(Role.VIEWER), review, feasibility, plan)
    assert not viewer.ok and viewer.error == "denied"
    draft = tool.review(principal(Role.DEVELOPER), review, feasibility, plan)
    assert draft.ok and json.loads(draft.output)["status"] == "draft"
    denied = tool.review(
        principal(Role.DEVELOPER), review, feasibility, plan, approve_digest=digest
    )
    assert not denied.ok and denied.error == "denied"
    approved_result = tool.approve(
        principal(Role.REVIEWER), review, feasibility, plan, graph_digest=digest
    )
    assert approved_result.ok
    output = TaskGraphReview.model_validate_json(approved_result.output)
    assert output.status == "approved"
    assert output.graph_digest == digest
    assert output.upstream_binding == graph.upstream_binding
    mismatched = tool.review(
        principal(Role.REVIEWER, "other"), review, feasibility, plan, approve_digest=digest
    )
    assert not mismatched.ok and mismatched.error == "owner_mismatch"
    stale = tool.review(
        principal(Role.REVIEWER), review, feasibility, plan, approve_digest="0" * 64
    )
    assert not stale.ok and stale.error == "stale"
    tool.policy.set_kill_switch(principal(Role.ADMIN), True)
    killed = tool.review(principal(Role.ADMIN), review, feasibility, plan, approve_digest=digest)
    assert not killed.ok and killed.error == "denied"
    tool.ledger.verify()
    records = tool.ledger.safe_records()
    serialized = str(records)
    assert source.intent not in serialized
    assert "tenant-scoped export endpoint" not in serialized
    assert digest in serialized
    assert all(record["event_type"] == "W9_SCHEDULE" for record in records)
    assert all(record["payload"]["task_count"] in (0, 4) for record in records)


def test_tampered_upstream_invalidates_task_graph_approval(tool: TaskGraphTool) -> None:
    source = intake()
    review = blueprint_review_for(source)
    feasibility = approved(source)
    plan = sprint_plan()
    draft = tool.review(principal(Role.DEVELOPER), review, feasibility, plan)
    digest = json.loads(draft.output)["digest"]
    approved_result = tool.approve(
        principal(Role.REVIEWER), review, feasibility, plan, graph_digest=digest
    )
    assert approved_result.ok

    changed_prd = source.model_copy(update={"hosting": "Regional"})
    stale_prd = tool.review(
        principal(Role.REVIEWER),
        blueprint_review_for(changed_prd),
        approved(changed_prd),
        plan,
        approve_digest=digest,
    )
    assert not stale_prd.ok and stale_prd.error == "stale"

    changed_plan = source.plan.model_copy(update={"build_cents": 99})
    stale_feasibility = tool.review(
        principal(Role.REVIEWER),
        review,
        approved(source.model_copy(update={"plan": changed_plan})),
        plan,
        approve_digest=digest,
    )
    assert not stale_feasibility.ok and stale_feasibility.error == "upstream_mismatch"

    output = json.loads(approved_result.output)
    for field in (
        "digest",
        "prd_digest",
        "feasibility_digest",
        "blueprint_digest",
        "upstream_binding",
    ):
        with pytest.raises(ValidationError):
            TaskGraphReview.model_validate_json(json.dumps({**output, field: "0" * 64}))


def test_ledger_failure_propagates(tool: TaskGraphTool) -> None:
    source = intake()
    tool.ledger.close()
    with pytest.raises(sqlite3.ProgrammingError):
        tool.review(
            principal(Role.DEVELOPER),
            blueprint_review_for(source),
            approved(source),
            sprint_plan(),
        )
