"""Independent end-to-end audit of the W9.0 -> W9.1 -> W9.2 pipeline and its bindings."""

import json
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from astra_coder.architecture import (
    ArchitectureTool,
    BlueprintReview,
    blueprint_binding,
    synthesize_blueprint,
)
from astra_coder.audit_ledger import AuditLedger, LedgerError
from astra_coder.auth import AuthenticationError
from astra_coder.discovery import generate_prd
from astra_coder.feasibility import DiscoveryTool, ReviewOutput, assess
from astra_coder.policy import Actor, PolicyEngine, Role
from astra_coder.scheduler import (
    TaskGraphReview,
    TaskGraphTool,
    synthesize_task_graph,
    task_graph_binding,
)
from test_architecture import approved, intake, principal, sample_design
from test_scheduler import blueprint_review_for, sprint_plan

INTENT = "Export monthly attendance"
REQUIREMENT_TEXT = "Export CSV"
ADR_TITLE = "Local SQLite storage"


def test_end_to_end_digest_propagation_w9_0_to_w9_2() -> None:
    """Every stage inherits, and re-verifies, the digest of the stage before it."""
    source = intake()
    prd = generate_prd(source)
    feasibility = approved(source)
    assessment = feasibility.assessment
    blueprint = synthesize_blueprint(feasibility, sample_design(source))
    binding = blueprint_binding(prd.digest(), assessment.digest(), blueprint.digest())
    review = BlueprintReview(
        status="approved",
        digest=blueprint.digest(),
        prd_digest=blueprint.prd_digest,
        feasibility_digest=blueprint.feasibility_digest,
        binding_digest=binding,
        blueprint=blueprint,
    )
    graph = synthesize_task_graph(review, feasibility, sprint_plan())
    graph_review = TaskGraphReview(
        status="approved",
        digest=graph.digest(),
        prd_digest=graph.prd_digest,
        feasibility_digest=graph.feasibility_digest,
        blueprint_digest=graph.blueprint_digest,
        blueprint_binding=graph.blueprint_binding,
        upstream_binding=graph.upstream_binding,
        graph=graph,
    )

    # W9.0: discovery, PRD and feasibility assessment agree.
    assert feasibility.status == "approved"
    assert assessment.prd.digest() == prd.digest()
    assert feasibility.assessment_digest == assessment.digest()
    assert not assessment.issues

    # W9.1: the blueprint carries both W9.0 digests plus its own approval binding.
    assert blueprint.prd_digest == prd.digest()
    assert blueprint.feasibility_digest == assessment.digest()
    assert [adr.id for adr in blueprint.adrs] == ["ADR-001"]
    assert all(adr.status == "approved" for adr in blueprint.adrs)
    assert not blueprint.issues
    assert review.binding_digest == binding

    # W9.2: the DAG carries every upstream digest and the composite binding.
    assert graph.prd_digest == prd.digest()
    assert graph.feasibility_digest == assessment.digest()
    assert graph.blueprint_digest == blueprint.digest()
    assert graph.blueprint_binding == binding
    assert graph.upstream_binding == task_graph_binding(
        prd.digest(), assessment.digest(), blueprint.digest(), binding
    )
    assert graph_review.graph_digest == graph.digest()

    # Each stage yields a distinct artifact identity, so no digest can be reused.
    assert len({prd.digest(), assessment.digest(), blueprint.digest(), graph.digest()}) == 4

    # Canonical documents round-trip through their own strict validators.
    assert ReviewOutput.model_validate_json(feasibility.canonical()) == feasibility
    assert BlueprintReview.model_validate_json(review.canonical()) == review
    assert TaskGraphReview.model_validate_json(graph_review.canonical()) == graph_review


def test_upstream_requirement_mutation_invalidates_downstream() -> None:
    """Editing a PRD requirement after approval breaks every downstream stage."""
    source = intake()
    prd = generate_prd(source)
    feasibility = approved(source)
    review = blueprint_review_for(source)
    graph = synthesize_task_graph(review, feasibility, sprint_plan())

    original, *rest = source.requirements
    mutated = source.model_copy(
        update={"requirements": (original.model_copy(update={"statement": "CSV export"}), *rest)}
    )
    mutated_prd = generate_prd(mutated)
    assert mutated_prd.requirement_ids != prd.requirement_ids
    assert mutated_prd.digest() != prd.digest()

    # (i) a blueprint approved against the original PRD cannot be scheduled
    #     against a feasibility derived from the mutated PRD.
    with pytest.raises(ValueError, match="upstream_mismatch"):
        synthesize_task_graph(review, approved(mutated), sprint_plan())

    # (ii) a design written for the mutated PRD cannot be approved against the
    #      original feasibility.
    with pytest.raises(ValueError, match="outside the approved PRD"):
        synthesize_blueprint(feasibility, sample_design(mutated))

    # (iii) the approved task-graph document refuses the mutated PRD identity.
    graph_review = TaskGraphReview(
        status="approved",
        digest=graph.digest(),
        prd_digest=graph.prd_digest,
        feasibility_digest=graph.feasibility_digest,
        blueprint_digest=graph.blueprint_digest,
        blueprint_binding=graph.blueprint_binding,
        upstream_binding=graph.upstream_binding,
        graph=graph,
    )
    with pytest.raises(ValidationError, match="PRD digest binding mismatch"):
        TaskGraphReview.model_validate(
            {**graph_review.model_dump(by_alias=True), "prd_digest": mutated_prd.digest()}
        )
    assert approved(mutated).assessment_digest != feasibility.assessment_digest


def test_feasibility_estimate_mutation_invalidates_downstream() -> None:
    """A feasibility estimate edited after approval invalidates its own approval."""
    source = intake()
    feasibility = approved(source)
    assessment = feasibility.assessment
    review = blueprint_review_for(source)
    graph = synthesize_task_graph(review, feasibility, sprint_plan())

    bumped = assessment.model_copy(
        update={
            "prd": assessment.prd.model_copy(
                update={
                    "discovery": assessment.prd.discovery.model_copy(
                        update={
                            "plan": assessment.prd.discovery.plan.model_copy(
                                update={"build_cents": 5}
                            )
                        }
                    )
                }
            )
        }
    )
    assert bumped.digest() != assessment.digest()

    # (i) the approved ReviewOutput no longer validates against the edited
    #     assessment, because its digest is stale.
    with pytest.raises(ValidationError, match="assessment digest mismatch"):
        ReviewOutput.model_validate({**feasibility.model_dump(by_alias=True), "assessment": bumped})

    # (ii) the approved blueprint cannot be scheduled against a feasibility whose
    #      estimate (and therefore PRD) no longer matches the approved one.
    edited = source.model_copy(update={"plan": source.plan.model_copy(update={"build_cents": 5})})
    with pytest.raises(ValueError, match="upstream_mismatch"):
        synthesize_task_graph(review, approved(edited), sprint_plan())

    # (iii) the downstream task-graph document refuses a stale feasibility digest.
    with pytest.raises(ValidationError, match="feasibility digest binding mismatch"):
        TaskGraphReview(
            status="approved",
            digest=graph.digest(),
            prd_digest=graph.prd_digest,
            feasibility_digest=bumped.digest(),
            blueprint_digest=graph.blueprint_digest,
            blueprint_binding=graph.blueprint_binding,
            upstream_binding=graph.upstream_binding,
            graph=graph,
        )


def test_blueprint_adr_mutation_invalidates_approval() -> None:
    """An ADR edited after approval can never reuse the approval issued for it."""
    source = intake()
    feasibility = approved(source)
    review = blueprint_review_for(source)
    blueprint = review.blueprint
    graph = synthesize_task_graph(review, feasibility, sprint_plan())
    graph_review = TaskGraphReview(
        status="approved",
        digest=graph.digest(),
        prd_digest=graph.prd_digest,
        feasibility_digest=graph.feasibility_digest,
        blueprint_digest=graph.blueprint_digest,
        blueprint_binding=graph.blueprint_binding,
        upstream_binding=graph.upstream_binding,
        graph=graph,
    )
    assert [adr.title for adr in blueprint.adrs] == [ADR_TITLE]

    # (i) reverting the ADR to "proposed" re-derives the blocker set, so the
    #     document can no longer be validated at all.
    reverted = blueprint.adrs[0].model_copy(update={"status": "proposed"})
    mutated = blueprint.model_copy(update={"adrs": (reverted, *blueprint.adrs[1:])})
    with pytest.raises(ValidationError, match="blueprint issue mismatch"):
        BlueprintReview(
            status="approved",
            digest=mutated.digest(),
            prd_digest=mutated.prd_digest,
            feasibility_digest=mutated.feasibility_digest,
            binding_digest=blueprint_binding(
                mutated.prd_digest, mutated.feasibility_digest, mutated.digest()
            ),
            blueprint=mutated,
        )

    # (ii) an ADR edited in place keeps its "approved" status but changes the
    #     blueprint identity, so the previously issued binding no longer matches.
    edited = blueprint.adrs[0].model_copy(update={"decision": "Use read-only SQLite replicas"})
    mutated_text = blueprint.model_copy(update={"adrs": (edited, *blueprint.adrs[1:])})
    assert mutated_text.digest() != blueprint.digest()
    assert not mutated_text.issues
    with pytest.raises(ValueError, match="blueprint approval binding mismatch"):
        BlueprintReview(
            status="approved",
            digest=mutated_text.digest(),
            prd_digest=mutated_text.prd_digest,
            feasibility_digest=mutated_text.feasibility_digest,
            binding_digest=review.binding_digest,
            blueprint=mutated_text,
        )

    # (iii) re-approving the edited ADR yields a different DAG identity, so an
    #       approval bound to the original graph cannot be replayed against it.
    renewed = BlueprintReview(
        status="approved",
        digest=mutated_text.digest(),
        prd_digest=mutated_text.prd_digest,
        feasibility_digest=mutated_text.feasibility_digest,
        binding_digest=blueprint_binding(
            mutated_text.prd_digest, mutated_text.feasibility_digest, mutated_text.digest()
        ),
        blueprint=mutated_text,
    )
    rebuilt = synthesize_task_graph(renewed, feasibility, sprint_plan())
    assert rebuilt.blueprint_digest == mutated_text.digest()
    assert rebuilt.digest() != graph.digest()
    assert rebuilt.upstream_binding != graph.upstream_binding
    with pytest.raises(ValidationError, match="task graph digest mismatch"):
        TaskGraphReview.model_validate({**graph_review.model_dump(by_alias=True), "graph": rebuilt})


def test_rbac_non_self_approval_and_cross_stage_ledger(tmp_path: Path) -> None:
    """The full chain runs through the tools with RBAC, owner and digest checks."""
    source = intake()
    report = assess(source)
    ledger = AuditLedger(tmp_path / "w9-e2e.db", Ed25519PrivateKey.generate(), "auditor")
    policy = PolicyEngine()
    try:
        discovery = DiscoveryTool(policy, ledger, owner="owner")
        architecture = ArchitectureTool(policy, ledger, owner="owner")
        scheduler = TaskGraphTool(policy, ledger, owner="owner")

        # Unauthenticated principals never reach policy evaluation.
        with pytest.raises(AuthenticationError):
            discovery.review(Actor(actor_id="ghost", role=Role.ADMIN), source)

        # A viewer may read but never author or approve.
        assert not discovery.review(principal(Role.VIEWER), source).ok

        # Non-self-approval at the root: the authoring role cannot approve, and
        # an authenticated approver outside the decision owner is refused.
        refused = discovery.approve(
            principal(Role.DEVELOPER), source, assessment_digest=report.digest()
        )
        assert not refused.ok and refused.error == "denied"
        foreign = discovery.approve(
            principal(Role.REVIEWER, "intruder"), source, assessment_digest=report.digest()
        )
        assert not foreign.ok and foreign.error == "owner_mismatch"

        # The decision owner's reviewer issues the approved W9.0 decision.
        root = discovery.approve(
            principal(Role.REVIEWER), source, assessment_digest=report.digest()
        )
        assert root.ok
        feasibility = ReviewOutput.model_validate_json(root.output)
        assert feasibility.status == "approved"

        # W9.1: draft by the author, approval by the owner reviewer only.
        draft_blueprint = architecture.review(
            principal(Role.DEVELOPER), feasibility, sample_design(source)
        )
        assert draft_blueprint.ok
        blueprint_review = BlueprintReview.model_validate_json(draft_blueprint.output)
        assert blueprint_review.status == "draft"
        denied_blueprint = architecture.approve(
            principal(Role.DEVELOPER),
            feasibility,
            sample_design(source),
            blueprint_digest=blueprint_review.blueprint_digest,
        )
        assert not denied_blueprint.ok and denied_blueprint.error == "denied"
        foreign_blueprint = architecture.approve(
            principal(Role.REVIEWER, "intruder"),
            feasibility,
            sample_design(source),
            blueprint_digest=blueprint_review.blueprint_digest,
        )
        assert not foreign_blueprint.ok and foreign_blueprint.error == "owner_mismatch"
        approved_blueprint = architecture.approve(
            principal(Role.REVIEWER),
            feasibility,
            sample_design(source),
            blueprint_digest=blueprint_review.blueprint_digest,
        )
        assert approved_blueprint.ok
        blueprint_approval = BlueprintReview.model_validate_json(approved_blueprint.output)
        assert blueprint_approval.status == "approved"
        assert blueprint_approval.blueprint_digest == blueprint_review.blueprint_digest

        # W9.2: draft by the author, approval by the owner reviewer only.
        graph_draft = scheduler.review(
            principal(Role.DEVELOPER), blueprint_approval, feasibility, sprint_plan()
        )
        assert graph_draft.ok and json.loads(graph_draft.output)["status"] == "draft"
        graph_digest = json.loads(graph_draft.output)["digest"]
        denied_graph = scheduler.approve(
            principal(Role.DEVELOPER),
            blueprint_approval,
            feasibility,
            sprint_plan(),
            graph_digest=graph_digest,
        )
        assert not denied_graph.ok and denied_graph.error == "denied"
        stale_graph = scheduler.approve(
            principal(Role.REVIEWER),
            blueprint_approval,
            feasibility,
            sprint_plan(),
            graph_digest="0" * 64,
        )
        assert not stale_graph.ok and stale_graph.error == "stale"
        approved_graph = scheduler.approve(
            principal(Role.REVIEWER),
            blueprint_approval,
            feasibility,
            sprint_plan(),
            graph_digest=graph_digest,
        )
        assert approved_graph.ok
        graph_review = TaskGraphReview.model_validate_json(approved_graph.output)
        assert graph_review.status == "approved"
        assert graph_review.graph_digest == graph_digest

        # Hash-chained ledger spans all three stages with no raw content.
        ledger.verify()
        records = ledger.safe_records()
        assert {record["event_type"] for record in records} == {
            "W9_REVIEW",
            "W9_ARCHITECTURE",
            "W9_SCHEDULE",
        }
        serialized = str(records)
        assert INTENT not in serialized
        assert REQUIREMENT_TEXT not in serialized
        assert ADR_TITLE not in serialized
        assert feasibility.assessment_digest in serialized
        assert blueprint_approval.blueprint_digest in serialized
        assert graph_digest in serialized
    finally:
        ledger.close()


def test_audit_ledger_tamper_is_detected(tmp_path: Path) -> None:
    """Append-only triggers block edits and the hash chain catches offline tampering."""
    source = intake()
    ledger = AuditLedger(tmp_path / "w9-tamper.db", Ed25519PrivateKey.generate(), "auditor")
    try:
        DiscoveryTool(PolicyEngine(), ledger, owner="owner").review(
            principal(Role.DEVELOPER), source
        )
        ledger.verify()

        # The append-only triggers refuse in-place edits and deletions.
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            ledger.db.execute("UPDATE events SET payload='{}' WHERE id=1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            ledger.db.execute("DELETE FROM events WHERE id=1")

        # An attacker with filesystem access bypassing the triggers is still
        # detected by the payload hash, the previous-event link and the signature.
        ledger.db.execute("DROP TRIGGER events_update")
        ledger.db.execute("DROP TRIGGER events_delete")
        ledger.db.execute(
            "UPDATE events SET payload=? WHERE id=(SELECT MIN(id) FROM events)",
            (json.dumps({"forged": True}),),
        )
        with pytest.raises(LedgerError, match="startup"):
            ledger.verify()
    finally:
        ledger.close()
