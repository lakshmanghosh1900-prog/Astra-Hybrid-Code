import json

import pytest
from pydantic import ValidationError

from astra_coder.discovery import Discovery, Plan, Requirement
from astra_coder.feasibility import Blocker, ReviewOutput, assess


def sample() -> Discovery:
    return Discovery(
        intent="Export",
        decision_owner="owner",
        users="staff",
        roles="editor",
        tenant_boundary="single",
        journey="download",
        sensitivity="internal",
        integrations=(),
        accessibility="keyboard",
        performance="1 second",
        hosting="local",
        exclusions=(),
        assumptions=(),
        conflicts=(),
        questions=(),
        requirements=(Requirement(statement="Export CSV", acceptance="UTF8", test="parse file"),),
        plan=Plan(
            build_cents=1,
            monthly_cents=1,
            build_limit_cents=1,
            monthly_limit_cents=1,
            required_hours=1,
            available_hours=1,
            provider_available=True,
            legal_clearance=True,
            technical_fit=True,
            portability_plan="CSV",
            recovery_plan="restore",
            specialists=(),
        ),
    )


@pytest.mark.parametrize(
    "field,issue",
    [
        ("build_cents", Blocker.BUILD),
        ("monthly_cents", Blocker.OPERATIONS),
        ("required_hours", Blocker.CAPACITY),
    ],
)
def test_boundary_review(field: str, issue: Blocker) -> None:
    intake = sample()
    assert not assess(intake).issues
    plan = intake.plan.model_copy(update={field: 2})
    result = assess(intake.model_copy(update={"plan": plan}))
    assert result.issues == (issue,)
    output = ReviewOutput(status="blocked", digest=result.digest(), assessment=result)
    assert ReviewOutput.model_validate_json(output.canonical()) == output
    for change in ({"status": "approved"}, {"digest": "stale"}, {"extra": True}):
        with pytest.raises(ValidationError):
            ReviewOutput.model_validate_json(
                json.dumps({**json.loads(output.canonical()), **change})
            )


def test_review_policy(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from astra_coder.audit_ledger import AuditLedger
    from astra_coder.auth import StaticPrincipalResolver, authenticated
    from astra_coder.feasibility import DiscoveryTool
    from astra_coder.policy import Actor, PolicyEngine, Role

    ledger = AuditLedger(tmp_path / "audit.db", Ed25519PrivateKey.generate(), "sovereign")
    try:
        tool = DiscoveryTool(PolicyEngine(), ledger, owner="owner")
        actor = authenticated(
            StaticPrincipalResolver(Actor(actor_id="owner", role=Role.ADMIN)), None
        )
        draft = ReviewOutput.model_validate_json(tool.review(actor, sample()).output)
        assert draft.status == "draft"
        assert tool.review(actor, sample(), approve_digest=draft.assessment_digest).ok
        assert tool.review(actor, sample(), approve_digest="expired").error == "stale"
        assert (
            tool.review(actor, sample().model_copy(update={"questions": ("Which format?",)})).error
            == "blocked"
        )
        tool.policy.set_kill_switch(actor, True)
        assert tool.review(actor, sample()).error == "denied"
        ledger.verify()
    finally:
        ledger.close()


def test_invalid_requirement():
    with pytest.raises(ValidationError):
        Requirement(statement=" ", acceptance="read", test="parse")
