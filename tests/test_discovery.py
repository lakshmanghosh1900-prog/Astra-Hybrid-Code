import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from astra_coder.audit_ledger import AuditLedger
from astra_coder.auth import AuthenticationError, StaticPrincipalResolver, authenticated
from astra_coder.discovery import PRD, Discovery, Plan, Requirement, Specialist, generate_prd
from astra_coder.feasibility import Assessment, Blocker, DiscoveryTool, assess
from astra_coder.policy import Actor, PolicyEngine, Role


@pytest.fixture
def intake() -> Discovery:
    return Discovery(
        intent="Export monthly attendance",
        decision_owner="owner",
        users="Payroll staff",
        roles="Payroll reader",
        tenant_boundary="Employer",
        journey="Select month and download CSV",
        sensitivity="Internal",
        integrations=(),
        accessibility="Keyboard navigation",
        performance="Under 2 seconds",
        hosting="Local",
        exclusions=("PDF",),
        assumptions=("Monthly payroll",),
        conflicts=(),
        questions=(),
        requirements=(
            Requirement(
                statement="Export CSV", acceptance="One row per employee", test="test_csv_rows"
            ),
        ),
        plan=Plan(
            build_cents=100,
            monthly_cents=10,
            build_limit_cents=100,
            monthly_limit_cents=10,
            required_hours=2,
            available_hours=2,
            provider_available=True,
            legal_clearance=True,
            technical_fit=True,
            portability_plan="CSV archive",
            recovery_plan="Restore backup",
            specialists=(),
        ),
    )


@pytest.fixture
def tool(tmp_path: Path) -> Iterator[DiscoveryTool]:
    ledger = AuditLedger(tmp_path / "review.db", Ed25519PrivateKey.generate(), "auditor")
    try:
        yield DiscoveryTool(PolicyEngine(), ledger, owner="owner")
    finally:
        ledger.close()


def principal(role: str, name: str = "owner") -> Actor:
    return authenticated(StaticPrincipalResolver(Actor(actor_id=name, role=role)), None)


def test_traceability(intake: Discovery) -> None:
    prd = generate_prd(intake)
    assert PRD.model_validate_json(prd.canonical()) == prd
    assert prd.requirement_ids == ("REQ-" + intake.requirements[0].digest(),)
    assert generate_prd(Discovery.model_validate_json(intake.canonical())).digest() == prd.digest()
    with pytest.raises(ValidationError):
        PRD.model_validate(prd.model_copy(update={"requirement_ids": ("forged",)}))


@pytest.mark.parametrize(
    "change", [{"intent": " "}, {"requirements": ()}, {"extra_field": True}, {"questions": ["why"]}]
)
def test_invalid(intake: Discovery, change: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Discovery.model_validate(intake.model_dump() | change)


@pytest.mark.parametrize("amount", [True, "10", -1, 10.5, 10**13])
def test_cost_types(intake: Discovery, amount: object) -> None:
    with pytest.raises(ValidationError):
        assess(
            intake.model_copy(
                update={"plan": intake.plan.model_copy(update={"build_cents": amount})}
            )
        )


def test_duplicate(intake: Discovery) -> None:
    second = intake.requirements[0].model_copy(update={"statement": "EXPORT   csv"})
    with pytest.raises(ValidationError):
        assess(intake.model_copy(update={"requirements": (*intake.requirements, second)}))


@pytest.mark.parametrize(
    ("field", "value", "issue"),
    [
        ("provider_available", False, Blocker.PROVIDER),
        ("technical_fit", False, Blocker.TECHNICAL),
        ("legal_clearance", False, Blocker.LEGAL),
        ("monthly_cents", 11, Blocker.OPERATIONS),
        ("build_limit_cents", 99, Blocker.BUILD),
        ("available_hours", 1, Blocker.CAPACITY),
    ],
)
def test_limits(intake: Discovery, field: str, value: object, issue: Blocker) -> None:
    plan = intake.plan.model_copy(update={field: value})
    report = assess(intake.model_copy(update={"plan": plan}))
    assert report.issues == (issue,)
    with pytest.raises(ValidationError):
        Assessment(prd=report.prd, issues=())


@pytest.mark.parametrize("field", sorted(set(Specialist.model_fields) - {"name", "evidence"}))
def test_specialist(intake: Discovery, field: str) -> None:
    checks = dict.fromkeys(Specialist.model_fields, True)
    candidate = Specialist.model_validate(
        {**checks, "name": "CSV builder", "evidence": "Review 15"}
    )
    for specialist, expected in [
        (candidate, ()),
        (candidate.model_copy(update={field: False}), (Blocker.SPECIALIST,)),
    ]:
        plan = intake.plan.model_copy(update={"specialists": (specialist,)})
        assert assess(intake.model_copy(update={"plan": plan})).issues == expected


@pytest.mark.parametrize(
    "change",
    [
        {"intent": "Maybe export CSV"},
        {"questions": ("Which timezone",)},
        {"conflicts": ("Online and offline only",)},
    ],
)
def test_ambiguity(tool: DiscoveryTool, intake: Discovery, change: dict[str, object]) -> None:
    draft = intake.model_copy(update=change)
    result = tool.review(principal(Role.REVIEWER), draft, approve_digest=assess(draft).digest())
    assert not result.ok and result.error == "blocked"
    assert json.loads(result.output)["assessment"]["issues"]
    tool.ledger.verify()


def test_review(tool: DiscoveryTool, intake: Discovery) -> None:
    draft = tool.review(principal(Role.DEVELOPER), intake)
    assert draft.ok
    data = json.loads(draft.output)
    assert data["status"] == "draft" and data["digest"] == assess(intake).digest()
    owner = principal(Role.REVIEWER)
    result = tool.review(owner, intake, approve_digest=data["digest"])
    assert result.ok and json.loads(result.output)["status"] == "approved"
    changed = intake.model_copy(update={"hosting": "Regional"})
    assert tool.review(owner, changed, approve_digest=data["digest"]).error == "stale"
    tool.ledger.verify()
    records = tool.ledger.safe_records()
    assert len(records) == 3 and intake.intent not in str(records)


def test_policy(tool: DiscoveryTool, intake: Discovery) -> None:
    with pytest.raises(AuthenticationError):
        tool.review(Actor(actor_id="owner", role=Role.ADMIN), intake)
    digest = assess(intake).digest()
    for actor, error in [
        (principal(Role.VIEWER), "denied"),
        (principal(Role.DEVELOPER), "denied"),
        (principal(Role.REVIEWER, "other"), "owner_mismatch"),
    ]:
        result = tool.review(actor, intake, approve_digest=digest)
        assert not result.ok and result.error == error and not result.output
    tool.policy.set_kill_switch(principal(Role.ADMIN), True)
    assert tool.review(principal(Role.ADMIN), intake, approve_digest=digest).error == "denied"
    assert len(tool.ledger.safe_records()) == 4


def test_ledger_failure(tool: DiscoveryTool, intake: Discovery) -> None:
    tool.ledger.close()
    with pytest.raises(sqlite3.ProgrammingError):
        tool.review(principal(Role.REVIEWER), intake, approve_digest=assess(intake).digest())
