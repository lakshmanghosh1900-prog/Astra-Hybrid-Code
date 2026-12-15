"""Immutable W9.0 discovery contracts. Costs are USD cents."""

import hashlib
import json
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2048)]
Amount = Annotated[int, Field(ge=0, le=10**12)]
Notes = Annotated[tuple[Text, ...], Field(max_length=100)]


class Contract(BaseModel):
    model_config = ConfigDict(
        strict=True,
        frozen=True,
        extra="forbid",
        revalidate_instances="always",
        hide_input_in_errors=True,
    )

    def canonical(self) -> str:
        return json.dumps(
            self.model_dump(mode="json", by_alias=True),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

    def digest(self) -> str:
        return hashlib.sha256(self.canonical().encode()).hexdigest()


class Requirement(Contract):
    statement: Text
    acceptance: Text
    test: Text


class Specialist(Contract):
    name: Text
    evidence: Text
    license_compatible: bool
    stable_api: bool
    isolated_credentials: bool
    cost_and_credit_limits: bool
    source_owned: bool
    bounded_egress: bool
    portable_export: bool
    recovery_verified: bool

    def verified(self) -> bool:
        return all(
            (
                self.license_compatible,
                self.stable_api,
                self.isolated_credentials,
                self.cost_and_credit_limits,
                self.source_owned,
                self.bounded_egress,
                self.portable_export,
                self.recovery_verified,
            )
        )


class Plan(Contract):
    build_cents: Amount
    monthly_cents: Amount
    build_limit_cents: Amount
    monthly_limit_cents: Amount
    required_hours: Amount
    available_hours: Amount
    provider_available: bool
    legal_clearance: bool
    technical_fit: bool
    portability_plan: Text
    recovery_plan: Text
    specialists: tuple[Specialist, ...] = Field(max_length=32)


class Discovery(Contract):
    intent: Text
    decision_owner: Text
    users: Text
    roles: Text
    tenant_boundary: Text
    journey: Text
    sensitivity: Text
    integrations: Notes
    accessibility: Text
    performance: Text
    hosting: Text
    exclusions: Notes
    assumptions: Notes
    conflicts: Notes
    questions: Notes
    requirements: tuple[Requirement, ...] = Field(min_length=1, max_length=100)
    plan: Plan

    @model_validator(mode="after")
    def unique(self) -> Self:
        for values in (
            [r.statement for r in self.requirements],
            [s.name for s in self.plan.specialists],
        ):
            if len({" ".join(v.casefold().split()) for v in values}) != len(values):
                raise ValueError("duplicate requirement or specialist")
        return self


class PRD(Contract):
    version: Literal["W9.0/1"] = "W9.0/1"
    discovery: Discovery
    requirement_ids: tuple[str, ...]

    @model_validator(mode="after")
    def traceable(self) -> Self:
        if self.requirement_ids != tuple("REQ-" + r.digest() for r in self.discovery.requirements):
            raise ValueError("requirement trace mismatch")
        return self


def generate_prd(intake: Discovery) -> PRD:
    validated = Discovery.model_validate(intake)
    return PRD(
        discovery=validated,
        requirement_ids=tuple("REQ-" + r.digest() for r in validated.requirements),
    )
