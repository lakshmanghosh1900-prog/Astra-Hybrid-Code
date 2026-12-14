"""Validated run metrics. Durations are monotonic nanoseconds, cost is decimal USD."""

import hashlib
import json
from decimal import Decimal
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .usage import MAX_TOKENS

Mode = Literal["offline_fixture", "live_runtime"]
Status = Literal["PASS", "FAIL", "BLOCKED"]


class Step(BaseModel):
    model_config = ConfigDict(
        strict=True, frozen=True, extra="forbid", revalidate_instances="always"
    )
    stage: Literal["setup", "worker", "checks", "verify", "repair"]
    latency_ns: int = Field(ge=0, le=2**63 - 1)
    tokens: int = Field(ge=0, le=MAX_TOKENS)
    cost: Decimal = Field(ge=0, max_digits=24, decimal_places=12, allow_inf_nan=False)


class Trajectory(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    run_id: str = Field(pattern="^[a-f0-9]{32}$")
    task_id: str = Field(min_length=1, max_length=128)
    mode: Mode
    usage_metered: bool
    status: Status
    steps: tuple[Step, ...] = Field(min_length=1, max_length=7)
    attempts: int
    repairs: int
    repair_rate: float
    tokens: int = Field(ge=0, le=MAX_TOKENS)
    cost: Decimal = Field(ge=0, max_digits=25, decimal_places=12, allow_inf_nan=False)
    sha256: str = Field(pattern="^[a-f0-9]{64}$")

    @classmethod
    def read_verified(cls, data: str | bytes, *, expected_sha256: str) -> Self:
        """Compare against a digest retained separately by the trusted caller."""
        record = cls.model_validate_json(data)
        if record.sha256 != expected_sha256:
            raise ValueError("trajectory differs from trusted digest")
        return record

    @classmethod
    def build(
        cls,
        run_id: str,
        task_id: str,
        mode: Mode,
        status: Status,
        steps: list[Step],
        *,
        usage_metered: bool,
    ) -> Self:
        attempts = sum(s.stage in {"verify", "worker"} for s in steps)
        repairs = sum(s.stage == "repair" for s in steps)
        payload = cls.model_construct(
            run_id=run_id,
            task_id=task_id,
            mode=mode,
            usage_metered=usage_metered,
            status=status,
            steps=tuple(steps),
            attempts=attempts,
            repairs=repairs,
            repair_rate=repairs / attempts if attempts else 0.0,
            tokens=sum(s.tokens for s in steps),
            cost=sum((s.cost for s in steps), Decimal(0)),
        )
        return cls.model_validate({**dict(payload), "sha256": payload.digest()})

    def digest(self) -> str:
        data = self.model_dump(mode="json", exclude={"sha256"})
        return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()

    @model_validator(mode="after")
    def validate_totals(self) -> Self:
        stages = [s.stage for s in self.steps]
        if self.mode == "offline_fixture":
            expected = ["setup", "worker", "checks"]
            if self.status == "PASS" and (
                not self.usage_metered or self.tokens or self.cost or stages != expected
            ):
                raise ValueError("incomplete or billable offline success")
            if any(s.tokens or s.cost for s in self.steps if s.stage != "worker"):
                raise ValueError("offline usage belongs to the worker")
        else:
            if any(s.tokens or s.cost for s in self.steps if s.stage != "repair"):
                raise ValueError("runtime usage belongs to repair steps")
            if not self.usage_metered and (self.tokens or self.cost):
                raise ValueError("unmetered runtime usage")
            expected = ["verify", "repair"] * 3 + ["verify"]
            if self.status != "BLOCKED" and stages[-1] != "verify":
                raise ValueError("missing terminal verification")
        attempts = stages.count("verify") + stages.count("worker")
        repairs = stages.count("repair")
        if (
            stages != expected[: len(stages)]
            or self.attempts != attempts
            or self.repairs != repairs
            or self.repair_rate != (repairs / attempts if attempts else 0.0)
            or self.tokens != sum(s.tokens for s in self.steps)
            or self.cost != sum((s.cost for s in self.steps), Decimal(0))
            or self.sha256 != self.digest()
        ):
            raise ValueError("inconsistent trajectory")
        return self
