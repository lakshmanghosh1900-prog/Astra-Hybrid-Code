"""W9.6 neutral external-builder contract and export validation.

Adapters receive a bounded task envelope and return inspectable source,
dependency declarations, usage and provenance for local review. Every export
is untrusted input: it is validated against the envelope, the spend ceiling and
its provenance digest before use. No provider controls policy or approvals, and
no function authorizes release, Stage 17 or production.
"""

from __future__ import annotations

import hashlib
import json
from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from .builder_due_diligence import CandidateName
from .discovery import Amount, Contract, Text
from .synthesis import Digest

ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]
RelativePath = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)
]

MAX_TASK_INPUTS = 32
MAX_INPUT_BYTES = 10**9
MAX_TOTAL_INPUT_BYTES = 2 * 10**9
MAX_TIMEOUT_SECONDS = 3600
MAX_EGRESS_HOSTS = 16
MAX_DEPENDENCY_DECLARATIONS = 256


class ApprovedInput(Contract):
    """One approved input file, bound by path, SHA-256 and size."""

    path: RelativePath
    sha256: Digest
    size: int = Field(ge=0, le=MAX_INPUT_BYTES, strict=True)

    @model_validator(mode="after")
    def relative(self) -> Self:
        if (
            "\\" in self.path
            or ":" in self.path
            or self.path.startswith("/")
            or any(part in {"", ".", ".."} for part in self.path.split("/"))
        ):
            raise ValueError("invalid_input_path")
        return self


class BuilderUsageRecord(Contract):
    """Metered provider usage; never an authorization."""

    input_tokens: int = Field(ge=0, le=10**12, strict=True)
    output_tokens: int = Field(ge=0, le=10**12, strict=True)
    cost_cents: Amount
    credits_used: Amount = 0
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class BuilderTaskEnvelope(Contract):
    """A bounded task and approved inputs handed to one adapter."""

    task_id: ShortText
    candidate: CandidateName
    task: Text
    inputs: tuple[ApprovedInput, ...] = Field(default=(), max_length=MAX_TASK_INPUTS)
    spend_ceiling_cents: Amount
    timeout_seconds: int = Field(gt=0, le=MAX_TIMEOUT_SECONDS, strict=True)
    egress_allow_list: tuple[ShortText, ...] = Field(default=(), max_length=MAX_EGRESS_HOSTS)
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def bounded(self) -> Self:
        paths = [item.path for item in self.inputs]
        if len(paths) != len(set(paths)):
            raise ValueError("duplicate_input_path")
        if sum(item.size for item in self.inputs) > MAX_TOTAL_INPUT_BYTES:
            raise ValueError("input_bytes_exceeded")
        hosts = list(self.egress_allow_list)
        if len(hosts) != len(set(hosts)):
            raise ValueError("duplicate_egress_host")
        return self


def provenance_digest(
    *,
    candidate: CandidateName,
    source_digest: str,
    dependency_declarations: tuple[str, ...],
    inspectable: bool,
    usage: BuilderUsageRecord,
) -> str:
    """Deterministic digest over the export payload, excluding the digest field."""
    payload = {
        "candidate": candidate,
        "source_digest": source_digest,
        "dependency_declarations": list(dependency_declarations),
        "inspectable": inspectable,
        "usage": usage.model_dump(mode="json"),
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return hashlib.sha256(encoded.encode()).hexdigest()


class BuilderExportProvenance(Contract):
    """Inspectable source, declared dependencies, usage and provenance digest."""

    candidate: CandidateName
    source_digest: Digest
    dependency_declarations: tuple[ShortText, ...] = Field(
        default=(), max_length=MAX_DEPENDENCY_DECLARATIONS
    )
    inspectable: bool
    usage: BuilderUsageRecord
    provenance_digest: Digest
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @classmethod
    def seal(
        cls,
        *,
        candidate: CandidateName,
        source_digest: str,
        dependency_declarations: tuple[str, ...],
        inspectable: bool,
        usage: BuilderUsageRecord,
    ) -> BuilderExportProvenance:
        return cls(
            candidate=candidate,
            source_digest=source_digest,
            dependency_declarations=dependency_declarations,
            inspectable=inspectable,
            usage=usage,
            provenance_digest=provenance_digest(
                candidate=candidate,
                source_digest=source_digest,
                dependency_declarations=dependency_declarations,
                inspectable=inspectable,
                usage=usage,
            ),
        )


class BuilderExportDecision(Contract):
    """Fail-closed validation result for one untrusted export."""

    candidate: CandidateName
    accepted: bool
    reasons: tuple[Text, ...] = Field(default=(), max_length=16)
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


def validate_export(
    envelope: BuilderTaskEnvelope, export: BuilderExportProvenance
) -> BuilderExportDecision:
    """Validate an untrusted export against its envelope and provenance."""
    reasons: list[str] = []
    if export.candidate != envelope.candidate:
        reasons.append("candidate_mismatch")
    if not export.inspectable:
        reasons.append("export_not_inspectable")
    if not export.dependency_declarations:
        reasons.append("dependency_declarations_missing")
    if export.usage.cost_cents > envelope.spend_ceiling_cents:
        reasons.append("spend_ceiling_exceeded")
    expected = provenance_digest(
        candidate=export.candidate,
        source_digest=export.source_digest,
        dependency_declarations=export.dependency_declarations,
        inspectable=export.inspectable,
        usage=export.usage,
    )
    if export.provenance_digest != expected:
        reasons.append("provenance_digest_mismatch")
    return BuilderExportDecision(
        candidate=export.candidate,
        accepted=not reasons,
        reasons=tuple(reasons),
    )


__all__ = [
    "MAX_DEPENDENCY_DECLARATIONS",
    "MAX_EGRESS_HOSTS",
    "MAX_INPUT_BYTES",
    "MAX_TASK_INPUTS",
    "MAX_TIMEOUT_SECONDS",
    "MAX_TOTAL_INPUT_BYTES",
    "ApprovedInput",
    "BuilderExportDecision",
    "BuilderExportProvenance",
    "BuilderTaskEnvelope",
    "BuilderUsageRecord",
    "provenance_digest",
    "validate_export",
]
