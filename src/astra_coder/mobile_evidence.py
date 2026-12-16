"""W9.7 mobile evidence matrix, readiness decision and app-store publication gate.

Every mandatory evidence class must be present and passing for both Android and
iOS where the class is platform-specific. Missing or failed evidence blocks the
mobile candidate. App-store publication is never implied by passing evidence:
it requires a separate explicit human approval, and every record keeps
``release_authorized``, ``stage17_authorized`` and ``production_authorized``
fixed to ``Literal[False]``.
"""

from __future__ import annotations

from typing import Literal, Self

from pydantic import Field, model_validator

from .discovery import Contract, Text
from .mobile_generation import PLATFORMS, MobilePlatform, MobileScopeRecord
from .synthesis import Digest

MobileEvidenceKind = Literal[
    "contract_parity",
    "denied_access",
    "credential_boundaries",
    "offline_recovery",
    "notification_routing",
    "automated_builds",
    "device_simulator_results",
]

SUITE_EVIDENCE: tuple[MobileEvidenceKind, ...] = (
    "contract_parity",
    "denied_access",
    "credential_boundaries",
    "offline_recovery",
    "notification_routing",
)

PLATFORM_EVIDENCE: tuple[MobileEvidenceKind, ...] = (
    "automated_builds",
    "device_simulator_results",
)

# W9.7 verification checklist: failing control blocks its named gate.
CONTROL_GATES: dict[str, str] = {
    "storage_and_cache": "release_candidate",
    "offline_replay": "offline_recovery",
    "cross_tenant_queue": "denied_access",
    "push_routing": "notification_routing",
}


class MobileEvidenceItem(Contract):
    """One recorded evidence item; platform is required only for platform evidence."""

    kind: MobileEvidenceKind
    platform: MobilePlatform | None = None
    evidence_digest: Digest
    passed: bool

    @model_validator(mode="after")
    def platform_rule(self) -> Self:
        if self.kind in PLATFORM_EVIDENCE:
            if self.platform is None:
                raise ValueError("platform_required")
        elif self.platform is not None:
            raise ValueError("platform_not_allowed")
        return self


class MobileEvidenceManifest(Contract):
    """Hash-bound evidence set for one mobile scope."""

    scope_digest: Digest
    items: tuple[MobileEvidenceItem, ...] = Field(default=(), max_length=64)
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def unique(self) -> Self:
        pairs = [(item.kind, item.platform) for item in self.items]
        if len(pairs) != len(set(pairs)):
            raise ValueError("duplicate_evidence")
        return self

    def blocking_gaps(self) -> tuple[str, ...]:
        gaps: list[str] = []
        for kind in SUITE_EVIDENCE:
            if not any(
                item.kind == kind and item.platform is None and item.passed for item in self.items
            ):
                gaps.append(kind)
        for kind in PLATFORM_EVIDENCE:
            for platform in PLATFORMS:
                if not any(
                    item.kind == kind and item.platform == platform and item.passed
                    for item in self.items
                ):
                    gaps.append(f"{kind}:{platform}")
        return tuple(gaps)


class MobileReadinessDecision(Contract):
    """Fail-closed readiness result; publication is never authorized here."""

    ready: bool
    gaps: tuple[Text, ...] = Field(default=(), max_length=16)
    publication_requires_human_approval: Literal[True] = True
    publication_authorized: Literal[False] = False
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False


class AppStorePublicationGate(Contract):
    """Separate explicit human approval for app-store publication."""

    platform: MobilePlatform
    publication_requested: bool
    human_approval_digest: Digest | None = None
    approved: bool = False
    publication_authorized: Literal[False] = False
    release_authorized: Literal[False] = False
    stage17_authorized: Literal[False] = False
    production_authorized: Literal[False] = False

    @model_validator(mode="after")
    def gated(self) -> Self:
        if self.approved and (not self.publication_requested or self.human_approval_digest is None):
            raise ValueError("publication_approval_missing")
        return self


def evaluate_mobile_readiness(
    scope: MobileScopeRecord, manifest: MobileEvidenceManifest
) -> MobileReadinessDecision:
    """Combine scope parity and evidence completeness into one blocked/ready result."""
    gaps: list[str] = []
    if not scope.scope_approved:
        gaps.append("mobile_scope_not_approved")
    if not scope.parity_complete():
        gaps.append("platform_parity_incomplete")
    if manifest.scope_digest != scope.digest():
        gaps.append("scope_binding_mismatch")
    gaps.extend(manifest.blocking_gaps())
    return MobileReadinessDecision(ready=not gaps, gaps=tuple(gaps))


def publication_gate(
    platform: MobilePlatform, *, human_approval_digest: str | None = None
) -> AppStorePublicationGate:
    """Build the publication gate; approval requires an explicit human digest."""
    return AppStorePublicationGate(
        platform=platform,
        publication_requested=True,
        human_approval_digest=human_approval_digest,
        approved=human_approval_digest is not None,
    )


__all__ = [
    "CONTROL_GATES",
    "PLATFORM_EVIDENCE",
    "SUITE_EVIDENCE",
    "AppStorePublicationGate",
    "MobileEvidenceItem",
    "MobileEvidenceKind",
    "MobileEvidenceManifest",
    "MobileReadinessDecision",
    "evaluate_mobile_readiness",
    "publication_gate",
]
