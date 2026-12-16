"""Build and verify W9.5 evidence without granting release authority.

The tool never signs, never holds key material and never authorizes release,
Stage 17 or production. A manifest can be sealed from a pending sign-off
request; a target attestation is accepted only together with an out-of-band
Ed25519 sign-off verification from an external trust registry, an executed and
independently verified rollback record, and host-collected observations.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from astra_coder.pre_release_attestation import (
    AttestationError,
    TargetAttestation,
    verify_pre_release_target,
)
from astra_coder.release_evidence import (
    AuditReference,
    EvidenceError,
    GitAnchor,
    RollbackExecutionRecord,
    audit_reference_status,
    build_evidence_manifest,
    build_rollback_planning,
    evaluate_rollback_gate,
    read_evidence_manifest,
    verify_evidence_manifest,
    verify_manifest_against_request,
    write_evidence_manifest,
)
from astra_coder.release_readiness import ReleaseSignOffRequest
from astra_coder.sign_off_attestation import (
    NonceReplayStore,
    SignOffAttestation,
    SignOffError,
    SignOffVerification,
    load_signer_registry,
    verify_sign_off_attestation,
)

_EXIT_BLOCKED = 1
_EXIT_INVALID = 2
_MAX_INPUT_BYTES = 1_000_000


class CommandError(Exception):
    """A command input was missing, malformed or too large."""


def _read_text(path: Path) -> str:
    if not path.is_file() or path.stat().st_size > _MAX_INPUT_BYTES:
        raise CommandError(f"unreadable or oversized JSON document: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CommandError(f"invalid JSON document: {path} ({type(exc).__name__})") from exc


def _load_request(path: Path) -> ReleaseSignOffRequest:
    try:
        return ReleaseSignOffRequest.model_validate_json(_read_text(path))
    except ValueError as exc:
        raise CommandError(f"invalid sign-off request: {type(exc).__name__}") from exc


def _load_attestation(path: Path) -> TargetAttestation:
    try:
        return TargetAttestation.model_validate_json(_read_text(path))
    except ValueError as exc:
        raise CommandError(f"invalid target attestation: {type(exc).__name__}") from exc


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def build_command(args: argparse.Namespace) -> int:
    request = _load_request(Path(args.request))
    audit_reference = None
    if args.audit_binding:
        audit_reference = AuditReference(
            binding_digest=args.audit_binding,
            note=args.audit_note
            or "Recorded by the independent read-only audit; source payload was not retained.",
        )
    manifest = build_evidence_manifest(
        request,
        root=Path(args.root),
        asset_paths=tuple(args.asset),
        snapshot_anchor=GitAnchor(ref=args.anchor_ref, commit=args.anchor_commit),
        audit_reference=audit_reference,
    )
    write_evidence_manifest(Path(args.out), manifest)
    _emit(
        {
            "manifest": str(Path(args.out)),
            "manifest_digest": manifest.manifest_digest,
            "binding_digest": manifest.digests.binding_digest,
            "audit_reference_status": audit_reference_status(manifest),
            "release_authorized": manifest.release_authorized,
            "stage17_authorized": manifest.stage17_authorized,
            "production_authorized": manifest.production_authorized,
        }
    )
    return 0


def verify_command(args: argparse.Namespace) -> int:
    manifest = read_evidence_manifest(Path(args.manifest))
    verified = verify_evidence_manifest(
        manifest,
        root=Path(args.root),
        anchor_present=not args.anchor_absent,
    )
    _emit(
        {
            "manifest_digest": verified.manifest_digest,
            "audit_reference_status": audit_reference_status(verified),
            "release_authorized": verified.release_authorized,
            "stage17_authorized": verified.stage17_authorized,
            "production_authorized": verified.production_authorized,
        }
    )
    return 0


def verify_request_command(args: argparse.Namespace) -> int:
    manifest = read_evidence_manifest(Path(args.manifest))
    request = _load_request(Path(args.request))
    verified = verify_manifest_against_request(manifest, request)
    _emit(
        {
            "request_digest": verified.request_digest,
            "binding_digest": verified.digests.binding_digest,
            "release_authorized": verified.release_authorized,
        }
    )
    return 0


def audit_status_command(args: argparse.Namespace) -> int:
    manifest = read_evidence_manifest(Path(args.manifest))
    status = audit_reference_status(manifest)
    _emit(
        {
            "audit_reference_status": status,
            "manifest_binding_digest": manifest.digests.binding_digest,
            "audit_reference_digest": (
                manifest.audit_reference.binding_digest
                if manifest.audit_reference is not None
                else None
            ),
            "release_authorized": False,
        }
    )
    return 0 if status in {"match", "absent"} else _EXIT_BLOCKED


def _verify_sign_off(
    args: argparse.Namespace, request: ReleaseSignOffRequest, now: datetime
) -> SignOffVerification | None:
    if not args.sign_off:
        return None
    if not args.nonce_db:
        raise CommandError("sign-off verification requires --nonce-db")
    attestation = SignOffAttestation.model_validate_json(_read_text(Path(args.sign_off)))
    try:
        signers = load_signer_registry(args.trust, repo_root=Path(args.repo_root))
    except SignOffError as exc:
        print(f"sign-off trust registry rejected: {exc}", file=sys.stderr)
        return None
    store = NonceReplayStore(args.nonce_db)
    try:
        return verify_sign_off_attestation(
            attestation, request, signers=signers, replay_store=store, now=now
        )
    except SignOffError as exc:
        print(f"sign-off verification rejected: {exc}", file=sys.stderr)
        return None
    finally:
        store.close()


def verify_target_command(args: argparse.Namespace) -> int:
    request = _load_request(Path(args.request))
    attestation = _load_attestation(Path(args.attestation))
    reference = datetime.now(UTC)
    verification = _verify_sign_off(args, request, reference)
    planning = build_rollback_planning(
        request,
        snapshot_anchor=GitAnchor(ref=args.anchor_ref, commit=args.anchor_commit),
    )
    execution = None
    if args.rollback_execution:
        try:
            execution = RollbackExecutionRecord.model_validate_json(
                _read_text(Path(args.rollback_execution))
            )
        except ValueError as exc:
            raise CommandError(f"invalid rollback execution record: {type(exc).__name__}") from exc
    rollback_gate = evaluate_rollback_gate(request, planning, execution, now=reference)
    result = verify_pre_release_target(
        attestation,
        expected_branch=args.branch,
        expected_target=args.release_target,
        expected_base_anchor=args.base_anchor,
        expected_release_commit=args.release_commit,
        expected_binding_digest=request.binding_digest,
        signature_verification=verification,
        rollback_gate_status=rollback_gate.status,
        now=reference,
        max_age_seconds=args.max_age_seconds,
    )
    _emit(
        {
            "allowed": result.allowed,
            "checks": result.checks,
            "blocking_reasons": list(result.blocking_reasons),
            "rollback_gate": rollback_gate.status,
            "evaluated_at": result.evaluated_at,
            "release_authorized": result.release_authorized,
            "stage17_authorized": result.stage17_authorized,
            "production_authorized": result.production_authorized,
        }
    )
    return 0 if result.allowed else _EXIT_BLOCKED


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    build = subparsers.add_parser("build", help="Seal a canonical evidence manifest")
    build.add_argument("--request", required=True, help="Pending sign-off request JSON")
    build.add_argument("--root", required=True, help="Repository root used for asset hashes")
    build.add_argument("--asset", action="append", required=True, help="Repo-relative asset path")
    build.add_argument("--anchor-ref", default="w7-baseline-safety-snapshot")
    build.add_argument("--anchor-commit", required=True)
    build.add_argument("--out", required=True)
    build.add_argument("--audit-binding", help="Non-authoritative audit-observed binding digest")
    build.add_argument("--audit-note")
    build.set_defaults(handler=build_command)

    verify = subparsers.add_parser("verify", help="Recompute manifest digests and asset hashes")
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--root", required=True)
    verify.add_argument("--anchor-absent", action="store_true")
    verify.set_defaults(handler=verify_command)

    verify_request = subparsers.add_parser(
        "verify-request", help="Bind a manifest to its sign-off request"
    )
    verify_request.add_argument("--manifest", required=True)
    verify_request.add_argument("--request", required=True)
    verify_request.set_defaults(handler=verify_request_command)

    audit_status = subparsers.add_parser(
        "audit-status", help="Report audit reference drift without trusting it"
    )
    audit_status.add_argument("--manifest", required=True)
    audit_status.set_defaults(handler=audit_status_command)

    target = subparsers.add_parser(
        "verify-target", help="Verify independent local, remote and deployment attestation"
    )
    target.add_argument("--request", required=True)
    target.add_argument("--attestation", required=True)
    target.add_argument("--branch", required=True)
    target.add_argument("--release-target", required=True)
    target.add_argument("--base-anchor", required=True)
    target.add_argument("--release-commit", required=True)
    target.add_argument("--anchor-ref", default="w7-baseline-safety-snapshot")
    target.add_argument("--anchor-commit", required=True)
    target.add_argument("--max-age-seconds", type=int, default=300)
    target.add_argument("--sign-off", help="Out-of-band Ed25519 sign-off attestation JSON")
    target.add_argument("--trust", help="External signer registry path")
    target.add_argument("--repo-root", default=".", help="Repo root rejecting in-repo trust stores")
    target.add_argument("--nonce-db", help="Durable replay store path")
    target.add_argument("--rollback-execution", help="Executed rollback record JSON")
    target.set_defaults(handler=verify_target_command)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (CommandError, EvidenceError, AttestationError, ValueError, OSError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return _EXIT_INVALID


if __name__ == "__main__":
    raise SystemExit(main())
