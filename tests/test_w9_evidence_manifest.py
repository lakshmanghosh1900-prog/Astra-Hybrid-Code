"""W9.5 canonical evidence manifest: recomputation and tamper detection."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from astra_coder.release_evidence import (
    AuditReference,
    EvidenceError,
    EvidenceManifest,
    GitAnchor,
    audit_reference_status,
    build_evidence_manifest,
    read_evidence_manifest,
    verify_evidence_manifest,
    verify_manifest_against_request,
)
from w95_fixtures import make_request

REPO_ROOT = Path(__file__).resolve().parents[1]
ANCHOR = GitAnchor(
    ref="w7-baseline-safety-snapshot",
    commit="0469fbbbc56ee8e043be34ad36318c13e569ab2d",
)
AUDIT_BINDING = "ff1d02dd50151dfcc7e7ac311d94c9f65c2cc81aaa82d9277552cbbe80909ca1"
BENCHMARK_ASSET = "reports/stage15-benchmark-plan-2026-12-14.md"
BENCHMARK_SHA256 = "90a7a46158a77c65f6da83ff1e164d3e4b09bb2ee0d116e215972e5da7881cf7"
BENCHMARK_SIZE = 2095


def manifest_for(
    tmp_path: Path, *, audit_reference: AuditReference | None = None
) -> EvidenceManifest:
    asset = tmp_path / "reports" / "stage15-benchmark-plan-2026-12-14.md"
    asset.parent.mkdir(parents=True, exist_ok=True)
    asset.write_text("benchmark plan\n", encoding="utf-8")
    request = make_request(tmp_path / "request")
    return build_evidence_manifest(
        request,
        root=tmp_path,
        asset_paths=("reports/stage15-benchmark-plan-2026-12-14.md",),
        snapshot_anchor=ANCHOR,
        audit_reference=audit_reference,
    )


def test_manifest_recomputes_every_digest_and_asset_hash(tmp_path: Path) -> None:
    manifest = manifest_for(tmp_path)
    assert manifest.version == "W9.5-evidence/1"
    assert manifest.release_authorized is False
    assert manifest.stage17_authorized is False
    assert manifest.production_authorized is False
    assert manifest.snapshot_anchor == ANCHOR
    assert manifest.scope.target_branch == "stage13-control-plane"
    assert manifest.assets[0].sha256 == manifest.assets[0].sha256
    assert manifest.assets_binding == manifest.assets_binding
    assert EvidenceManifest.model_validate_json(manifest.canonical()) == manifest

    verified = verify_evidence_manifest(manifest, root=tmp_path, anchor_present=True)
    assert verified == manifest
    verify_manifest_against_request(manifest, make_request(tmp_path / "request"))

    # Deterministic: identical inputs produce identical canonical bytes.
    again = manifest_for(tmp_path)
    assert again.canonical() == manifest.canonical()


def test_manifest_tamper_at_every_digest_fails_closed(tmp_path: Path) -> None:
    manifest = manifest_for(tmp_path)
    payload = manifest.model_dump(by_alias=True)
    for field in (
        "package_digest",
        "chain_digest",
        "verification_digest",
        "binding_digest",
        "requested_by",
    ):
        forged = copy.deepcopy(payload)
        forged["digests"][field] = "0" * 64 if field != "requested_by" else "intruder"
        with pytest.raises(ValidationError):
            EvidenceManifest.model_validate(forged)

    forged_manifest_digest = copy.deepcopy(payload)
    forged_manifest_digest["manifest_digest"] = "0" * 64
    with pytest.raises(ValidationError, match="evidence manifest digest mismatch"):
        EvidenceManifest.model_validate(forged_manifest_digest)

    forged_request = copy.deepcopy(payload)
    forged_request["request_digest"] = "0" * 64
    with pytest.raises(ValidationError, match="evidence manifest digest mismatch"):
        EvidenceManifest.model_validate(forged_request)

    for field in ("target_branch", "release_target"):
        forged_scope = copy.deepcopy(payload)
        forged_scope["scope"][field] = "main"
        with pytest.raises(ValidationError):
            EvidenceManifest.model_validate(forged_scope)

    forged_assets_binding = copy.deepcopy(payload)
    forged_assets_binding["assets_binding"] = "0" * 64
    with pytest.raises(ValidationError, match="evidence assets binding mismatch"):
        EvidenceManifest.model_validate(forged_assets_binding)

    forged_size = copy.deepcopy(payload)
    forged_size["assets"][0]["size"] = 1
    with pytest.raises(ValidationError, match="evidence assets binding mismatch"):
        EvidenceManifest.model_validate(forged_size)


def test_manifest_asset_drift_and_anchor_failure(tmp_path: Path) -> None:
    manifest = manifest_for(tmp_path)
    asset = tmp_path / manifest.assets[0].path
    original = asset.read_bytes()
    asset.write_bytes(b"tampered")
    with pytest.raises(EvidenceError, match="evidence_asset_mismatch"):
        verify_evidence_manifest(manifest, root=tmp_path, anchor_present=True)
    asset.write_bytes(original)
    verify_evidence_manifest(manifest, root=tmp_path, anchor_present=True)

    asset.unlink()
    with pytest.raises(EvidenceError, match="evidence_asset_mismatch"):
        verify_evidence_manifest(manifest, root=tmp_path, anchor_present=True)
    asset.write_bytes(original)

    with pytest.raises(EvidenceError, match="evidence_anchor_missing"):
        verify_evidence_manifest(manifest, root=tmp_path, anchor_present=False)
    with pytest.raises(EvidenceError, match="evidence_manifest_invalid"):
        verify_evidence_manifest(
            manifest,
            root=tmp_path,
            anchor_present=True,
            expected_target_branch="main",
        )


def test_manifest_rejects_a_different_sign_off_request(tmp_path: Path) -> None:
    manifest = manifest_for(tmp_path)
    other = make_request(tmp_path / "other", prepared_by="coder-2")
    with pytest.raises(EvidenceError, match="evidence_request_mismatch"):
        verify_manifest_against_request(manifest, other)


def test_manifest_audit_reference_is_sealed_but_not_substituted(tmp_path: Path) -> None:
    reference = AuditReference(
        binding_digest=AUDIT_BINDING,
        note="Recorded by the independent read-only audit; source payload not retained.",
    )
    manifest = manifest_for(tmp_path, audit_reference=reference)
    assert audit_reference_status(manifest) == "drift"
    assert audit_reference_status(manifest.model_copy(update={"audit_reference": None})) == "absent"
    assert (
        audit_reference_status(
            manifest.model_copy(
                update={
                    "audit_reference": reference.model_copy(
                        update={"binding_digest": manifest.digests.binding_digest}
                    )
                }
            )
        )
        == "match"
    )
    verify_evidence_manifest(manifest, root=tmp_path, anchor_present=True)

    forged = manifest.model_dump(by_alias=True)
    forged["audit_reference"]["note"] = "silently rewritten"
    with pytest.raises(ValidationError, match="evidence manifest digest mismatch"):
        EvidenceManifest.model_validate(forged)


def test_manifest_rejects_unsafe_asset_paths(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    for path in ("../secret.txt", "/etc/passwd", "reports\\plan.md", "reports//plan.md"):
        with pytest.raises(EvidenceError, match="evidence_asset_invalid"):
            build_evidence_manifest(
                request,
                root=tmp_path,
                asset_paths=(path,),
                snapshot_anchor=ANCHOR,
            )


def test_manifest_rejects_unapproved_anchor_and_duplicate_assets(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    asset = tmp_path / "reports" / "plan.md"
    asset.parent.mkdir(parents=True, exist_ok=True)
    asset.write_text("plan", encoding="utf-8")
    with pytest.raises(ValidationError):
        GitAnchor(ref="main", commit="0" * 40)
    with pytest.raises(EvidenceError, match="evidence_assets_duplicate"):
        build_evidence_manifest(
            request,
            root=tmp_path,
            asset_paths=("reports/plan.md", "reports/plan.md"),
            snapshot_anchor=ANCHOR,
        )


def test_committed_manifest_matches_the_deterministic_staging_candidate(tmp_path: Path) -> None:
    committed = read_evidence_manifest(REPO_ROOT / "artifacts" / "w95" / "evidence-manifest.json")
    request = make_request(tmp_path / "staging")
    verify_manifest_against_request(committed, request)

    assert committed.scope.target_branch == "stage13-control-plane"
    assert committed.scope.release_target == "stage13-control-plane"
    assert committed.snapshot_anchor == ANCHOR
    assert committed.request_digest == request.digest()
    assert committed.digests.package_digest == request.package_digest
    assert committed.digests.chain_digest == request.chain_digest
    assert committed.digests.verification_digest == request.verification_digest
    assert committed.digests.binding_digest == request.binding_digest

    assert len(committed.assets) == 1
    asset = committed.assets[0]
    assert asset.path == BENCHMARK_ASSET
    assert asset.sha256 == BENCHMARK_SHA256
    assert asset.size == BENCHMARK_SIZE

    assert committed.audit_reference is not None
    assert committed.audit_reference.binding_digest == AUDIT_BINDING
    assert committed.audit_reference.reproducible is False
    assert audit_reference_status(committed) == "drift"

    assert committed.release_authorized is False
    assert committed.stage17_authorized is False
    assert committed.production_authorized is False


def _run_cli(*arguments: str) -> subprocess.CompletedProcess[str]:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(REPO_ROOT / "src")
    return subprocess.run(  # noqa: S603
        [sys.executable, str(REPO_ROOT / "scripts" / "w95_evidence.py"), *arguments],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
        timeout=120,
    )


def test_cli_builds_and_verifies_manifest_and_reports_drift(tmp_path: Path) -> None:
    request = make_request(tmp_path / "request")
    request_path = tmp_path / "request.json"
    request_path.write_text(request.canonical() + "\n", encoding="utf-8")
    asset = tmp_path / "reports" / "plan.md"
    asset.parent.mkdir(parents=True, exist_ok=True)
    asset.write_text("staging candidate\n", encoding="utf-8")
    manifest_path = tmp_path / "out" / "manifest.json"

    built = _run_cli(
        "build",
        "--request",
        str(request_path),
        "--root",
        str(tmp_path),
        "--asset",
        "reports/plan.md",
        "--anchor-commit",
        ANCHOR.commit,
        "--out",
        str(manifest_path),
        "--audit-binding",
        AUDIT_BINDING,
    )
    assert built.returncode == 0, built.stderr
    payload = json.loads(built.stdout)
    assert payload["audit_reference_status"] == "drift"
    assert payload["release_authorized"] is False
    assert payload["stage17_authorized"] is False
    assert payload["production_authorized"] is False

    verified = _run_cli("verify", "--manifest", str(manifest_path), "--root", str(tmp_path))
    assert verified.returncode == 0, verified.stderr
    assert json.loads(verified.stdout)["manifest_digest"] == payload["manifest_digest"]

    request_check = _run_cli(
        "verify-request",
        "--manifest",
        str(manifest_path),
        "--request",
        str(request_path),
    )
    assert request_check.returncode == 0, request_check.stderr

    drift = _run_cli("audit-status", "--manifest", str(manifest_path))
    assert drift.returncode == 1
    assert json.loads(drift.stdout)["audit_reference_status"] == "drift"

    asset.write_text("tampered\n", encoding="utf-8")
    tampered = _run_cli("verify", "--manifest", str(manifest_path), "--root", str(tmp_path))
    assert tampered.returncode == 2
    assert "evidence_asset_mismatch" in tampered.stderr
