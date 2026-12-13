"""Deterministic Stage 13 authentication and signed REA fixtures."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from astra_coder.config import Settings, load_settings
from test_git_safety import make_repo

REPO_ROOT = Path(__file__).resolve().parents[1]
APPROVER_ID = "ops-1"
ADMIN_ID = "admin"

TOKENS = {
    "admin-token": {"actor_id": ADMIN_ID, "role": "admin"},
    "operator-token": {"actor_id": "operator-1", "role": "operator"},
    "reviewer-token": {"actor_id": "reviewer", "role": "reviewer"},
    "viewer-token": {"actor_id": "viewer", "role": "viewer"},
    "developer-token": {"actor_id": "dev", "role": "developer"},
}


def stage13_settings(tmp_path: Path, rea_root: Path) -> Settings:
    return load_settings(
        {
            "ASTRA_DATABASE_URL": f"sqlite:///{tmp_path / 'stage13.sqlite3'}",
            "ASTRA_REPO_ROOT": str(rea_root),
            "ASTRA_AUTH_MODE": "tokens",
            "ASTRA_AUTH_TOKENS": json.dumps(TOKENS),
            "ASTRA_AUDIT_LEDGER_PATH": str(tmp_path / "audit-ledger.sqlite3"),
            "ASTRA_COST_AUDIT_PATH": str(tmp_path / "cost-audit.json"),
        }
    )


def build_stage13_fixture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Settings, Path, Path]:
    rea_root = _build_rea_root(tmp_path, monkeypatch)
    repo_root = make_repo(rea_root)
    return stage13_settings(tmp_path, rea_root), rea_root, repo_root


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def _build_rea_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    root = tmp_path / "rea"
    root.mkdir()
    for name in ("authorization.json", "license-check.json", "rea-input-manifest.json"):
        (root / name).write_text((REPO_ROOT / name).read_text(encoding="utf-8"), encoding="utf-8")
    for relative in (
        "src/astra_coder/license/__init__.py",
        "src/astra_coder/license/resolve_reference.py",
        "src/astra_coder/license/verify_digest.py",
        "src/astra_coder/license/decision.py",
        "reports/sbom-requirements.txt",
    ):
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((REPO_ROOT / relative).read_bytes())

    private_key = Ed25519PrivateKey.generate()
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    keys_path = tmp_path / "trusted-keys.json"
    _write_json(
        keys_path,
        {
            "keys": {
                "test-key-01": {
                    "public_key_pem": public_pem.decode("ascii"),
                    "status": "ACTIVE",
                }
            }
        },
    )
    monkeypatch.setenv("ASTRA_REA_TRUSTED_KEYS_PATH", str(keys_path))

    auth_path = root / "authorization.json"
    auth = json.loads(auth_path.read_text(encoding="utf-8"))
    payload = {key: value for key, value in auth.items() if key != "signature"}
    signature = private_key.sign(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    auth["signature"] = {
        "algorithm": "Ed25519",
        "key_id": "test-key-01",
        "signature_base64": base64.b64encode(signature).decode("ascii"),
    }
    _write_json(auth_path, auth)

    manifest_path = root / "rea-input-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for item in manifest.get("inputs") or []:
        relative = item.get("source_path_or_uri")
        if isinstance(relative, str) and (root / relative).is_file():
            item["sha256"] = hashlib.sha256((root / relative).read_bytes()).hexdigest()
    manifest["authorization_reference"]["sha256"] = hashlib.sha256(
        auth_path.read_bytes()
    ).hexdigest()
    manifest["license_reference"]["sha256"] = hashlib.sha256(
        (root / "license-check.json").read_bytes()
    ).hexdigest()
    _write_json(manifest_path, manifest)

    authorization_id = auth["authorization"]["authorization_id"]
    artifact_sha = hashlib.sha256(auth_path.read_bytes()).hexdigest()
    entry = {
        "role": "HUMAN_APPROVER",
        "status": "ACTIVE",
        "allowed_actions": ["APPROVE_STAGE_05B", "RUN_REA_EXECUTION"],
        "authorization_id": authorization_id,
        "artifact_sha256": artifact_sha,
    }
    approvers_path = tmp_path / "trusted-approvers.json"
    _write_json(
        approvers_path,
        {"approvers": {APPROVER_ID: entry, ADMIN_ID: dict(entry)}},
    )
    monkeypatch.setenv("ASTRA_REA_APPROVER_REGISTRY_PATH", str(approvers_path))
    return root
