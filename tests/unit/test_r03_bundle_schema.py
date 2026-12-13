import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from test_stage07_hybrid import case  # noqa: F401, F811

from astra_coder import hybrid_skill as skill


def test_bundle_schema_roundtrip(case: dict) -> None:  # noqa: F811
    digest = skill.execution_bundle_digest(case["plan"], case["request"])
    assert len(digest) == 64
    assert digest == skill.execution_bundle_digest(case["plan"], case["request"])
    for name in ("authorization", "rea-input-manifest"):
        schema = json.loads(Path(f"docs/schemas/{name}.schema.json").read_text())
        validator = Draft202012Validator(schema["properties"]["bundle_sha256"])
        validator.validate(digest)
        for bad in (None, "", "A" * 64, "g" * 64, digest[:-1]):
            assert list(validator.iter_errors(bad))
    skill.execute_patch(**case)


@pytest.mark.parametrize("digest", [None, "", "A" * 64, "g" * 64, "a" * 63, "a" * 64])
def test_invalid_bundle_binding_rejected(case: dict, digest: str | None) -> None:  # noqa: F811
    path = case["repo_root"] / "authorization.json"
    data = json.loads(path.read_text())
    if digest is None:
        data.pop("bundle_sha256")
    else:
        data["bundle_sha256"] = digest
    path.write_text(json.dumps(data))
    with pytest.raises(PermissionError):
        skill.execute_patch(**case)
    assert (case["repo_root"] / "sample.txt").read_bytes() == b"old\n"


def test_strict_artifact_schema_accepts_binding_rejects_extra_fields() -> None:
    for name in ("authorization", "rea-input-manifest"):
        schema = json.loads(Path(f"docs/schemas/{name}.schema.json").read_text())
        validator = Draft202012Validator(schema)
        payload = json.loads(Path(f"{name}.json").read_text(encoding="utf-8"))
        payload["bundle_sha256"] = "a" * 64
        assert not list(validator.iter_errors(payload)), "artifact schema rejected declared binding"
        payload["unexpected_bundle_field"] = True
        assert list(validator.iter_errors(payload)), "unknown fields must fail closed"
