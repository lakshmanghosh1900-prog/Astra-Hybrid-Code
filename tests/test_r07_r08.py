"""Containment and nested diagnostic redaction regression checks."""

import pytest

from astra_coder.persistence import AuditLog
from astra_coder.tools import PathGuard, ToolError


def test_parent_traversal_rejected_even_when_normalized_inside(tmp_path):
    (tmp_path / "child").mkdir()
    with pytest.raises(ToolError, match="traversal"):
        PathGuard(tmp_path).resolve("child/../target", allow_missing=True)
    assert PathGuard(tmp_path).resolve("target", allow_missing=True) == tmp_path / "target"


def test_nested_diagnostic_credentials_redacted():
    credential = "Bearer " + "synthetic_fixture_credential"
    value = {"diagnostic": ({"error": credential},)}
    safe = AuditLog._redact(value)
    assert credential not in str(safe)
    assert safe == {"diagnostic": [{"error": "[REDACTED]"}]}
