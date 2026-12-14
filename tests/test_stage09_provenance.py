import json
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from astra_coder.role_review import IndependentReviewer
from astra_coder.role_signing import SignedCode, SignedPlan


def test_same_signing_key_denied():
    key = Ed25519PrivateKey.generate()
    plan = SignedPlan.sign(json.dumps({"replacement": "answer = 42"}), key)
    code = SignedCode.sign("answer = 42", plan, key)
    assert not IndependentReviewer(key.public_key(), key.public_key()).verify(plan, code)


@pytest.mark.parametrize("tamper", ["none", "plan", "code", "reference", "key"])
def test_independent_signed_review(tamper, monkeypatch):
    architect = Ed25519PrivateKey.generate()
    editor = Ed25519PrivateKey.generate()
    plan = SignedPlan.sign(json.dumps({"replacement": "answer = 42"}), architect)
    code = SignedCode.sign("answer = 42", plan, editor)
    reviewer = IndependentReviewer(architect.public_key(), editor.public_key())
    monkeypatch.setenv("PYTHONPATH", "/editor/injected")
    monkeypatch.setenv("ASTRA_EDITOR_APPROVE", "true")
    if tamper == "plan":
        plan = replace(plan, payload=json.dumps({"replacement": "answer = 0"}))
    elif tamper == "code":
        code = replace(code, code="answer = 0")
    elif tamper == "reference":
        code = replace(code, plan_signature="forged")
    elif tamper == "key":
        reviewer = IndependentReviewer(
            Ed25519PrivateKey.generate().public_key(), editor.public_key()
        )
    assert reviewer.verify(plan, code) is (tamper == "none")


def test_editor_globals_do_not_reach_reviewer(monkeypatch):
    import astra_coder.role_signing as signing

    architect = Ed25519PrivateKey.generate()
    editor = Ed25519PrivateKey.generate()
    plan = SignedPlan.sign(json.dumps({"replacement": "x = 1"}), architect)
    code = replace(SignedCode.sign("x = 1", plan, editor), code="x = 2")
    monkeypatch.setattr(signing.SignedCode, "verify", lambda *args: None)
    reviewer = IndependentReviewer(architect.public_key(), editor.public_key())
    assert not reviewer.verify(plan, code)
