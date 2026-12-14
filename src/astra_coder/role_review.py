"""Fresh-interpreter verification with no inherited editor environment or objects."""

import json
import os
import subprocess
import sys
import tempfile
from dataclasses import asdict

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .role_signing import SignedCode, SignedPlan


class IndependentReviewer:
    def __init__(self, architect_key: Ed25519PublicKey, editor_key: Ed25519PublicKey):
        self.architect_key = architect_key
        self.editor_key = editor_key

    def verify(self, plan: SignedPlan, code: SignedCode) -> bool:
        if self.architect_key.public_bytes_raw() == self.editor_key.public_bytes_raw():
            return False

        def public(key: Ed25519PublicKey) -> str:
            return key.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ).hex()

        payload = json.dumps(
            {
                "plan": asdict(plan),
                "code": asdict(code),
                "architect": public(self.architect_key),
                "editor": public(self.editor_key),
            }
        )
        environment = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
        with tempfile.TemporaryDirectory(prefix="astra-review-") as directory:
            result = subprocess.run(  # noqa: S603
                [sys.executable, "-I", "-B", "-m", "astra_coder.role_review"],
                input=payload,
                text=True,
                capture_output=True,
                timeout=15,
                cwd=directory,
                env=environment,
                check=False,
            )
        return result.returncode == 0 and result.stdout.strip() == "APPROVED"


def main() -> None:
    try:
        data = json.loads(sys.stdin.read(1048577))
        plan = SignedPlan(**data["plan"])
        code = SignedCode(**data["code"])
        plan.verify(Ed25519PublicKey.from_public_bytes(bytes.fromhex(data["architect"])))
        code.verify(plan, Ed25519PublicKey.from_public_bytes(bytes.fromhex(data["editor"])))
        parsed = json.loads(plan.payload)
        # Declarative reviewer policy: exact signed requested result and valid Python.
        if code.code != parsed["replacement"]:
            raise ValueError("code does not satisfy signed plan")
        compile(code.code, "<stage09-review>", "exec")
    except Exception:
        raise SystemExit(1) from None
    print("APPROVED")


if __name__ == "__main__":
    main()
