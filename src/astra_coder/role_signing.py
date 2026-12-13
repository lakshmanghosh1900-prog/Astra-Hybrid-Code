"""Domain-separated, immutable Ed25519 plan and code provenance."""

import base64
import json
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical(domain: str, *values: str) -> bytes:
    return json.dumps([domain, *values], ensure_ascii=True, separators=(",", ":")).encode()


@dataclass(frozen=True)
class SignedPlan:
    payload: str
    signature: str

    @classmethod
    def sign(cls, payload: str, key: Ed25519PrivateKey) -> "SignedPlan":
        signature = key.sign(canonical("ASTRA_STAGE09_PLAN_V1", payload))
        return cls(payload, base64.b64encode(signature).decode())

    def verify(self, key: Ed25519PublicKey) -> None:
        key.verify(
            base64.b64decode(self.signature, validate=True),
            canonical("ASTRA_STAGE09_PLAN_V1", self.payload),
        )


@dataclass(frozen=True)
class SignedCode:
    code: str
    plan_signature: str
    signature: str

    @classmethod
    def sign(cls, code: str, plan: SignedPlan, key: Ed25519PrivateKey) -> "SignedCode":
        signature = key.sign(canonical("ASTRA_STAGE09_CODE_V1", plan.signature, code))
        return cls(code, plan.signature, base64.b64encode(signature).decode())

    def verify(self, plan: SignedPlan, key: Ed25519PublicKey) -> None:
        if self.plan_signature != plan.signature:
            raise ValueError("code references a different plan")
        key.verify(
            base64.b64decode(self.signature, validate=True),
            canonical("ASTRA_STAGE09_CODE_V1", plan.signature, self.code),
        )
