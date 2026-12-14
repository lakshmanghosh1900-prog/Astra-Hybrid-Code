"""Local conservative token accounting and security-preserving context reuse."""

import hashlib
import hmac
import json
import secrets
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from decimal import Decimal
from pathlib import Path
from threading import Lock

from .rea.receipt import append_audit_event


def tokens(text: str) -> int:
    """Conservative UTF-8 byte estimate; not a provider tokenizer billing claim."""
    return len(text.encode("utf-8"))


class BudgetExceeded(PermissionError):
    """Human Sovereign Root approval required for a new budget."""


@dataclass(frozen=True)
class CostRecord:
    model: str
    prompt_tokens: int
    completion_tokens: int
    estimated_cost: str
    signature: str


class CostTracker:
    def __init__(
        self,
        audit: Path,
        model: str,
        prompt_rate: Decimal,
        completion_rate: Decimal,
        max_tokens: int,
        max_cost: Decimal,
    ):
        if (
            not model
            or type(max_tokens) is not int
            or max_tokens <= 0
            or any(not n.is_finite() or n < 0 for n in (prompt_rate, completion_rate, max_cost))
        ):
            raise ValueError("invalid accounting policy")
        self.audit, self.model = audit, model
        self.prompt_rate, self.completion_rate = prompt_rate, completion_rate
        self.max_tokens, self.max_cost = max_tokens, max_cost
        self._tokens, self._cost = 0, Decimal(0)
        self._key = secrets.token_bytes(32)
        self._lock = Lock()

    def _sign(self, record: CostRecord) -> str:
        payload = asdict(record)
        del payload["signature"]
        return hmac.new(
            self._key, json.dumps(payload, sort_keys=True).encode(), hashlib.sha256
        ).hexdigest()

    def verify(self, record: CostRecord) -> None:
        if not hmac.compare_digest(record.signature, self._sign(record)):
            raise PermissionError("tampered cost record")

    def record(self, prompt: str, completion: str) -> CostRecord:
        p, c = tokens(prompt), tokens(completion)
        cost = (p * self.prompt_rate + c * self.completion_rate) / Decimal(1000000)
        with self._lock:
            exceeded = self._tokens + p + c > self.max_tokens or self._cost + cost > self.max_cost
            record = CostRecord(self.model, p, c, str(cost), "")
            record = CostRecord(self.model, p, c, str(cost), self._sign(record))
            append_audit_event(
                self.audit,
                event_id=uuid.uuid4().hex,
                event_type="STAGE11_COST",
                actor_type="SYSTEM_VERIFIER",
                actor_identity="cost-tracker",
                authorization_id=None,
                decision="REJECTED" if exceeded else "APPROVED",
                evidence_reference=json.dumps(asdict(record), sort_keys=True),
            )
            if exceeded:
                raise BudgetExceeded("Human Sovereign Root approval required: budget exceeded")
            self._tokens += p + c
            self._cost += cost
            return record


@dataclass(frozen=True)
class SecurityContext:
    plan: str
    signature: str
    authorization: str
    role_boundary: str

    def validate(self) -> None:
        if not all(asdict(self).values()):
            raise PermissionError("security artifacts cannot be omitted")


@dataclass(frozen=True)
class OptimizedContext:
    security: SecurityContext
    history: tuple[str, ...]


class ContextOptimizer:
    def __init__(self, security: SecurityContext):
        security.validate()
        self._security = security

    def compact(
        self, history: tuple[str, ...], budget: int, summarize: Callable[[tuple[str, ...]], str]
    ) -> OptimizedContext:
        critical = json.dumps(asdict(self._security), sort_keys=True)
        remaining = budget - tokens(critical)
        if remaining < 0:
            raise BudgetExceeded("security artifacts exceed context budget")
        kept: list[str] = []
        split = len(history)
        for index in range(len(history) - 1, -1, -1):
            if tokens(history[index]) > remaining:
                break
            kept.insert(0, history[index])
            remaining -= tokens(history[index])
            split = index
        if split:
            summary = summarize(history[:split])
            if tokens(summary) <= remaining:
                kept.insert(0, summary)
        return OptimizedContext(self._security, tuple(kept))

    def validate(self, context: OptimizedContext) -> None:
        if context.security != self._security:
            raise PermissionError("security context changed or summarized")


@dataclass(frozen=True)
class CacheInputs:
    """Live dependencies of a repository-backed cache, evaluated on every access."""

    files: tuple[Path, ...]
    manifest: Path
    routing_policy: Callable[[], object]
    tenant: str

    def digest(self) -> str:
        if not self.tenant.strip():
            raise PermissionError("missing cache tenant")
        hashes = []
        for path in (self.manifest, *sorted(set(self.files))):
            if path.is_symlink() or not path.is_file():
                raise PermissionError("unavailable cache input")
            with path.open("rb") as stream:
                hashes.append(
                    (str(path.resolve()), hashlib.file_digest(stream, "sha256").hexdigest())
                )
        data = json.dumps(
            [self.tenant, hashes, self.routing_policy()], sort_keys=True, allow_nan=False
        )
        return hashlib.sha256(data.encode()).hexdigest()


class PrefixCache:
    def __init__(
        self, clock: Callable[[], float] = time.time, *, inputs: CacheInputs | None = None
    ):
        self.inputs = inputs
        self.clock = clock
        self._items: dict[str, tuple[str, float]] = {}

    @staticmethod
    def key(prompt: str, scope: SecurityContext, model: str) -> str:
        scope.validate()
        return hashlib.sha256(
            json.dumps([prompt, asdict(scope), model], sort_keys=True).encode()
        ).hexdigest()

    def _bound_key(self, prompt: str, scope: SecurityContext, model: str) -> str:
        return self.key(prompt, scope, model) + (self.inputs.digest() if self.inputs else "")

    def put(
        self,
        prompt: str,
        scope: SecurityContext,
        model: str,
        response: str,
        expires: float,
        authorize: Callable[[], bool],
    ) -> None:
        if not authorize() or not self.clock() < expires < float("inf"):
            raise PermissionError("cache authorization expired or denied")
        self._items[self._bound_key(prompt, scope, model)] = (response, expires)

    def get(
        self, prompt: str, scope: SecurityContext, model: str, authorize: Callable[[], bool]
    ) -> str | None:
        if not authorize():
            raise PermissionError("current RBAC denied cache reuse")
        item = self._items.get(self._bound_key(prompt, scope, model))
        if item is None:
            return None
        if self.clock() >= item[1]:
            raise PermissionError("cached response expired")
        return item[0]
