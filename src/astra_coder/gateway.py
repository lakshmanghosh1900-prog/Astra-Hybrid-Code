"""Model-agnostic local-first gateway with bounded retries and circuit breakers."""

from __future__ import annotations

import json
import math
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from functools import partial
from typing import Any, Protocol

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .call_bounds import BoundedCall, CallBusyError, finite_timeout
from .runtime import RiskTier
from .usage import MAX_COST, MAX_TOKENS, usage_error


class ModelTier(IntEnum):
    T0 = 0
    T1 = 1
    T2 = 2
    T3 = 3
    T4 = 4


class ProviderKind(StrEnum):
    OLLAMA = "ollama"
    OPENAI_COMPATIBLE = "openai_compatible"
    NVIDIA_NIM = "nvidia_nim"
    OPENROUTER = "openrouter"
    GROQ = "groq"


class ModelSpec(BaseModel):
    model_config = ConfigDict(frozen=True, allow_inf_nan=False)

    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)
    tier: ModelTier
    local: bool
    context_tokens: int = Field(default=32_000, gt=0)
    input_cost_per_1k: float = Field(default=0.0, ge=0.0, le=MAX_COST)
    output_cost_per_1k: float = Field(default=0.0, ge=0.0, le=MAX_COST)
    free_tier: bool = False
    paid_authorized: bool = False
    cascade_priority: int = 100
    api_key_env: str | None = None


class ModelRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    prompt: str = Field(min_length=1, max_length=1_000_000)
    risk: RiskTier = RiskTier.T1
    required_tier: ModelTier | None = None
    allow_remote: bool = True
    allow_paid_remote: bool = True
    max_output_tokens: int = Field(default=4_096, gt=0, le=1_000_000)


class ModelResponse(BaseModel):
    model_config = ConfigDict(frozen=True, allow_inf_nan=False, revalidate_instances="always")

    content: str
    provider: str
    model: str
    input_tokens: int = Field(default=0, ge=0, le=MAX_TOKENS, strict=True)
    output_tokens: int = Field(default=0, ge=0, le=MAX_TOKENS, strict=True)
    cost: float = Field(default=0.0, ge=0.0, le=MAX_COST, strict=True)
    usage_estimated: bool = False


class ProviderError(RuntimeError):
    """A provider failed; the gateway may try another eligible provider."""

    def __init__(self, message: str, *, retryable: bool = True) -> None:
        super().__init__(message)
        self.retryable = retryable


class ProviderAuthError(ProviderError):
    """Provider authentication failed; retrying cannot help."""

    def __init__(self, message: str = "provider authentication failed") -> None:
        super().__init__(message, retryable=False)


class GatewayUnavailable(RuntimeError):
    """No eligible provider returned a response."""


class NetworkAuthorizationRequired(GatewayUnavailable):
    """Raised when the production gateway is called without a network decision."""


def _post_json(
    client: httpx.Client,
    url: str,
    payload: dict[str, object],
    timeout: float,
    headers: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    with client.stream(
        "POST", url, json=payload, headers=headers, timeout=timeout, follow_redirects=False
    ) as response:
        status = response.status_code
        if status in (401, 403):
            raise ProviderAuthError()
        if 300 <= status < 500:
            raise ProviderError("provider rejected request", retryable=False)
        if status >= 500:
            raise ProviderError("provider server error")
        response.raise_for_status()
        body = bytearray()
        for chunk in response.iter_bytes():
            if time.monotonic() >= deadline:
                raise ProviderError("provider stream deadline exceeded", retryable=False)
            if len(chunk) > 2_000_000 - len(body):
                raise ProviderError("provider response limit exceeded", retryable=False)
            body.extend(chunk)
        data = json.loads(body)
        if not isinstance(data, dict):
            raise ValueError("provider response must be an object")
        return data


class Provider(Protocol):
    def complete(self, spec: ModelSpec, request: ModelRequest) -> ModelResponse: ...


class CascadePolicy(Protocol):
    """Structural contract implemented by ``free_cascade.FreeCascadePolicy``."""

    def effective_required_tier(
        self,
        risk: RiskTier,
        required_tier: ModelTier | None,
        classifier_tier: ModelTier | None = None,
    ) -> ModelTier: ...

    def order_candidates(self, specs: list[ModelSpec]) -> list[ModelSpec]: ...

    def skip_reason(
        self,
        spec: ModelSpec,
        request: ModelRequest,
        *,
        effective_tier: ModelTier,
        provider_configured: bool,
        breaker_open: bool,
    ) -> str | None: ...


class ModelRegistry:
    def __init__(self, specs: Iterable[ModelSpec] = ()) -> None:
        self._specs: dict[str, ModelSpec] = {}
        for spec in specs:
            self.register(spec)

    def register(self, spec: ModelSpec) -> None:
        if spec.provider == ProviderKind.OPENROUTER and not spec.model.endswith(":free"):
            if not (spec.paid_authorized and not spec.free_tier):
                raise ValueError("OpenRouter non-:free models require explicit paid authorization")
        self._specs[f"{spec.provider}/{spec.model}"] = spec

    def specs(self) -> tuple[ModelSpec, ...]:
        return tuple(self._specs.values())

    def get(self, provider: str, model: str) -> ModelSpec | None:
        return self._specs.get(f"{provider}/{model}")


class TaskClassifier:
    """Deterministic classifier; a model is not needed to choose a model."""

    def classify(self, prompt: str) -> ModelTier:
        lowered = prompt.lower()
        if any(word in lowered for word in ("security", "threat model", "vulnerability")):
            return ModelTier.T4
        if any(word in lowered for word in ("architecture", "redesign", "migration", "trade-off")):
            return ModelTier.T3
        if any(word in lowered for word in ("debug", "bug", "multi-file", "refactor")):
            return ModelTier.T2
        if any(word in lowered for word in ("implement", "write", "add", "fix")):
            return ModelTier.T1
        return ModelTier.T0


@dataclass(slots=True)
class CircuitBreaker:
    failure_threshold: int = 3
    recovery_seconds: float = 30.0
    clock: Callable[[], float] = time.monotonic
    failures: int = 0
    opened_until: float | None = None

    @property
    def open(self) -> bool:
        if self.opened_until is None:
            return False
        if self.clock() >= self.opened_until:
            self.opened_until = None
            self.failures = 0
            return False
        return True

    def record_success(self) -> None:
        self.failures = 0
        self.opened_until = None

    def record_failure(self) -> None:
        self.failures += 1
        if self.failures >= self.failure_threshold:
            self.opened_until = self.clock() + self.recovery_seconds


class CostMeter:
    def __init__(self) -> None:
        self.input_tokens = 0
        self.output_tokens = 0
        self.cost = 0.0

    def record(self, response: ModelResponse) -> None:
        ModelResponse.model_validate(response)
        error = usage_error(
            self.input_tokens + self.output_tokens + response.input_tokens + response.output_tokens,
            self.cost + response.cost,
        )
        if error:
            raise ProviderError("provider usage exceeds accounting bounds", retryable=False)
        self.input_tokens += response.input_tokens
        self.output_tokens += response.output_tokens
        self.cost += response.cost


class OllamaProvider:
    def __init__(
        self, base_url: str, client: httpx.Client | None = None, *, timeout: float = 30.0
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = finite_timeout(timeout)
        self._call = BoundedCall()
        self._client = client or httpx.Client(timeout=timeout, trust_env=False)

    def complete(self, spec: ModelSpec, request: ModelRequest) -> ModelResponse:
        try:
            return self._call.run(lambda: self._complete(spec, request), self._timeout)
        except (TimeoutError, CallBusyError):
            raise ProviderError("provider deadline or capacity exceeded", retryable=False) from None

    def _complete(self, spec: ModelSpec, request: ModelRequest) -> ModelResponse:
        try:
            data = _post_json(
                self._client,
                f"{self._base_url}/api/generate",
                {
                    "model": spec.model,
                    "prompt": request.prompt,
                    "stream": False,
                    "options": {"num_predict": request.max_output_tokens},
                },
                self._timeout,
            )
            return ModelResponse(
                content=str(data.get("response", "")),
                provider=spec.provider,
                model=spec.model,
                input_tokens=data.get("prompt_eval_count", 0),
                output_tokens=data.get("eval_count", 0),
            )
        except (httpx.HTTPError, ValueError, TypeError, AttributeError):
            raise ProviderError("Ollama request or usage invalid", retryable=False) from None


class OpenAICompatibleProvider:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        client: httpx.Client | None = None,
        *,
        default_headers: Mapping[str, str] | None = None,
        trust_env: bool = False,
        timeout: float = 60.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._timeout = finite_timeout(timeout)
        self._call = BoundedCall()
        self._client = client or httpx.Client(
            timeout=timeout,
            trust_env=trust_env,
            follow_redirects=False,
            headers=dict(default_headers or {}),
        )

    def complete(self, spec: ModelSpec, request: ModelRequest) -> ModelResponse:
        try:
            return self._call.run(lambda: self._complete(spec, request), self._timeout)
        except (TimeoutError, CallBusyError):
            raise ProviderError("provider deadline or capacity exceeded", retryable=False) from None

    def _complete(self, spec: ModelSpec, request: ModelRequest) -> ModelResponse:
        try:
            data = _post_json(
                self._client,
                f"{self._base_url}/chat/completions",
                {
                    "model": spec.model,
                    "messages": [{"role": "user", "content": request.prompt}],
                    "max_tokens": request.max_output_tokens,
                },
                self._timeout,
                {"Authorization": f"Bearer {self._api_key}"},
            )
        except httpx.HTTPError:
            raise ProviderError("OpenAI-compatible request failed") from None
        except (ValueError, TypeError):
            raise ProviderError("provider response invalid", retryable=False) from None
        try:
            choice = data["choices"][0]["message"]["content"]
            usage = data.get("usage", {})
            parsed = ModelResponse(
                content=str(choice),
                provider=spec.provider,
                model=spec.model,
                input_tokens=usage.get("prompt_tokens", 0),
                output_tokens=usage.get("completion_tokens", 0),
            )
            cost = (parsed.input_tokens / 1_000 * spec.input_cost_per_1k) + (
                parsed.output_tokens / 1_000 * spec.output_cost_per_1k
            )
            return ModelResponse(**{**parsed.model_dump(), "cost": cost})
        except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError, AttributeError):
            raise ProviderError(
                "OpenAI-compatible response or usage invalid", retryable=False
            ) from None


class ModelGateway:
    def __init__(
        self,
        registry: ModelRegistry,
        providers: dict[str, Provider],
        *,
        classifier: TaskClassifier | None = None,
        max_retries: int = 2,
        breaker_factory: Callable[[], CircuitBreaker] | None = None,
        cascade_policy: CascadePolicy | None = None,
        retry_backoff_seconds: float = 0.0,
        sleeper: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        require_network_authorization: bool = False,
        request_timeout_seconds: float = 60.0,
    ) -> None:
        if type(max_retries) is not int or not 0 <= max_retries <= 10:
            raise ValueError("max_retries must be between zero and ten")
        if not math.isfinite(retry_backoff_seconds) or not 0 <= retry_backoff_seconds <= 60:
            raise ValueError("retry backoff must be finite and between zero and sixty seconds")
        self.request_timeout_seconds = finite_timeout(request_timeout_seconds)
        self._calls: dict[str, BoundedCall] = {}
        self.registry = registry
        self.providers = providers
        self.classifier = classifier or TaskClassifier()
        self.max_retries = max_retries
        self.meter = CostMeter()
        self.cascade_policy = cascade_policy
        self.retry_backoff_seconds = retry_backoff_seconds
        self.require_network_authorization = require_network_authorization
        self._sleep = sleeper
        self._clock = clock
        self._breakers: dict[str, CircuitBreaker] = {}
        self._breaker_factory = breaker_factory or CircuitBreaker

    def candidate_plan(
        self, request: ModelRequest, effective_tier: ModelTier | None = None
    ) -> tuple[list[ModelSpec], list[str]]:
        """Return eligible specs and skip reasons from one classification pass."""
        return self._candidates(request, effective_tier)

    def eligible_specs(
        self, request: ModelRequest, effective_tier: ModelTier | None = None
    ) -> list[ModelSpec]:
        """Return eligible specs in deterministic winner-first order."""
        return self.candidate_plan(request, effective_tier)[0]

    def effective_tier(self, request: ModelRequest) -> ModelTier:
        """Public single-source tier calculation used by the budget bridge."""
        return self._effective_tier(request)

    def generate(
        self,
        request: ModelRequest,
        *,
        remaining_seconds: float | None = None,
        effective_tier: ModelTier | None = None,
        allowed_keys: frozenset[str] | None = None,
        before_attempt: Callable[[ModelSpec], None] | None = None,
    ) -> ModelResponse:
        if allowed_keys is None and self.require_network_authorization:
            raise NetworkAuthorizationRequired(
                "network authorization is required before a provider call"
            )
        if remaining_seconds is not None and (
            not math.isfinite(remaining_seconds) or remaining_seconds <= 0
        ):
            raise GatewayUnavailable("task deadline exceeded")
        duration = min(
            remaining_seconds or self.request_timeout_seconds, self.request_timeout_seconds
        )
        deadline = self._clock() + duration
        wall_deadline = time.monotonic() + duration
        candidates, skips = self._candidates(request, effective_tier)
        if allowed_keys is not None:
            denied = [
                spec for spec in candidates if f"{spec.provider}/{spec.model}" not in allowed_keys
            ]
            skips.extend(f"{spec.provider}/{spec.model}: not network authorized" for spec in denied)
            candidates = [
                spec for spec in candidates if f"{spec.provider}/{spec.model}" in allowed_keys
            ]
        failures: list[str] = list(skips)
        if not candidates:
            detail = "no eligible model"
            if failures:
                detail = f"{detail}: {'; '.join(failures)}"
            raise GatewayUnavailable(detail)
        deadline_hit = False
        for spec in candidates:
            if self._deadline_passed(deadline):
                failures.append("task deadline exceeded")
                break
            key = f"{spec.provider}/{spec.model}"
            provider = self.providers.get(spec.provider)
            if provider is None:
                failures.append(f"{key}: provider not configured")
                continue
            breaker = self._breakers.setdefault(key, self._breaker_factory())
            if breaker.open:
                failures.append(f"{key}: circuit open")
                continue
            for attempt in range(self.max_retries + 1):
                if self._deadline_passed(deadline):
                    failures.append(f"{key}: task deadline exceeded")
                    deadline_hit = True
                    break
                if before_attempt is not None:
                    before_attempt(spec)
                try:
                    timeout = min(deadline - self._clock(), wall_deadline - time.monotonic())
                    if timeout <= 0:
                        raise ProviderError("task deadline exceeded", retryable=False)
                    call = self._calls.setdefault(spec.provider, BoundedCall())
                    response = call.run(partial(provider.complete, spec, request), timeout)
                    response = ModelResponse.model_validate(response)
                    if self._deadline_passed(deadline) or time.monotonic() >= wall_deadline:
                        raise ProviderError("task deadline exceeded", retryable=False)
                    self.meter.record(response)
                    breaker.record_success()
                    return response
                except ProviderError as exc:
                    breaker.record_failure()
                    failure = (
                        "authentication failed"
                        if isinstance(exc, ProviderAuthError)
                        else "request failed"
                    )
                    failures.append(f"{key} attempt {attempt + 1}: {failure}")
                    if not exc.retryable:
                        break
                    if attempt < self.max_retries:
                        delay = min(self.retry_backoff_seconds * (2**attempt), 2.0)
                        if deadline is not None:
                            remaining = deadline - self._clock()
                            if remaining <= 0 or delay >= remaining:
                                failures.append(f"{key}: task deadline exceeded")
                                deadline_hit = True
                                break
                            delay = min(delay, remaining)
                        if delay > 0:
                            self._sleep(delay)
                except (TimeoutError, CallBusyError):
                    breaker.record_failure()
                    failures.append("provider deadline or capacity exceeded")
                    break
                except (ValidationError, ValueError, TypeError, OverflowError):
                    breaker.record_failure()
                    failures.append("provider response or usage invalid")
                    break
                except Exception:
                    breaker.record_failure()
                    failures.append("provider request failed")
                    break
            if deadline_hit:
                break
        detail = "; ".join(failures) or "no eligible model"
        raise GatewayUnavailable(detail)

    def _candidates(
        self, request: ModelRequest, effective_tier: ModelTier | None = None
    ) -> tuple[list[ModelSpec], list[str]]:
        required = self._effective_tier(request)
        if effective_tier is not None and effective_tier > required:
            required = effective_tier
        if self.cascade_policy is None:
            candidates = [
                spec
                for spec in self.registry.specs()
                if spec.tier >= required and (request.allow_remote or spec.local)
            ]
            candidates.sort(key=lambda spec: (not spec.local, spec.tier, spec.provider, spec.model))
            return candidates, []
        ordered = self.cascade_policy.order_candidates(list(self.registry.specs()))
        eligible: list[ModelSpec] = []
        skips: list[str] = []
        for spec in ordered:
            key = f"{spec.provider}/{spec.model}"
            breaker = self._breakers.get(key)
            reason = self.cascade_policy.skip_reason(
                spec,
                request,
                effective_tier=required,
                provider_configured=spec.provider in self.providers,
                breaker_open=breaker.open if breaker is not None else False,
            )
            if reason is None:
                eligible.append(spec)
            else:
                skips.append(f"{key}: {reason}")
        return eligible, skips

    def _effective_tier(self, request: ModelRequest) -> ModelTier:
        if self.cascade_policy is not None:
            return self.cascade_policy.effective_required_tier(
                request.risk,
                request.required_tier,
                self.classifier.classify(request.prompt),
            )
        return request.required_tier or self.classifier.classify(request.prompt)

    def _deadline_passed(self, deadline: float | None) -> bool:
        return deadline is not None and self._clock() >= deadline
