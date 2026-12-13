import sys
import time
from pathlib import Path
from threading import Event

import httpx
import pytest

from astra_coder.call_bounds import BoundedCall, CallBusyError
from astra_coder.gateway import (
    GatewayUnavailable,
    ModelGateway,
    ModelRegistry,
    ModelRequest,
    ModelResponse,
    ModelSpec,
    ModelTier,
    OllamaProvider,
    OpenAICompatibleProvider,
    ProviderError,
)
from astra_coder.policy import PolicyDenied, PolicyEngine
from astra_coder.process_bounds import run_bounded


def test_timeout_terminates_descendant(tmp_path: Path) -> None:
    marker = tmp_path / "orphan-marker"
    child_code = (
        "import time; from pathlib import Path; time.sleep(1); "
        f"Path({str(marker)!r}).write_text('orphan')"
    )
    parent_code = (
        "import subprocess, sys, time; "
        f"subprocess.Popen([sys.executable, '-c', {child_code!r}]); time.sleep(30)"
    )
    result = run_bounded([sys.executable, "-c", parent_code], 0.3)
    assert result.timed_out
    time.sleep(1.2)
    assert not marker.exists()


def test_daily_budget_survives_invalid_cross_task_usage() -> None:
    from astra_coder.policy import PolicyConfig

    policy = PolicyEngine(PolicyConfig(daily_tokens=20, per_task_tokens=15))
    policy.charge_usage("tenant-a/task", 12, 0.5)
    with pytest.raises(PolicyDenied):
        policy.charge_usage("tenant-b/task", 1, float("nan"))
    assert policy.usage("tenant-a/task").tokens == 12
    assert policy.usage("tenant-b/task").tokens == 0
    policy.charge_usage("tenant-b/task", 8, 0.25)
    assert policy.can_afford("tenant-c/task", 1, 0.0) == "daily token budget exceeded"


def test_adapter_stream_size_limit() -> None:
    class Runaway(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(1000):
                yield b"x" * 4096

    client = httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, stream=Runaway()))
    )
    provider = OpenAICompatibleProvider("https://fake.invalid", "test-only", client)
    spec = ModelSpec(provider="fake", model="fake", tier=ModelTier.T1, local=True)
    with pytest.raises(ProviderError, match="limit exceeded"):
        provider.complete(spec, ModelRequest(prompt="implement"))
    client.close()


@pytest.mark.parametrize("adapter", ["ollama", "openai"])
@pytest.mark.parametrize("value", [float("nan"), float("inf"), -float("inf"), -1, True, 1.5])
def test_adapter_usage_rejection(adapter: str, value: object) -> None:
    import json

    payload = (
        {"response": "ok", "prompt_eval_count": value}
        if adapter == "ollama"
        else {"choices": [{"message": {"content": "ok"}}], "usage": {"prompt_tokens": value}}
    )
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, content=json.dumps(payload).encode())
        )
    )
    provider = (
        OllamaProvider("https://fake.invalid", client)
        if adapter == "ollama"
        else OpenAICompatibleProvider("https://fake.invalid", "test-only", client)
    )
    spec = ModelSpec(provider=adapter, model="fake", tier=ModelTier.T1, local=True)
    with pytest.raises(ProviderError):
        provider.complete(spec, ModelRequest(prompt="implement"))
    client.close()


@pytest.mark.parametrize("adapter", ["ollama", "openai"])
def test_adapter_stall_has_absolute_deadline(adapter: str) -> None:
    release = Event()

    def handler(request: httpx.Request) -> httpx.Response:
        release.wait(3)
        return httpx.Response(200, json={"response": "ok"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = (
        OllamaProvider("https://fake.invalid", client, timeout=0.03)
        if adapter == "ollama"
        else OpenAICompatibleProvider("https://fake.invalid", "test-only", client, timeout=0.03)
    )
    spec = ModelSpec(provider="ollama", model="fake", tier=ModelTier.T1, local=True)
    started = time.monotonic()
    try:
        with pytest.raises(ProviderError):
            provider.complete(spec, ModelRequest(prompt="implement"))
        assert time.monotonic() - started < 1
    finally:
        release.set()


def test_gateway_stall_does_not_charge_late_response() -> None:
    release = Event()

    class Stalled:
        def complete(self, spec: ModelSpec, request: ModelRequest) -> ModelResponse:
            release.wait(3)
            return ModelResponse(content="late", provider="fake", model="fake", input_tokens=10)

    spec = ModelSpec(provider="fake", model="fake", tier=ModelTier.T1, local=True)
    gateway = ModelGateway(ModelRegistry([spec]), {"fake": Stalled()}, request_timeout_seconds=0.03)
    try:
        with pytest.raises(GatewayUnavailable):
            gateway.generate(ModelRequest(prompt="implement"))
        assert gateway.meter.input_tokens == 0
    finally:
        release.set()


def test_command_adapters_fail_closed_on_runaway(tmp_path: Path) -> None:
    from astra_coder.tools import SubprocessExecutor
    from astra_coder.verification import SubprocessVerificationRunner

    argv = [sys.executable, "-c", "import sys\nwhile True: sys.stdout.write('x'*4096)"]
    result = SubprocessExecutor().execute(argv, tmp_path, 10)
    assert not result.ok and result.exit_code == 125 and result.output == ""
    verified = SubprocessVerificationRunner().run(argv, tmp_path, 10)
    assert verified.exit_code == 125 and verified.stdout == ""


@pytest.mark.parametrize("channel", ["stdout", "stderr"])
@pytest.mark.parametrize("payload", ["x" * 4096, "line\n" * 1000])
def test_runaway_output_is_bounded(channel: str, payload: str) -> None:
    code = f"import sys\nwhile True: sys.{channel}.write({payload!r}); sys.{channel}.flush()"
    started = time.monotonic()
    result = run_bounded([sys.executable, "-c", code], 3, max_bytes=1000, max_lines=10)
    assert result.truncated and result.returncode == 125
    assert len((result.stdout + result.stderr).encode()) <= 1000
    assert (result.stdout + result.stderr).count("\n") <= 10
    assert time.monotonic() - started < 5


def test_process_timeout_and_positive(tmp_path: Path) -> None:
    result = run_bounded([sys.executable, "-c", "print('bounded')"], 3, cwd=tmp_path)
    assert result.returncode == 0 and result.stdout.strip() == "bounded"
    result = run_bounded([sys.executable, "-c", "import time; time.sleep(30)"], 0.1)
    assert result.timed_out and result.returncode == 124


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -float("inf"), -1.0])
def test_invalid_usage_never_changes_accounting(value: float) -> None:
    policy = PolicyEngine()
    assert policy.can_afford("task", 1, value) is not None
    with pytest.raises(PolicyDenied):
        policy.charge_usage("task", 1, value)
    assert policy.usage("task").tokens == 0
    assert policy.usage("task").cost == 0
    with pytest.raises(ValueError):
        ModelResponse(content="ok", provider="fake", model="fake", cost=value)


def test_stalled_provider_bounds_and_recovery() -> None:
    release = Event()
    call = BoundedCall()
    try:
        with pytest.raises(TimeoutError):
            call.run(lambda: release.wait(5), 0.02)
        with pytest.raises(CallBusyError):
            call.run(lambda: True, 0.02)
    finally:
        release.set()
