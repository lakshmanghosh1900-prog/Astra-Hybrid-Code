from pathlib import Path

import pytest

from astra_coder.intelligence import ContextItem, ContextPackage
from astra_coder.optimization import (
    ContextCache,
    ContextCompactor,
    HookRegistry,
    McpClient,
    McpResult,
    McpTool,
    ProjectMemory,
    ReadOnlySubAgent,
)


def package(path: str) -> ContextPackage:
    item = ContextItem(path=path, content="context", relevance=1)
    return ContextPackage(items=(item,), estimated_tokens=item.estimated_tokens)


def test_context_cache_is_bounded_lru() -> None:
    cache = ContextCache(max_entries=2)
    cache.put("a", package("a"))
    cache.put("b", package("b"))
    assert cache.get("a") is not None
    cache.put("c", package("c"))
    assert cache.get("b") is None
    assert cache.get("a") is not None


def test_compactor_deduplicates_and_respects_budget() -> None:
    result = ContextCompactor().compact(
        [
            ContextItem(path="a", content="low", relevance=0.1),
            ContextItem(path="a", content="higher", relevance=0.9),
            ContextItem(path="b", content="b" * 100, relevance=0.5),
        ],
        max_tokens=3,
    )
    assert result.items[0].content == "higher"
    assert result.estimated_tokens <= 3


def test_project_memory_is_read_only_and_bounded(tmp_path: Path) -> None:
    (tmp_path / "ASTRA.md").write_text("project conventions", encoding="utf-8")
    assert ProjectMemory(tmp_path).load() == "project conventions"
    (tmp_path / "ASTRA.md").write_text("x" * 20, encoding="utf-8")
    try:
        ProjectMemory(tmp_path, max_bytes=10).load()
    except ValueError as exc:
        assert "limit" in str(exc)
    else:
        raise AssertionError("oversized project memory accepted")


def test_hooks_are_ordered_and_payload_is_copied() -> None:
    events: list[str] = []
    hooks = HookRegistry()
    hooks.register("before_edit", lambda event, payload: events.append(f"{event}:{payload['id']}"))
    payload = {"id": "1"}
    hooks.emit("before_edit", payload)
    payload["id"] = "changed"
    assert events == ["before_edit:1"]


class FakeMcp:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def list_tools(self) -> tuple[McpTool, ...]:
        return (
            McpTool(name="search_docs", read_only=True),
            McpTool(name="delete_data", read_only=False),
        )

    def call(self, name: str, arguments: dict[str, str]) -> McpResult:
        self.calls.append(name)
        return McpResult(ok=True, output=arguments.get("q", ""))


def test_mcp_client_exposes_only_read_only_tools() -> None:
    transport = FakeMcp()
    client = McpClient(transport)
    assert [tool.name for tool in client.list_tools()] == ["search_docs"]
    assert client.call_read_only("search_docs", {"q": "hello"}).ok
    denied = client.call_read_only("delete_data", {})
    assert not denied.ok
    assert transport.calls == ["search_docs"]


def test_read_only_subagent_builds_context_without_write_tools(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("def hello(): pass", encoding="utf-8")
    result = ReadOnlySubAgent(tmp_path).context("hello")
    assert result.items[0].path == "a.py"
    assert (tmp_path / "a.py").read_text(encoding="utf-8") == "def hello(): pass"


@pytest.mark.parametrize("change", ["file", "manifest", "route"])
def test_w6_live_cache_dependencies(tmp_path: Path, change: str) -> None:
    from astra_coder.context_cost import CacheInputs, PrefixCache, SecurityContext

    source = tmp_path / "module.py"
    manifest = tmp_path / "manifest.json"
    source.write_text("x=1")
    manifest.write_text("{}")
    route = {"free_only": True, "model": "alpha:free"}
    inputs = CacheInputs((source,), manifest, lambda: route, "tenant-a")
    cache = ContextCache(inputs=inputs)
    prefix = PrefixCache(clock=lambda: 1, inputs=inputs)
    scope = SecurityContext("plan", "signature", "authority", "role")
    cache.put("q", package("module.py"))
    prefix.put("q", scope, "alpha:free", "answer", 5, lambda: True)
    assert cache.get("q") and prefix.get("q", scope, "alpha:free", lambda: True) == "answer"
    if change == "file":
        source.write_text("x=2")
    elif change == "manifest":
        manifest.write_text('{"version":2}')
    else:
        route["model"] = "beta:free"
    assert cache.get("q") is None
    assert prefix.get("q", scope, "alpha:free", lambda: True) is None
    manifest.unlink()
    with pytest.raises(PermissionError):
        cache.get("q")


@pytest.mark.parametrize(
    "limit", ["per_task_tokens", "per_tenant_tokens", "per_task_cost", "per_tenant_cost"]
)
def test_w6_preflight_blocks_provider(limit: str) -> None:
    from astra_coder.free_cascade import BudgetExceeded, FreeCascadePolicy
    from astra_coder.gateway import ModelRequest
    from astra_coder.policy import Actor, PolicyConfig, PolicyEngine
    from test_free_cascade import FakeProvider, make_gateway, make_runner, make_task, spec

    provider = FakeProvider([])
    paid = spec("openai_compatible", "paid", free_tier=False, paid_authorized=True).model_copy(
        update={"output_cost_per_1k": 1000.0}
    )
    gateway = make_gateway(
        [paid],
        {"openai_compatible": provider},
        policy=FreeCascadePolicy(free_only=False, allow_paid_remote=True),
    )
    engine = PolicyEngine(PolicyConfig.model_validate({limit: 1}))
    runner = make_runner(gateway, engine, make_task())
    runner.authorizer.actor = Actor(actor_id="test-admin", role="admin")
    with pytest.raises(BudgetExceeded):
        runner.complete(ModelRequest(prompt="x", max_output_tokens=2))
    assert provider.calls == 0


def test_w6_retry_reserves_before_each_attempt() -> None:
    from astra_coder.free_cascade import BudgetExceeded
    from astra_coder.gateway import ModelRequest, ProviderError
    from astra_coder.policy import PolicyConfig, PolicyEngine
    from test_free_cascade import FakeProvider, make_gateway, make_runner, make_task, response, spec

    provider = FakeProvider([ProviderError("failed"), response()])
    gateway = make_gateway([spec()], {"nvidia_nim": provider}, max_retries=1)
    runner = make_runner(gateway, PolicyEngine(PolicyConfig(per_tenant_tokens=3)), make_task())
    with pytest.raises(BudgetExceeded, match="tenant"):
        runner.complete(ModelRequest(prompt="x", max_output_tokens=2))
    assert provider.calls == 1


def test_w6_tenant_spend_at_boundary_and_cutoff() -> None:
    from astra_coder.free_cascade import BudgetExceeded, FreeCascadePolicy
    from astra_coder.gateway import ModelRequest
    from astra_coder.policy import Actor, PolicyConfig, PolicyEngine
    from test_free_cascade import FakeProvider, make_gateway, make_runner, make_task, response, spec

    provider = FakeProvider(
        [response("openai_compatible", "paid", input_tokens=1, output_tokens=1) for _ in range(2)]
    )
    paid = spec("openai_compatible", "paid", free_tier=False, paid_authorized=True).model_copy(
        update={"output_cost_per_1k": 1000.0}
    )
    gateway = make_gateway(
        [paid],
        {"openai_compatible": provider},
        policy=FreeCascadePolicy(free_only=False, allow_paid_remote=True),
    )
    engine = PolicyEngine(PolicyConfig(per_tenant_cost=1))
    for tenant, blocked in (("a", False), ("a", True), ("b", False)):
        runner = make_runner(gateway, engine, make_task())
        runner.authorizer.actor = Actor(actor_id="test-admin", role="admin")
        runner.tenant_id = tenant
        request = ModelRequest(prompt="x", max_output_tokens=1)
        if blocked:
            with pytest.raises(BudgetExceeded, match="tenant cost"):
                runner.complete(request)
        else:
            assert runner.complete(request).cost == 1
    assert provider.calls == 2


def test_w6_ollama_sends_output_ceiling(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import Mock

    from astra_coder.gateway import ModelRequest, OllamaProvider
    from test_free_cascade import spec

    post = Mock(return_value={"response": "ok"})
    monkeypatch.setattr("astra_coder.gateway._post_json", post)
    OllamaProvider("http://localhost", client=Mock()).complete(
        spec("ollama", local=True), ModelRequest(prompt="x", max_output_tokens=7)
    )
    assert post.call_args.args[2]["options"]["num_predict"] == 7


def test_w6_tenant_overrun_is_recorded_and_blocks_reuse() -> None:
    from astra_coder.free_cascade import BudgetExceeded
    from astra_coder.gateway import ModelRequest
    from astra_coder.policy import PolicyConfig, PolicyEngine
    from test_free_cascade import FakeProvider, make_gateway, make_runner, make_task, response, spec

    provider = FakeProvider([response(input_tokens=9, output_tokens=1)])
    gateway = make_gateway([spec()], {"nvidia_nim": provider})
    policy = PolicyEngine(PolicyConfig(per_tenant_tokens=3))
    for _ in range(2):
        runner = make_runner(gateway, policy, make_task())
        with pytest.raises(BudgetExceeded, match="tenant"):
            runner.complete(ModelRequest(prompt="x", max_output_tokens=1))
    assert provider.calls == 1
