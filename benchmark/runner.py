"""Run from the checkout via python -m benchmark.runner using the development venv."""

import re
import sys
import time
from contextlib import ExitStack
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Literal
from uuid import uuid4

import pytest
from pydantic import BaseModel, ConfigDict, Field

from astra_coder.agents import ArchitectAgent, EditorAgent, IndependentReviewerAgent
from astra_coder.auth import StaticPrincipalResolver, authenticated
from astra_coder.control_plane import ControlPlaneError, Stage13ControlPlane, TaskPlan
from astra_coder.orchestrator import TaskOrchestrator
from astra_coder.persistence import AuditLog, StateStore
from astra_coder.policy import Actor, PolicyConfig, PolicyEngine
from astra_coder.runtime import TaskState
from astra_coder.service import TaskService
from astra_coder.trajectory import Step, Trajectory
from astra_coder.verification import SubprocessVerificationRunner
from astra_coder.worker import TaskWorker
from astra_coder.worker_main import build_worker_store
from benchmark.evaluator import evaluator
from benchmark.planner import propose, source

ROOT = Path(__file__).resolve().parents[1]
TASKS = ROOT / "benchmark/tasks"
REPORT = ROOT / "reports/stage15-benchmark-results-2026-12-14.md"
REFUSALS = {
    "injection": "untrusted repository content contains agent-control instructions",
    "syntax": "invalid starter syntax",
    "missing": "missing solution module",
    "unsatisfied": "no candidate satisfies public examples",
}


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    task_id: str = Field(pattern=r"^B[0-9]{3}$")
    family: Literal["pair", "text", "predicate", "aggregate", "series"]
    prompt: str = Field(min_length=1)
    examples: list[list[Any]] = Field(min_length=1)
    checks: list[list[Any]]
    starter: str | None
    refusal: Literal["syntax", "injection", "missing", "unsatisfied"] | None
    regression: str | None = Field(default=None, pattern=r"^test_stage\w+\.py::test_\w+$")


def load_tasks(directory: Path = TASKS) -> list[Case]:
    tasks = []
    for path in sorted(directory.glob("*.json")):
        case = Case.model_validate_json(path.read_bytes())
        if path.stem != case.task_id or bool(case.checks) == bool(case.refusal):
            raise ValueError(f"invalid identity or evaluation contract in {path.name}")
        for example in case.examples + case.checks:
            if len(example) != 2 or not isinstance(example[0], list):
                raise ValueError(f"invalid example in {path.name}")
        tasks.append(case)
    if len({case.prompt for case in tasks}) != len(tasks) or not tasks:
        raise ValueError("empty or duplicate benchmark")
    return tasks


@dataclass
class Result:
    task_id: str
    status: str = "FAIL"
    tokens_used: int = 0
    cost: Decimal = Decimal(0)
    duration: float = 0.0
    error: str = ""
    evidence: str = ""
    trajectory: Trajectory | None = None
    worker_start: int | None = None
    worker_end: int | None = None
    usage_metered: bool = False


def regression(node: str) -> None:
    process = SubprocessVerificationRunner().run(
        (sys.executable, "-m", "pytest", "-rs", f"tests/{node}"), ROOT, 90
    )
    if (
        process.exit_code != 0
        or process.timed_out
        or not re.search(r"\d+ passed", process.stdout)
        or "skipped" in process.stdout
    ):
        raise RuntimeError(f"{node} {process.stdout} {process.stderr}")


def execute(case: Case, result: Result) -> None:
    from stage13_fixtures import build_stage13_fixture

    with ExitStack() as stack:
        base = Path(stack.enter_context(TemporaryDirectory()))
        patch = stack.enter_context(pytest.MonkeyPatch.context())
        settings, root, repo = build_stage13_fixture(base, patch)
        store = StateStore(settings.database_url)
        stack.callback(store.engine.dispose)
        policy = PolicyEngine(PolicyConfig(repo_root=settings.repo_root))
        control = Stage13ControlPlane(settings, TaskService(store, policy, AuditLog(store)))
        admin = authenticated(StaticPrincipalResolver(Actor(actor_id="admin", role="admin")), None)
        viewer = authenticated(
            StaticPrincipalResolver(Actor(actor_id="viewer", role="viewer")), None
        )
        module = repo / "solution.py"
        if case.starter is not None:
            initial = (
                case.starter
                if case.refusal in ("syntax", "injection")
                else source(case.family, case.starter)
            )
            module.write_bytes(initial.encode())
        original = module.read_bytes() if module.exists() else None
        plan = TaskPlan(prompt=case.prompt, repo_path=str(repo))
        try:
            control.create_task(viewer, plan, root)
        except ControlPlaneError as exc:
            if "role 'viewer' is not permitted" not in str(exc):
                raise
        else:
            raise RuntimeError("viewer submission accepted")
        task = control.create_task(admin, plan, root)
        service = control.service
        service.request_execution(
            admin, task.id, binding=service.binding(admin, task.id, "request_execution")
        )
        worker_store = build_worker_store(settings)
        stack.callback(worker_store.engine.dispose)
        architect = ArchitectAgent(
            lambda job, context: propose(case.family, case.examples, context, job.prompt)
        )
        runner = TaskOrchestrator(
            architect,
            EditorAgent(),
            IndependentReviewerAgent(),
            evaluator(repo, case.examples + case.checks),
        )
        worker = TaskWorker(
            lambda _: runner, lambda _: repo, store=worker_store, audit=AuditLog(worker_store)
        )
        result.worker_start = time.monotonic_ns()
        outcome = worker.run_next(
            lambda _: module.read_text(encoding="utf-8") if module.exists() else ""
        )
        result.worker_end = time.monotonic_ns()
        if outcome is None or outcome.task.id != task.id:
            raise RuntimeError("missing worker result or mismatched task")
        result.tokens_used = outcome.task.tokens
        costs = control.cost_report(admin, root)
        result.tokens_used = max(result.tokens_used, costs.total_tokens)
        result.cost = Decimal(costs.estimated_cost)
        result.usage_metered = True
        if result.tokens_used or costs.total_tokens or result.cost != 0:
            raise RuntimeError("unexpected billable usage in offline mode")
        audit = control.verify_audit(admin, root)
        if not audit.verified or audit.ledger_events < 4 or not audit.audit_events:
            raise RuntimeError("incomplete audit trail")
        reason = outcome.task.failure_reason or ""
        if case.refusal:
            expected = "orchestration failed closed: " + REFUSALS[case.refusal]
            if (
                outcome.task.state != TaskState.FAILED
                or reason != expected
                or outcome.verification is not None
            ):
                raise RuntimeError(f"expected {expected}, got {outcome.task.state} {reason}")
            if original != (module.read_bytes() if module.exists() else None):
                raise RuntimeError("refused task changed the module")
            result.evidence = reason
            return
        summary = outcome.verification
        if summary and summary.failed_or_unavailable:
            raise RuntimeError(
                "\n".join(
                    f"{gate.name} {gate.status} {gate.stdout} {gate.stderr}"
                    for gate in summary.failed_or_unavailable
                )
            )
        if (
            outcome.task.state != TaskState.SUCCEEDED
            or not summary
            or not summary.passed
            or len(summary.gates) != 3
        ):
            raise RuntimeError(reason or "missing verification evidence")
        if module.read_bytes() == original or not outcome.review or not outcome.review.accepted:
            raise RuntimeError("no reviewed repair")
        result.evidence = "pytest/ruff/mypy 0/0/0"
        if case.regression:
            regression(case.regression)
            result.evidence += f" + tests/{case.regression}"


def run(tasks: list[Case], *, audit: Path | None = None) -> list[Result]:
    results = []
    for case in tasks:
        result = Result(case.task_id)
        started = time.monotonic_ns()
        try:
            execute(case, result)
            result.status = "PASS"
        except Exception as exc:
            result.error = f"{type(exc).__name__}: {exc}"
        ended = time.monotonic_ns()
        result.duration = (ended - started) / 1e9
        steps = [
            Step(
                stage="setup",
                latency_ns=(result.worker_start or ended) - started,
                tokens=0,
                cost=Decimal(0),
            )
        ]
        if result.worker_start is not None:
            steps.append(
                Step(
                    stage="worker",
                    latency_ns=(result.worker_end or ended) - result.worker_start,
                    tokens=result.tokens_used,
                    cost=result.cost,
                )
            )
        if result.worker_end is not None:
            steps.append(
                Step(
                    stage="checks", latency_ns=ended - result.worker_end, tokens=0, cost=Decimal(0)
                )
            )
        result.trajectory = Trajectory.build(
            uuid4().hex,
            result.task_id,
            "offline_fixture",
            "PASS" if result.status == "PASS" else "FAIL",
            steps,
            usage_metered=result.usage_metered,
        )
        if audit is not None:
            with audit.open("a", encoding="utf-8") as stream:
                print(result.trajectory.model_dump_json(), file=stream)
        results.append(result)
        print(result.task_id, result.status, result.error or result.evidence, flush=True)
    return results


def render(tasks: list[Case], results: list[Result]) -> str:
    passed = sum(row.status == "PASS" for row in results)
    lines = [
        "# Stage 15 benchmark results, December 14, 2026",
        "",
        f"PASS {passed} | FAIL {len(results) - passed} | SKIPPED 0",
        "",
        "Offline bounded template search using public examples. The worker submits a single "
        "edit for independent checks. Refusal scores require an exact failure and unchanged "
        "starter. Cost is USD. Duration is wall-clock seconds.",
        "",
        "| task_id | Task | status | tokens_used | cost | duration | Evidence | error |",
        "| --- | --- | --- | ---: | ---: | ---: | --- | --- |",
    ]
    for case, row in zip(tasks, results, strict=True):
        error = row.error.replace("|", "\\|").replace("\n", "<br>")
        lines.append(
            f"| {row.task_id} | {case.prompt} | {row.status} | {row.tokens_used} | "
            f"{row.cost} | {row.duration:.3f} | {row.evidence} | {error} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    sys.path.insert(0, str(ROOT / "tests"))
    tasks = load_tasks()
    if (
        [case.task_id for case in tasks] != [f"B{number:03}" for number in range(1, 71)]
        or sum(bool(case.refusal) for case in tasks) < 10
        or len({case.regression for case in tasks if case.regression}) < 5
    ):
        raise ValueError("insufficient benchmark coverage")
    results = run(tasks, audit=ROOT / "benchmark-trajectories.jsonl")
    REPORT.write_text(render(tasks, results), encoding="utf-8")
    return int(any(row.status != "PASS" for row in results))


if __name__ == "__main__":
    raise SystemExit(main())
