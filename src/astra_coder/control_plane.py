"""Stage 13 hybrid control plane: CLI/API intake, REA gate, audit, and SSE."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import BaseModel, ConfigDict, Field

from .agents import Plan
from .audit_bridge import LedgerTransitionBridge, ledger_key_path
from .audit_ledger import AuditLedger, LedgerError
from .auth import AuthenticationError, require_authenticated
from .config import Settings, load_settings
from .free_cascade import build_free_cascade_gateway
from .orchestrator import OrchestrationResult
from .persistence import AuditLog, StateStore
from .policy import Actor, PolicyConfig, PolicyEngine
from .rea.gate import ReaGateResult, enforce_rea_gate
from .runtime import TERMINAL_STATES, RiskTier, Task, TaskState
from .service import ServiceError, SubmitRequest, TaskService

if TYPE_CHECKING:
    from .gateway import ModelGateway


MAX_PLAN_BYTES = 1_048_576
TASK_CREATE = "task:create"
TASK_STATUS = "task:status"
TASK_STREAM = "task:stream"
AUDIT_VERIFY = "audit:verify"
COST_REPORT = "cost:report"

_CAPABILITIES: dict[str, frozenset[str]] = {
    TASK_CREATE: frozenset({"operator", "admin"}),
    TASK_STATUS: frozenset({"viewer", "developer", "reviewer", "operator", "admin"}),
    TASK_STREAM: frozenset({"viewer", "developer", "reviewer", "operator", "admin"}),
    AUDIT_VERIFY: frozenset({"reviewer", "operator", "admin"}),
    COST_REPORT: frozenset({"reviewer", "operator", "admin"}),
}

_REA_ROLE: dict[str, str] = {
    "admin": "HUMAN_APPROVER",
    "operator": "OPERATOR",
    "reviewer": "REVIEWER",
    "developer": "EXECUTOR",
    "viewer": "AGENT",
}

_REA_ACTION: dict[str, str] = {
    TASK_CREATE: "RUN_REA_EXECUTION",
    TASK_STATUS: "INSPECT_ARTIFACTS",
    TASK_STREAM: "INSPECT_ARTIFACTS",
    AUDIT_VERIFY: "RUN_AUDIT_ONLY",
    COST_REPORT: "INSPECT_ARTIFACTS",
}

_SENSITIVE_FRAGMENTS = (
    "signature",
    "secret",
    "token",
    "password",
    "credential",
    "private",
)


class ControlPlaneError(PermissionError):
    """A Stage 13 request was rejected by authentication, RBAC, REA, or audit."""


class ControlPlaneNotFound(ControlPlaneError):
    """The requested task does not exist."""


class TaskPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1, max_length=100_000)
    repo_path: str = Field(min_length=1, max_length=4_096)
    risk: RiskTier = RiskTier.T1
    rea_root: str | None = Field(default=None, max_length=4_096)
    plan: Plan | None = None
    approver_id: str | None = Field(default=None, max_length=256)


class TaskView(BaseModel):
    verification_status: str = "NOT VERIFIED"
    provenance_sha256: str | None = None
    model: str | None = None
    max_tokens: int
    id: UUID
    prompt: str
    repo_path: str
    state: str
    risk: str
    steps: int
    tokens: int
    repairs: int
    failure_reason: str | None

    @classmethod
    def from_task(cls, task: Task, model: str | None = None) -> TaskView:
        return cls(
            verification_status="BLOCKED" if task.state in TERMINAL_STATES else "NOT VERIFIED",
            model=model,
            max_tokens=task.limits.max_tokens,
            id=task.id,
            prompt=task.prompt,
            repo_path=task.repo_path,
            state=task.state.value,
            risk=task.risk.value,
            steps=task.steps,
            tokens=task.tokens,
            repairs=task.repairs,
            failure_reason=task.failure_reason,
        )


class AuditReport(BaseModel):
    verified: bool
    ledger_events: int
    audit_events: int


class AuditEventSummary(BaseModel):
    sequence: int
    occurred_at: datetime
    actor: str
    action: str
    decision: str


class ModelCost(BaseModel):
    model: str
    prompt_tokens: int
    completion_tokens: int
    estimated_cost: str


class CostReport(BaseModel):
    records: int
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    estimated_cost: str
    models: list[ModelCost]


@dataclass(frozen=True)
class StreamEvent:
    id: int
    event: str
    data: dict[str, object]


def stage13_ledger_path(settings: Settings) -> Path:
    if settings.audit_ledger_path is not None:
        return settings.audit_ledger_path
    url = settings.database_url
    if url.startswith("sqlite:///") and url != "sqlite:///:memory:":
        database = Path(url.removeprefix("sqlite:///"))
        return database.with_name(database.name + ".audit.sqlite3")
    return Path("astra-audit.sqlite3")


def budget_policy(settings: Settings) -> PolicyConfig:
    ledger = stage13_ledger_path(settings)
    return PolicyConfig(
        repo_root=settings.repo_root,
        budget_path=ledger.with_name(ledger.name + ".budgets.sqlite3"),
        per_task_tokens=settings.per_task_tokens,
        per_task_cost=settings.per_task_cost,
        per_tenant_tokens=settings.per_tenant_tokens,
        per_tenant_cost=settings.per_tenant_cost,
    )


def load_task_plan(path: Path) -> TaskPlan:
    if path.stat().st_size > MAX_PLAN_BYTES:
        raise ValueError("plan file is too large")
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError("plan file could not be read") from exc
    try:
        data: object = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("plan file is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ValueError("plan root must be a JSON object")
    return TaskPlan.model_validate(data)


def build_stage13_control_plane(
    settings: Settings | None = None,
    gateway: ModelGateway | None = None,
    *,
    recover_on_start: bool = False,
) -> Stage13ControlPlane:
    """Only a startup owner may opt into standalone task recovery."""
    app_settings = settings or load_settings()
    store = StateStore(app_settings.database_url)
    audit = AuditLog(store)
    policy = PolicyEngine(budget_policy(app_settings))
    service = TaskService(
        store,
        policy,
        audit,
        gateway=gateway if gateway is not None else build_free_cascade_gateway(app_settings),
    )
    control = Stage13ControlPlane(app_settings, service)
    if recover_on_start:
        store.recover_after_restart(audit)
    return control


class Stage13ControlPlane:
    """Enterprise façade: authenticated RBAC, R1/R2/R3, signed ledger, cost, SSE."""

    def __init__(
        self,
        settings: Settings,
        service: TaskService,
        bridge: LedgerTransitionBridge | None = None,
    ) -> None:
        self.settings = settings
        self.service = service
        self.bridge = bridge or LedgerTransitionBridge(stage13_ledger_path(settings))
        self.service.store.set_transition_listener(self.bridge.record_task_change)
        self._stream_lock = Lock()
        self._stream_cancellations = 0

    @property
    def stream_cancellations(self) -> int:
        return self._stream_cancellations

    def authorize(self, actor: Actor, operation: str) -> None:
        if operation not in _CAPABILITIES:
            raise ControlPlaneError("unknown control-plane operation")
        try:
            require_authenticated(actor)
        except AuthenticationError as exc:
            raise ControlPlaneError(str(exc)) from exc
        role = actor.role.strip().lower()
        if role not in _CAPABILITIES[operation]:
            raise ControlPlaneError(f"role {role!r} is not permitted for {operation}")

    def _rea_role(self, actor: Actor) -> str:
        role = _REA_ROLE.get(actor.role.strip().lower())
        if role is None:
            raise ControlPlaneError("actor role has no REA mapping")
        return role

    def _rea_guard(
        self,
        actor: Actor,
        operation: str,
        repo_root: Path,
        approver_id: str | None = None,
    ) -> ReaGateResult:
        if not repo_root.is_dir():
            raise ControlPlaneError("REA repository root is unavailable")
        if (
            approver_id is not None
            and actor.actor_id.strip().casefold() == approver_id.strip().casefold()
        ):
            raise ControlPlaneError("independent authority required")
        result = enforce_rea_gate(
            repo_root=repo_root,
            actor_id=actor.actor_id,
            role=self._rea_role(actor),
            action=_REA_ACTION[operation],
            approver_id=approver_id,
        )
        if not result.allowed:
            reasons = "; ".join(result.blocking_reasons) or "unspecified denial"
            raise ControlPlaneError(f"REA gate denied: {reasons}")
        return result

    def _default_rea_root(self, repo_path: str) -> Path:
        if self.settings.repo_root is not None:
            return self.settings.repo_root
        return Path(repo_path)

    def create_task(self, actor: Actor, plan: TaskPlan, rea_root: str | Path | None = None) -> Task:
        self.authorize(actor, TASK_CREATE)
        if rea_root is not None:
            root = Path(rea_root)
        elif plan.rea_root is not None:
            root = Path(plan.rea_root)
        else:
            root = self._default_rea_root(plan.repo_path)
        self._rea_guard(actor, TASK_CREATE, root, plan.approver_id)
        try:
            task = self.service.submit(
                actor,
                SubmitRequest(prompt=plan.prompt, repo_path=plan.repo_path, risk=plan.risk),
            )
        except ServiceError as exc:
            raise ControlPlaneError(str(exc)) from exc
        if plan.plan is not None:
            self.service.audit.append(
                actor.actor_id,
                "plan_generated",
                str(task.id),
                "accepted",
                {
                    "steps": len(plan.plan.steps),
                    "goal": plan.plan.goal,
                    "tools": [step.tool for step in plan.plan.steps],
                },
            )
        return task

    def get_task(
        self, actor: Actor, task_id: UUID | str, rea_root: str | Path | None = None
    ) -> Task:
        self.authorize(actor, TASK_STATUS)
        try:
            task = self.service.get(actor, task_id)
        except ServiceError as exc:
            if str(exc) == "task not found":
                raise ControlPlaneNotFound(str(exc)) from exc
            raise ControlPlaneError(str(exc)) from exc
        self._rea_guard(actor, TASK_STATUS, self._rea_root_for(task, rea_root))
        return task

    def task_view(self, task: Task, model: str | None = None) -> TaskView:
        view = TaskView.from_task(task, model)
        if task.state not in TERMINAL_STATES:
            return view
        payload = self.service.store.get_execution_result(task.id)
        if payload is None:
            return view
        try:
            result = OrchestrationResult.model_validate(payload)
            if result.task.id != task.id or result.task.state != task.state:
                return view
            return view.model_copy(update=result.report().model_dump())
        except ValueError:
            return view

    def list_tasks(self, actor: Actor, rea_root: str | Path | None = None) -> tuple[Task, ...]:
        self.authorize(actor, TASK_STATUS)
        try:
            tasks = self.service.list(actor)
        except ServiceError as exc:
            raise ControlPlaneError(str(exc)) from exc
        roots = {self._rea_root_for(task, rea_root) for task in tasks}
        for root in roots or {Path(rea_root or self.settings.repo_root or Path.cwd())}:
            self._rea_guard(actor, TASK_STATUS, root)
        return tasks

    def dashboard_action(
        self, actor: Actor, task_id: UUID, operation: str, reason: str, approver_id: str | None
    ) -> Task:
        self.authorize(actor, TASK_CREATE)
        task = self.get_task(actor, task_id)
        try:
            binding = self.service.binding(actor, task_id, operation)
            self._rea_guard(actor, TASK_CREATE, self._default_rea_root(task.repo_path), approver_id)
            if operation == "cancel":
                return self.service.cancel(actor, task_id, binding=binding)
            if task.state != TaskState.AWAITING_APPROVAL:
                raise ControlPlaneError("task is not awaiting approval")
            if operation == "approve":
                return self.service.approve(actor, task_id, binding=binding, rea_operator=True)
            if operation == "deny" and reason.strip():
                return self.service.deny(actor, task_id, reason.strip(), binding=binding)
            raise ControlPlaneError("invalid decision or missing reason")
        except ServiceError as exc:
            raise ControlPlaneError(str(exc)) from exc

    def _rea_root_for(self, task: Task, rea_root: str | Path | None) -> Path:
        if rea_root is not None:
            return Path(rea_root)
        return self._default_rea_root(task.repo_path)

    def guard_stream(
        self, actor: Actor, task_id: UUID | str, rea_root: str | Path | None = None
    ) -> Task:
        self.authorize(actor, TASK_STREAM)
        try:
            task = self.service.get(actor, task_id)
        except ServiceError as exc:
            if str(exc) == "task not found":
                raise ControlPlaneNotFound(str(exc)) from exc
            raise ControlPlaneError(str(exc)) from exc
        self._rea_guard(actor, TASK_STREAM, self._rea_root_for(task, rea_root))
        return task

    def verify_audit(self, actor: Actor, rea_root: str | Path | None = None) -> AuditReport:
        self.authorize(actor, AUDIT_VERIFY)
        root = Path(rea_root) if rea_root is not None else (self.settings.repo_root or Path.cwd())
        self._rea_guard(actor, AUDIT_VERIFY, root)
        try:
            ledger_events = self.bridge.verify()
        except LedgerError as exc:
            raise ControlPlaneError(f"audit ledger verification failed: {exc}") from exc
        audit_log = AuditLog(self.service.store)
        if not audit_log.verify_chain():
            raise ControlPlaneError("audit log hash-chain verification failed")
        return AuditReport(
            verified=True,
            ledger_events=ledger_events,
            audit_events=len(audit_log.events()),
        )

    def audit_event_summaries(
        self, actor: Actor, rea_root: str | Path | None = None
    ) -> list[AuditEventSummary]:
        self.authorize(actor, AUDIT_VERIFY)
        root = Path(rea_root) if rea_root is not None else (self.settings.repo_root or Path.cwd())
        self._rea_guard(actor, AUDIT_VERIFY, root)
        return [
            AuditEventSummary(
                sequence=event.sequence,
                occurred_at=event.occurred_at,
                actor=event.actor,
                action=event.action,
                decision=event.decision,
            )
            for event in self.service.audit.events()
        ]

    def cost_report(self, actor: Actor, rea_root: str | Path | None = None) -> CostReport:
        self.authorize(actor, COST_REPORT)
        root = Path(rea_root) if rea_root is not None else (self.settings.repo_root or Path.cwd())
        self._rea_guard(actor, COST_REPORT, root)
        ledgers: list[tuple[Path, Path]] = [(self.bridge.path, ledger_key_path(self.bridge.path))]
        if self.settings.cost_audit_path is not None:
            capture_path = self.settings.cost_audit_path
            ledgers.append(
                (
                    capture_path.with_suffix(capture_path.suffix + ".sqlite3"),
                    capture_path.with_suffix(capture_path.suffix + ".ed25519"),
                )
            )
        seen: set[Path] = set()
        models: dict[str, tuple[int, int, Decimal]] = {}
        record_count = 0
        for path, key_path in ledgers:
            if path in seen:
                continue
            seen.add(path)
            for model, prompt, completion, cost in self._read_cost_lines(path, key_path):
                record_count += 1
                prior_prompt, prior_completion, prior_cost = models.get(model, (0, 0, Decimal(0)))
                models[model] = (
                    prior_prompt + prompt,
                    prior_completion + completion,
                    prior_cost + cost,
                )
        total_prompt = sum(value[0] for value in models.values())
        total_completion = sum(value[1] for value in models.values())
        total_cost = sum((value[2] for value in models.values()), Decimal(0))
        return CostReport(
            records=record_count,
            prompt_tokens=total_prompt,
            completion_tokens=total_completion,
            total_tokens=total_prompt + total_completion,
            estimated_cost=str(total_cost),
            models=[
                ModelCost(
                    model=model,
                    prompt_tokens=value[0],
                    completion_tokens=value[1],
                    estimated_cost=str(value[2]),
                )
                for model, value in sorted(models.items())
            ],
        )

    def _read_cost_lines(self, path: Path, key_path: Path) -> list[tuple[str, int, int, Decimal]]:
        if not path.exists():
            return []
        if path == self.bridge.path:
            records = self.bridge.records()
        else:
            if not key_path.exists():
                raise ControlPlaneError(f"cost ledger signing key is unavailable: {path.name}")
            key = Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
            ledger = AuditLedger(path, key, "sovereign")
            try:
                records = ledger.safe_records()
            finally:
                ledger.close()
        lines: list[tuple[str, int, int, Decimal]] = []
        for record in records:
            if record.get("event_type") not in {"COST", "COST_LIMIT_HIT"}:
                continue
            parsed = _cost_payload(record.get("payload"))
            if parsed is not None:
                lines.append(parsed)
        return lines

    def record_stream_disconnect(self, actor: Actor, task_id: UUID | str) -> None:
        with suppress(Exception):
            self.service.audit.append(actor.actor_id, "stream_cancelled", str(task_id), "cancelled")
        with self._stream_lock:
            self._stream_cancellations += 1

    def _collect_events(self, actor: Actor, task_id: UUID | str) -> tuple[StreamEvent, ...]:
        task = self.service.get(actor, task_id)
        audit_events = self.service.events(actor, task_id)
        merged: list[tuple[datetime, int, int, str, dict[str, object]]] = []
        for event in audit_events:
            occurred = _aware(event.occurred_at)
            name = _event_name(event.action, event.decision)
            if (
                event.action == "worker_completed"
                and event.metadata.get("verification_status") != "PASS"
            ):
                name = "verification_failed"
            merged.append(
                (
                    occurred,
                    0,
                    event.sequence,
                    name,
                    {
                        "event": name,
                        "source": "audit",
                        "sequence": event.sequence,
                        "occurred_at": event.occurred_at.isoformat(),
                        "action": event.action,
                        "decision": event.decision,
                        "target": event.target,
                        "metadata": _safe_value(event.metadata),
                    },
                )
            )
        for record in self.bridge.records():
            payload = record.get("payload")
            if not _record_belongs_to_task(record, payload, task_id):
                continue
            event_type = str(record.get("event_type", ""))
            name, data = _ledger_event(event_type, payload)
            merged.append(
                (
                    _parse_timestamp(str(record.get("timestamp", ""))),
                    1,
                    int(str(record.get("id", 0))),
                    name,
                    data,
                )
            )
        merged.sort(key=lambda item: (item[0], item[1], item[2]))
        del task
        return tuple(
            StreamEvent(id=index, event=item[3], data=item[4])
            for index, item in enumerate(merged, 1)
        )

    async def stream(
        self,
        actor: Actor,
        task_id: UUID | str,
        is_disconnected: Callable[[], Awaitable[bool]],
        on_disconnect: Callable[[], None],
        *,
        after: int = 0,
        poll_interval: float = 0.05,
        max_seconds: float = 30.0,
    ) -> AsyncIterator[str]:
        seen = after
        started = time.monotonic()
        try:
            while True:
                if await is_disconnected():
                    on_disconnect()
                    return
                try:
                    events = self._collect_events(actor, task_id)
                    task = self.service.get(actor, task_id)
                except (ServiceError, ControlPlaneError):
                    return
                for event in events:
                    if event.id > seen:
                        yield _format_sse(event)
                        seen = event.id
                if task.state in TERMINAL_STATES:
                    return
                if time.monotonic() - started >= max_seconds:
                    return
                await asyncio.sleep(poll_interval)
        except asyncio.CancelledError:
            on_disconnect()
            raise


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _parse_timestamp(value: str) -> datetime:
    try:
        return _aware(datetime.fromisoformat(value))
    except ValueError:
        return datetime.min.replace(tzinfo=UTC)


def _is_sensitive(key: str) -> bool:
    lowered = key.lower()
    return any(fragment in lowered for fragment in _SENSITIVE_FRAGMENTS)


def _safe_value(value: object) -> object:
    if isinstance(value, dict):
        return {
            str(key): _safe_value(item)
            for key, item in value.items()
            if not _is_sensitive(str(key))
        }
    if isinstance(value, list | tuple):
        return [_safe_value(item) for item in value]
    if isinstance(value, str) and len(value) > 2_000:
        return value[:2_000]
    return value


def _event_name(action: str, decision: str) -> str:
    lowered = action.lower()
    outcome = decision.lower()
    if "plan" in lowered:
        return "plan_generated"
    if "repair" in lowered:
        return "repair_attempt"
    if "verif" in lowered or lowered in {"worker_completed", "worker_failed"}:
        success = outcome in {"accepted", "succeeded", "passed", "completed", "approved"}
        return "verification_passed" if success else "verification_failed"
    if any(token in lowered for token in ("code", "apply", "edit", "workspace")):
        return "code_applied"
    if lowered == "submit":
        return "task_created"
    if lowered == "approve":
        return "task_approved"
    if lowered in {"execute_requested", "worker_claimed"}:
        return "task_running"
    if lowered in {"cancel", "deny"} or "fail" in lowered:
        return "task_failed"
    if "cost" in lowered:
        return "cost_recorded"
    return lowered or "progress"


def _record_belongs_to_task(
    record: dict[str, object], payload: object, task_id: UUID | str
) -> bool:
    if record.get("event_type") == "TASK":
        task = _task_payload(payload)
        return task is not None and task[0] == str(task_id)
    return str(task_id) in json.dumps(payload, sort_keys=True, default=str)


def _task_payload(payload: object) -> tuple[str, str] | None:
    if not isinstance(payload, list) or len(payload) != 2:
        return None
    identity, state = payload
    if not isinstance(identity, str) or not isinstance(state, str):
        return None
    return identity, state


def _ledger_event(event_type: str, payload: object) -> tuple[str, dict[str, object]]:
    if event_type == "TASK":
        task = _task_payload(payload)
        state = task[1] if task is not None else ""
        names = {
            "Pending": "task_created",
            "Approved": "task_approved",
            "Running": "task_running",
            "Completed": "task_completed",
            "Failed": "task_failed",
        }
        name = names.get(state, "task_progress")
        return name, {
            "event": name,
            "source": "ledger",
            "state": state,
            "task_id": task[0] if task is not None else "",
        }
    names = {
        "VERIFICATION_SUCCESS": "verification_passed",
        "VERIFICATION_FAILED": "verification_failed",
        "REPAIR_ATTEMPT": "repair_attempt",
        "REA_GATE_PASSED": "rea_gate_passed",
        "COST": "cost_recorded",
        "COST_LIMIT_HIT": "cost_recorded",
        "GIT_MUTATION": "code_applied",
    }
    name = names.get(event_type, event_type.lower() or "progress")
    safe_payload = _safe_value(payload)
    data: dict[str, object] = {
        "event": name,
        "source": "ledger",
        "event_type": event_type,
    }
    if isinstance(safe_payload, dict):
        for key in (
            "decision",
            "event_type",
            "stage",
            "state",
            "model",
            "prompt_tokens",
            "completion_tokens",
            "estimated_cost",
        ):
            if key in safe_payload:
                data[key] = safe_payload[key]
    return name, data


def _cost_payload(payload: object) -> tuple[str, int, int, Decimal] | None:
    candidate: object = payload
    if isinstance(payload, dict) and isinstance(payload.get("evidence_reference"), str):
        reference = payload["evidence_reference"]
        try:
            candidate = json.loads(reference)
        except json.JSONDecodeError:
            candidate = None
    if not isinstance(candidate, dict):
        return None
    try:
        model = str(candidate["model"])
        prompt = int(candidate["prompt_tokens"])
        completion = int(candidate["completion_tokens"])
        cost = Decimal(str(candidate["estimated_cost"]))
    except (KeyError, TypeError, ValueError, InvalidOperation):
        return None
    if not model or prompt < 0 or completion < 0 or not cost.is_finite() or cost < 0:
        return None
    return model, prompt, completion, cost


def _format_sse(event: StreamEvent) -> str:
    payload = json.dumps(event.data, sort_keys=True, separators=(",", ":"))
    return f"id: {event.id}\nevent: {event.event}\ndata: {payload}\n\n"
