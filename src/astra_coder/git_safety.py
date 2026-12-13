"""Git worktree and rollback safety that never mutates the user's worktree."""

from __future__ import annotations

import os
import re
import shutil
import uuid
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from .auth import require_authenticated
from .git_mutation import (
    CleanupEvidence,
    GitMutationDenied,
    GitOperationToken,
    TrustedGitMutationService,
)
from .policy import Actor
from .process_bounds import run_bounded
from .rea.gate import enforce_rea_gate


class GitSafetyError(RuntimeError):
    """A Git safety operation failed or would be unsafe."""


class GitResult(BaseModel):
    returncode: int
    stdout: str = ""
    stderr: str = ""


class TaskWorkspace(BaseModel):
    model_config = ConfigDict(frozen=True)

    task_id: str
    path: Path
    base_revision: str = Field(min_length=1)


class Checkpoint(BaseModel):
    model_config = ConfigDict(frozen=True)

    task_id: str
    revision: str
    message: str


class GitRunner(Protocol):
    def run(self, argv: Sequence[str], cwd: Path) -> GitResult: ...


class SubprocessGitRunner:
    def run(self, argv: Sequence[str], cwd: Path) -> GitResult:
        git_binary = shutil.which("git")
        if git_binary is None:
            raise GitSafetyError("git executable is unavailable")
        try:
            completed = run_bounded(
                [
                    git_binary,
                    "-c",
                    f"core.hooksPath={os.devnull}",
                    "-c",
                    "core.fsmonitor=false",
                    *argv,
                ],
                30,
                cwd=cwd,
            )
        except OSError:
            raise GitSafetyError("git could not start") from None
        if completed.timed_out or completed.truncated:
            raise GitSafetyError("git execution or output limit exceeded")
        return GitResult(
            returncode=completed.returncode, stdout=completed.stdout, stderr=completed.stderr
        )


class GitSafety:
    _TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")

    def __init__(
        self,
        root: str | Path,
        *,
        worktree_parent: str | Path | None = None,
        runner: GitRunner | None = None,
        principal: Actor | None = None,
        approver_id: str | None = None,
        mutation_service: TrustedGitMutationService | None = None,
        operation_token_provider: Callable[[str, TaskWorkspace], GitOperationToken] | None = None,
        cleanup_evidence_provider: Callable[[TaskWorkspace], CleanupEvidence] | None = None,
        _allow_legacy_mutation_for_tests: bool = False,
    ) -> None:
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise GitSafetyError("repository root must be a directory")
        self.runner = runner or SubprocessGitRunner()
        self.principal = principal
        self.approver_id = approver_id
        self.mutation_service = mutation_service
        self.operation_token_provider = operation_token_provider
        self.cleanup_evidence_provider = cleanup_evidence_provider
        self._allow_legacy_mutation_for_tests = _allow_legacy_mutation_for_tests
        self.worktree_parent = (
            Path(worktree_parent).resolve()
            if worktree_parent is not None
            else self.root.parent / f".{self.root.name}.astra-worktrees"
        )
        self._workspaces: dict[str, TaskWorkspace] = {}
        self._ensure_repo()

    def create_worktree(self, task_id: str, base_revision: str | None = None) -> TaskWorkspace:
        self._validate_task_id(task_id)
        if task_id in self._workspaces:
            raise GitSafetyError("task worktree already exists")
        base = base_revision or self._git_text(["rev-parse", "HEAD"])
        self.worktree_parent.mkdir(parents=True, exist_ok=True)
        path = self.worktree_parent / task_id
        if path.exists():
            raise GitSafetyError("task worktree path already exists")
        self._git(["worktree", "add", "--detach", str(path), base])
        workspace = TaskWorkspace(task_id=task_id, path=path, base_revision=base)
        self._workspaces[task_id] = workspace
        return workspace

    def current_revision(self) -> str:
        """Return the repository revision that a task approval must bind to."""
        return self._git_text(["rev-parse", "HEAD"])

    def checkpoint(
        self, task_id: str, message: str, *, token: GitOperationToken | None = None
    ) -> Checkpoint:
        workspace = self._workspace(task_id)
        self._authorize("GIT_COMMIT", workspace, token=token)
        if not message.strip() or "\n" in message:
            raise GitSafetyError("checkpoint message must be a single non-empty line")
        self._git(["add", "--all"], cwd=workspace.path)
        self._git(
            [
                "-c",
                "user.name=Astra Coder",
                "-c",
                "user.email=astra@localhost",
                "commit",
                "-m",
                message,
            ],
            cwd=workspace.path,
        )
        revision = self._git_text(["rev-parse", "HEAD"], cwd=workspace.path)
        return Checkpoint(task_id=task_id, revision=revision, message=message)

    def diff(self, task_id: str) -> str:
        workspace = self._workspace(task_id)
        return self._git_text(
            ["diff", f"{workspace.base_revision}..HEAD", "--"], cwd=workspace.path
        )

    def rollback(self, task_id: str, *, evidence: CleanupEvidence | None = None) -> None:
        workspace = self._workspace(task_id)
        if workspace.path.resolve() == self.root:
            raise GitSafetyError("refusing to rollback the user's root worktree")
        self._require_identity(workspace)
        self._authorize_cleanup(workspace, evidence)
        self._git(["worktree", "remove", "--force", str(workspace.path)])
        self._git(["worktree", "prune"])
        self._workspaces.pop(task_id, None)

    def _authorize_cleanup(
        self, workspace: TaskWorkspace, evidence: CleanupEvidence | None
    ) -> None:
        if self.mutation_service is not None:
            supplied = evidence
            if supplied is None and self.cleanup_evidence_provider is not None:
                supplied = self.cleanup_evidence_provider(workspace)
            if supplied is None:
                raise GitSafetyError("cleanup requires signed merge or sovereign-discard evidence")
            try:
                self.mutation_service.authorize_cleanup(
                    supplied,
                    workspace=workspace.path,
                    repo_root=self.root,
                    runner=self.runner,
                )
            except GitMutationDenied as exc:
                raise GitSafetyError(f"cleanup denied: {exc}") from None
            return
        if not self._allow_legacy_mutation_for_tests:
            raise GitSafetyError("cleanup requires a trusted Git mutation service")
        self._rea_gate("GIT_DISCARD", workspace)

    def _require_identity(self, workspace: TaskWorkspace) -> None:
        if self.principal is None:
            raise GitSafetyError("authenticated Git principal required")
        require_authenticated(self.principal)
        self.task_status_porcelain(workspace.task_id)
        branch = self.runner.run(["symbolic-ref", "-q", "HEAD"], workspace.path)
        if branch.returncode != 1:
            raise GitSafetyError("Git mutations require a detached task worktree")

    def _rea_gate(self, action: str, workspace: TaskWorkspace) -> None:
        del workspace
        assert self.principal is not None
        result = enforce_rea_gate(
            repo_root=self.root,
            actor_id=self.principal.actor_id,
            role=self.principal.role,
            action=action,
            approver_id=self.approver_id,
        )
        if not result.allowed or not all(result.checks.values()):
            raise GitSafetyError("Git mutation denied by REA")

    def _authorize(
        self, action: str, workspace: TaskWorkspace, *, token: GitOperationToken | None = None
    ) -> None:
        self._require_identity(workspace)
        if self.mutation_service is not None:
            supplied = token
            if supplied is None and self.operation_token_provider is not None:
                supplied = self.operation_token_provider(action, workspace)
            if supplied is None:
                raise GitSafetyError("signed Stage 08 operation token required")
            commit_sha = self._git_text(["rev-parse", "HEAD"], cwd=workspace.path)
            try:
                self.mutation_service.authorize(supplied, operation=action, commit_sha=commit_sha)
            except GitMutationDenied as exc:
                raise GitSafetyError(f"Git mutation denied: {exc}") from None
            return
        if not self._allow_legacy_mutation_for_tests:
            raise GitSafetyError("trusted Git mutation service required")
        self._rea_gate(action, workspace)

    def status_porcelain(self) -> str:
        return self._git_text(["status", "--porcelain=v1", "-z"])

    def task_status_porcelain(self, task_id: str) -> str:
        path = self._registered_task_path(task_id)
        return self._git_text(["status", "--porcelain=v1", "-z"], cwd=path)

    def task_diff(self, task_id: str, revision: str) -> str:
        path = self._registered_task_path(task_id)
        if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", revision):
            raise GitSafetyError("invalid base revision")
        return self._git_text(["diff", "--no-ext-diff", "--no-textconv", revision, "--"], cwd=path)

    def _registered_task_path(self, task_id: str) -> Path:
        self._validate_task_id(task_id)
        path = self.worktree_parent / task_id
        if path.resolve() != path or path == self.root:
            raise GitSafetyError("refusing to read root status as task status")
        registered = self._git_text(["worktree", "list", "--porcelain", "-z"]).split("\x00")
        if not path.is_dir() or not any(
            entry.startswith("worktree ") and Path(entry[9:]) == path for entry in registered
        ):
            raise GitSafetyError("unknown task workspace")
        common_dir = ["rev-parse", "--path-format=absolute", "--git-common-dir"]
        if Path(self._git_text(common_dir, cwd=path)) != Path(self._git_text(common_dir)):
            raise GitSafetyError("task workspace belongs to another repository")
        if Path(self._git_text(["rev-parse", "--show-toplevel"], cwd=path)) != path:
            raise GitSafetyError("task workspace is not a worktree root")
        return path

    def _workspace(self, task_id: str) -> TaskWorkspace:
        try:
            return self._workspaces[task_id]
        except KeyError as exc:
            raise GitSafetyError("unknown task workspace") from exc

    def _ensure_repo(self) -> None:
        self._git(["rev-parse", "--show-toplevel"])

    def _validate_task_id(self, task_id: str) -> None:
        if not self._TASK_ID.fullmatch(task_id):
            raise GitSafetyError("task id contains unsafe path characters")

    def _git_text(self, argv: Sequence[str], cwd: Path | None = None) -> str:
        result = self._git(argv, cwd=cwd)
        return result.stdout.strip()

    def _git(self, argv: Sequence[str], cwd: Path | None = None) -> GitResult:
        if any(value in {"add", "commit", "reset", "worktree", "clean"} for value in argv):
            from .rea.receipt import append_audit_event

            append_audit_event(
                self.worktree_parent / "git-audit.json",
                event_id=uuid.uuid4().hex,
                event_type="GIT_MUTATION",
                actor_type="SYSTEM_VERIFIER",
                actor_identity="git-safety",
                authorization_id=None,
                decision="PENDING",
                evidence_reference=str(list(argv)),
            )
        result = self.runner.run(argv, cwd or self.root)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()[:2_000]
            raise GitSafetyError(f"git command failed: {detail}")
        return result
