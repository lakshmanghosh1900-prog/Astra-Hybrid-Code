from pathlib import Path

import pytest

from astra_coder.git_safety import GitSafety, GitSafetyError, SubprocessGitRunner
from astra_coder.tools import RunCommandInput, ToolMesh, WritePatchInput
from test_git_safety import git, make_repo


def test_native_hooks_never_execute(tmp_path: Path) -> None:
    root = make_repo(tmp_path)
    marker = root / "executed"
    hook = root / ".git/hooks/pre-commit"
    hook.write_text("#!/bin/sh\ntouch executed\nexit 1\n")
    hook.chmod(0o755)
    (root / "tracked.txt").write_text("changed")
    git(root, "add", ".")
    result = SubprocessGitRunner().run(["commit", "-m", "safe"], root)
    assert result.returncode == 0
    assert not marker.exists()


@pytest.mark.parametrize("command", ["commit", "push", "merge", "rebase", "tag", "config", "-c"])
def test_tool_git_mutations_denied(tmp_path: Path, command: str) -> None:
    result = ToolMesh(tmp_path).run_command(RunCommandInput(argv=["git", command]))
    assert not result.ok
    assert "REA" in (result.error or "")


@pytest.mark.parametrize("path", [".git/hooks/pre-commit", ".git/config", ".GIT/hooks/x"])
def test_hook_metadata_writes_denied(tmp_path: Path, path: str) -> None:
    assert not ToolMesh(tmp_path).write_patch(WritePatchInput(path=path, content="bad")).ok
    assert not (tmp_path / path).exists()


def test_checkpoint_and_discard_require_identity(tmp_path: Path) -> None:
    root = make_repo(tmp_path)
    manager = GitSafety(root, worktree_parent=tmp_path / "tasks")
    workspace = manager.create_worktree("denied")
    (workspace.path / "preserve").write_text("work")
    with pytest.raises(GitSafetyError, match="authenticated"):
        manager.checkpoint("denied", "denied")
    with pytest.raises(GitSafetyError, match="authenticated"):
        manager.rollback("denied")
    assert (workspace.path / "preserve").read_text() == "work"
