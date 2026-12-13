"""Canonical containment for workspace-controlled filesystem inputs."""

from __future__ import annotations

from pathlib import Path, PureWindowsPath


def configured_file(raw: str | Path) -> Path:
    path = Path(raw)
    if ".." in path.parts or "\x00" in str(path):
        raise ValueError("invalid configured file path")
    absolute = path.absolute()
    for component in (*reversed(absolute.parents), absolute):
        if component.is_symlink() or component.is_junction():
            raise ValueError("configured file aliases are not accepted")
    return absolute


def contained_path(root: Path, raw: str | Path) -> Path:
    base = root.resolve(strict=True)
    value = str(raw)
    relative = Path(value)
    if (
        not value
        or "\x00" in value
        or ".." in relative.parts
        or ".." in PureWindowsPath(value).parts
        or relative.is_absolute()
        or PureWindowsPath(value).drive
        or "\\" in value
        or ":" in value
    ):
        raise ValueError("invalid workspace-relative path")
    candidate = base / relative
    current = base
    for part in relative.parts:
        current = current / part
        if current.is_symlink() or current.is_junction():
            raise ValueError("filesystem aliases are not accepted")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(base):
        raise ValueError("path escapes workspace root")
    return resolved
