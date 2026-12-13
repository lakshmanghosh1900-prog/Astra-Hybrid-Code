"""Fail-closed execution boundary for the agent runtime.

The boundary is a defense-in-depth control, not a kernel sandbox. While active it
denies imports of ``ctypes``/``cffi`` (and their native backends), denies direct
``os.system``/``os.popen``/``os.exec*``/``os.spawn*`` calls, and permits subprocess
execution only for an exact argv explicitly authorized by the trusted caller.
Anything else raises :class:`NativeBypassDenied` before native or shell code runs.
"""

from __future__ import annotations

import os
import subprocess
import sys
import types
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from importlib.abc import MetaPathFinder
from importlib.machinery import ModuleSpec
from threading import Lock
from typing import Any, NoReturn

_FORBIDDEN_ROOTS = frozenset({"ctypes", "cffi", "_ctypes", "_cffi_backend"})
_EXEC_NAMES = (
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
)

_PERMITTED_ARGV: ContextVar[frozenset[tuple[str, ...]] | None] = ContextVar(
    "astra_permitted_native_argv", default=None
)
_STATE_LOCK = Lock()
_DEPTH = 0
_FINDER: _ForbiddenImportFinder | None = None
_ORIGINAL_POPEN: Any = subprocess.Popen
_ORIGINAL_SYSTEM = os.system
_ORIGINAL_POPEN_OS = os.popen
_ORIGINAL_OS_CALLS: dict[str, Any] = {}
_REMOVED_MODULES: dict[str, types.ModuleType] = {}


class NativeBypassDenied(ImportError, RuntimeError):
    """Raised when untrusted code attempts a native-code or shell bypass."""


class _ForbiddenImportFinder(MetaPathFinder):
    def find_spec(
        self,
        fullname: str,
        path: Sequence[str] | None = None,
        target: types.ModuleType | None = None,
    ) -> ModuleSpec | None:
        root = fullname.split(".", 1)[0]
        if root in _FORBIDDEN_ROOTS:
            raise NativeBypassDenied(
                f"native-code import is denied by the execution boundary: {fullname}"
            )
        return None


def _argv_key(args: Any) -> tuple[str, ...]:
    if isinstance(args, str | bytes | os.PathLike):
        return (os.fsdecode(args),)
    return tuple(os.fsdecode(part) for part in args)


def _deny_unless_permitted(args: Any) -> None:
    if _DEPTH == 0:
        return
    permitted = _PERMITTED_ARGV.get()
    if permitted is None or _argv_key(args) not in permitted:
        raise NativeBypassDenied(
            "subprocess execution is denied: the exact argv was not authorized"
        )


def _guarded_popen(args: Any, *popenargs: Any, **kwargs: Any) -> Any:
    _deny_unless_permitted(args)
    return _ORIGINAL_POPEN(args, *popenargs, **kwargs)


def _deny_native(*args: Any, **kwargs: Any) -> NoReturn:
    del args, kwargs
    raise NativeBypassDenied("direct native/shell execution is denied by the execution boundary")


def _guarded_system(command: str) -> int:
    del command
    raise NativeBypassDenied("os.system is denied by the execution boundary")


def _guarded_popen_os(cmd: str, *args: Any, **kwargs: Any) -> Any:
    del cmd, args, kwargs
    raise NativeBypassDenied("os.popen is denied by the execution boundary")


def _os_call_names() -> tuple[str, ...]:
    dynamic = tuple(
        name
        for name in dir(os)
        if name.startswith(("spawn", "posix_spawn"))
        and name not in _ORIGINAL_OS_CALLS
        and callable(getattr(os, name, None))
    )
    return (*_EXEC_NAMES, *dynamic)


def _activate() -> None:
    global _DEPTH, _FINDER
    with _STATE_LOCK:
        if _DEPTH == 0:
            finder = _FINDER if _FINDER is not None else _ForbiddenImportFinder()
            _FINDER = finder
            if finder not in sys.meta_path:
                sys.meta_path.insert(0, finder)
            for name in list(sys.modules):
                if name.split(".", 1)[0] in _FORBIDDEN_ROOTS:
                    _REMOVED_MODULES[name] = sys.modules.pop(name)
            subprocess.Popen = _guarded_popen  # type: ignore[assignment,misc]
            os.system = _guarded_system  # type: ignore[assignment]
            os.popen = _guarded_popen_os
            for name in _os_call_names():
                _ORIGINAL_OS_CALLS[name] = getattr(os, name)
                setattr(os, name, _deny_native)
        _DEPTH += 1


def _deactivate() -> None:
    global _DEPTH, _FINDER
    with _STATE_LOCK:
        _DEPTH -= 1
        if _DEPTH > 0:
            return
        subprocess.Popen = _ORIGINAL_POPEN  # type: ignore[misc]
        os.system = _ORIGINAL_SYSTEM
        os.popen = _ORIGINAL_POPEN_OS
        for name, original in _ORIGINAL_OS_CALLS.items():
            setattr(os, name, original)
        _ORIGINAL_OS_CALLS.clear()
        if _FINDER is not None:
            while _FINDER in sys.meta_path:
                sys.meta_path.remove(_FINDER)
            _FINDER = None
        for name, module in _REMOVED_MODULES.items():
            sys.modules.setdefault(name, module)
        _REMOVED_MODULES.clear()
        _DEPTH = 0


def guard_is_active() -> bool:
    return _DEPTH > 0


@contextmanager
def execution_boundary() -> Iterator[None]:
    """Activate the boundary with no native execution authorized."""

    _activate()
    try:
        yield
    finally:
        _deactivate()


@contextmanager
def native_execution_boundary(argv: Sequence[str]) -> Iterator[None]:
    """Activate the boundary and permit exactly one argv for the duration."""

    key = tuple(os.fsdecode(part) for part in argv)
    previous = _PERMITTED_ARGV.get()
    permits = (previous or frozenset()) | {key}
    token = _PERMITTED_ARGV.set(permits)
    _activate()
    try:
        yield
    finally:
        _deactivate()
        _PERMITTED_ARGV.reset(token)
