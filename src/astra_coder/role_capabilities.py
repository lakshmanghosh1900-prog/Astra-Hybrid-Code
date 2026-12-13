"""Capability restriction for trusted Python role transports (defense in depth)."""

import sys
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from .execution_boundary import execution_boundary

_RESTRICTED: ContextVar[bool] = ContextVar("stage09_read_only", default=False)


def _audit(event: str, args: tuple[object, ...]) -> None:
    if not _RESTRICTED.get():
        return
    if event == "open":
        mode, flags = args[1:3]
        if (isinstance(mode, str) and any(c in mode for c in "wax+")) or (
            isinstance(flags, int) and flags & 0x7FF
        ):
            raise PermissionError("role filesystem writes denied")
    if event in {
        "os.remove",
        "os.rename",
        "os.mkdir",
        "os.rmdir",
        "os.link",
        "os.symlink",
        "os.chmod",
        "os.truncate",
        "os.utime",
        "socket.connect",
        "socket.bind",
    }:
        raise PermissionError("role capability denied")


sys.addaudithook(_audit)


@contextmanager
def role_context() -> Iterator[None]:
    with execution_boundary():
        token = _RESTRICTED.set(True)
        try:
            yield
        finally:
            _RESTRICTED.reset(token)
