"""Owned process-group cleanup without invoking a shell."""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys
from typing import Any


class ProcessTree:
    def __init__(self, process: subprocess.Popen[bytes]) -> None:
        self.process = process
        self._kernel: Any = None
        self._job: Any = None
        if sys.platform == "win32":
            from ctypes import wintypes

            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
            kernel.CreateJobObjectW.restype = wintypes.HANDLE
            kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            kernel.AssignProcessToJobObject.restype = wintypes.BOOL
            kernel.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
            kernel.TerminateJobObject.restype = wintypes.BOOL
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel.CloseHandle.restype = wintypes.BOOL
            job = kernel.CreateJobObjectW(None, None)
            if not job:
                raise OSError("process isolation unavailable")
            if not kernel.AssignProcessToJobObject(job, int(getattr(process, "_handle", 0))):
                kernel.CloseHandle(job)
                raise OSError("process isolation unavailable")
            self._kernel = kernel
            self._job = job

    def close(self) -> None:
        if self._kernel is not None and self._job is not None:
            self._kernel.TerminateJobObject(self._job, 125)
            self._kernel.CloseHandle(self._job)
            self._job = None
        elif os.name != "nt":
            try:
                kill_group: Any = getattr(os, "killpg", None)
                kill_group(self.process.pid, getattr(signal, "SIGKILL", 9))
            except ProcessLookupError:
                pass
