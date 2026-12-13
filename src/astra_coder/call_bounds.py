"""Bound synchronous calls without letting abandoned workers accumulate."""

from __future__ import annotations

import math
from collections.abc import Callable
from threading import BoundedSemaphore, Event, Lock, Thread

_WORKERS = BoundedSemaphore(8)


def finite_timeout(value: float, *, maximum: float = 3_600.0) -> float:
    if isinstance(value, bool) or not math.isfinite(value) or not 0 < value <= maximum:
        raise ValueError("timeout must be finite, positive and within the execution limit")
    return value


class CallBusyError(RuntimeError):
    """A previous call is still running, or the global worker limit was reached."""


class BoundedCall:
    def __init__(self) -> None:
        self._lock = Lock()
        self._active = False

    def run[ResultT](self, operation: Callable[[], ResultT], timeout: float) -> ResultT:
        finite_timeout(timeout)
        with self._lock:
            if self._active or not _WORKERS.acquire(blocking=False):
                raise CallBusyError("provider execution capacity unavailable")
            self._active = True
        finished = Event()
        result: list[ResultT] = []
        failures: list[BaseException] = []

        def invoke() -> None:
            try:
                result.append(operation())
            except BaseException as failure:
                failures.append(failure)
            finally:
                with self._lock:
                    self._active = False
                _WORKERS.release()
                finished.set()

        worker = Thread(target=invoke, daemon=True, name="astra-provider")
        try:
            worker.start()
        except RuntimeError:
            with self._lock:
                self._active = False
            _WORKERS.release()
            raise CallBusyError("provider execution capacity unavailable") from None
        if not finished.wait(timeout):
            raise TimeoutError("provider deadline exceeded")
        if failures:
            raise failures[0]
        return result[0]
