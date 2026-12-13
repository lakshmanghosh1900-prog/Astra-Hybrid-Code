"""Bounded binary subprocess collection for sandbox command transports."""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event, Thread
from typing import BinaryIO

from .call_bounds import finite_timeout
from .process_tree import ProcessTree
from .redaction import SecretRedactor


@dataclass(frozen=True)
class BoundedProcessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    truncated: bool = False


def run_bounded(
    argv: Sequence[str],
    timeout: float,
    *,
    cwd: Path | None = None,
    stdin: str | None = None,
    max_bytes: int = 100_000,
    max_lines: int = 2_000,
) -> BoundedProcessResult:
    finite_timeout(timeout)
    if (
        type(max_bytes) is not int
        or type(max_lines) is not int
        or not 1 <= max_bytes <= 2_000_000
        or not 1 <= max_lines <= 20_000
    ):
        raise ValueError("invalid output bounds")
    if stdin is not None and len(stdin.encode("utf-8")) > 2_000_000:
        raise ValueError("stdin limit exceeded")
    deadline = time.monotonic() + timeout
    process = subprocess.Popen(  # noqa: S603
        list(argv),
        cwd=cwd,
        stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        bufsize=0,
        start_new_session=os.name != "nt",
    )
    try:
        tree = ProcessTree(process)
    except OSError:
        process.kill()
        process.wait(timeout=1)
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()
        raise
    chunks: Queue[tuple[int, bytes | None]] = Queue(maxsize=8)
    stopped = Event()

    def offer(item: tuple[int, bytes | None]) -> None:
        while not stopped.is_set():
            try:
                chunks.put(item, timeout=0.02)
                return
            except Full:
                continue

    def read_stream(stream: BinaryIO, channel: int) -> None:
        try:
            while not stopped.is_set():
                chunk = stream.read(4096)
                if not chunk:
                    break
                offer((channel, chunk))
        except OSError:
            pass
        finally:
            stream.close()
            offer((channel, None))

    def write_input() -> None:
        stream = process.stdin
        if stream is not None:
            try:
                payload = memoryview((stdin or "").encode("utf-8"))
                while payload and not stopped.is_set():
                    written = stream.write(payload[:4096])
                    if not written:
                        break
                    payload = payload[written:]
            except OSError:
                pass
            finally:
                stream.close()

    assert process.stdout is not None and process.stderr is not None
    for channel, stream in enumerate((process.stdout, process.stderr)):
        Thread(target=read_stream, args=(stream, channel), daemon=True).start()
    if stdin is not None:
        Thread(target=write_input, daemon=True).start()
    outputs = [bytearray(), bytearray()]
    size = lines = finished = 0
    timed_out = truncated = False
    try:
        while finished < 2 or process.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                channel, chunk = chunks.get(timeout=min(remaining, 0.02))
            except Empty:
                continue
            if chunk is None:
                finished += 1
                continue
            allowed = chunk[: max_bytes - size]
            remaining_lines = max_lines - lines
            if allowed.count(b"\n") > remaining_lines:
                boundary = 0
                for _ in range(remaining_lines):
                    boundary = allowed.index(b"\n", boundary) + 1
                allowed = allowed[:boundary]
            outputs[channel].extend(allowed)
            size += len(allowed)
            lines += allowed.count(b"\n")
            if len(allowed) < len(chunk):
                truncated = True
                break
        if timed_out or truncated:
            tree.close()
            if process.poll() is None:
                process.kill()
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            process.kill()
            timed_out = True
    finally:
        stopped.set()
        tree.close()
        if process.poll() is None:
            process.kill()
    return BoundedProcessResult(
        124 if timed_out else 125 if truncated else process.returncode or 0,
        SecretRedactor().redact(outputs[0].decode("utf-8", errors="ignore")),
        SecretRedactor().redact(outputs[1].decode("utf-8", errors="ignore")),
        timed_out,
        truncated,
    )
