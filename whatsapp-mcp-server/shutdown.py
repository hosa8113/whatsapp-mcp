"""Shutdown state shared by the MCP server and its tool code (stdlib only).

lifecycle.py starts the shutdown (stdin EOF, SIGTERM, SIGINT, a broken
stdout). Tool calls run in worker threads and only read the state:

- stopping(): True once the shutdown has begun; it is never reset.
- wait(seconds): a sleep that ends early when the shutdown begins
  (wait_for_message polls with it).
- begin_send(): called right before POST /api/send. Once the shutdown has
  begun it refuses, and the message is definitely not sent. Otherwise it
  records that the current call has handed a message to the bridge, so an
  interrupted call is reported as "delivery unknown", never as "not sent".
  Both decisions are taken under the same lock as request_stop(), so every
  send attempt is on exactly one side of the shutdown.
- register_child()/unregister_child(): the regex worker and ffmpeg processes
  started by tool calls. kill_children() kills every registered process. A
  process started after the shutdown began is refused at registration; its
  owner kills it. Processes are signalled through a pidfd where available, so
  a PID that was already reaped and reused can never be hit. Only processes
  registered here are ever signalled; there is no search by name.
"""

import os
import signal
import subprocess
import threading
import time
from typing import Dict, List, Optional, Tuple

_lock = threading.Lock()
_stop = threading.Event()
_reason: Optional[str] = None
_stop_time: Optional[float] = None
_children: Dict[int, Tuple[str, subprocess.Popen, Optional[int]]] = {}
_local = threading.local()


class CallState:
    """Progress of one tool call, owned by the thread that runs it."""

    __slots__ = ("tool", "send_started")

    def __init__(self, tool: str):
        self.tool = tool
        self.send_started = False


def stopping() -> bool:
    return _stop.is_set()


def reason() -> Optional[str]:
    return _reason


def stop_time() -> Optional[float]:
    """time.monotonic() when the shutdown began, or None."""
    return _stop_time


def request_stop(why: str) -> bool:
    """Begin the shutdown; True only for the first request."""
    global _reason, _stop_time
    with _lock:
        if _stop.is_set():
            return False
        _reason = why
        _stop_time = time.monotonic()
        _stop.set()
    return True


def wait(seconds: float) -> bool:
    """Sleep up to seconds; return True as soon as the shutdown has begun."""
    return _stop.wait(seconds)


def bind_call(state: Optional[CallState]) -> None:
    _local.call = state


def current_call() -> Optional[CallState]:
    return getattr(_local, "call", None)


def begin_send() -> bool:
    """Permit handing a message to the bridge, unless the shutdown has begun."""
    with _lock:
        if _stop.is_set():
            return False
        state = current_call()
        if state is not None:
            state.send_started = True
        return True


def _open_pidfd(pid: int) -> Optional[int]:
    try:
        return os.pidfd_open(pid)
    except (AttributeError, OSError):
        return None


def register_child(kind: str, proc: subprocess.Popen) -> bool:
    """Track a child process; False (and nothing tracked) once stopping.

    Must be called right after Popen, before the child can have been reaped.
    """
    pidfd = _open_pidfd(proc.pid)
    with _lock:
        if not _stop.is_set():
            _children[id(proc)] = (kind, proc, pidfd)
            return True
    if pidfd is not None:
        os.close(pidfd)
    return False


def unregister_child(proc: subprocess.Popen) -> None:
    with _lock:
        entry = _children.pop(id(proc), None)
        if entry is not None and entry[2] is not None:
            os.close(entry[2])


def kill_children() -> List[str]:
    """SIGKILL every registered child that is still running; returns their kinds."""
    killed = []
    with _lock:
        for kind, proc, pidfd in _children.values():
            if proc.returncode is not None:
                continue
            try:
                if pidfd is not None:
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                else:
                    proc.kill()
            except ProcessLookupError:
                continue
            except OSError:
                continue
            killed.append(kind)
    return killed


def reap_children(timeout: float) -> int:
    """Wait up to timeout for registered children to end; returns how many are left."""
    with _lock:
        procs = [proc for _, proc, _ in _children.values()]
    deadline = time.monotonic() + timeout
    left = 0
    for proc in procs:
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            left += 1
    return left


def child_count() -> int:
    with _lock:
        return len(_children)


def reset_for_tests() -> None:
    """Forget the shutdown state (in-process tests only; never in production)."""
    global _reason, _stop_time
    with _lock:
        _stop.clear()
        _reason = None
        _stop_time = None
