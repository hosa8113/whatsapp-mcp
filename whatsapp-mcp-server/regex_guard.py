"""Evaluate an untrusted regular expression with a hard time limit.

Python's re module cannot be interrupted, and short patterns such as
"(a+)+$" backtrack exponentially on crafted message contents. Matching
therefore runs in a separate Python process (isolated mode, no site
packages, empty environment, so no token is inherited) that is killed when a
single search exceeds the time limit. The worker only talks to us through
pipes and never writes to our stdout (the MCP stdio channel).

The worker also limits itself before it accepts any input, so that it cannot
outlive or overload the MCP server even if the server is killed (SIGKILL) and
never gets to call close():

- Linux: PR_SET_PDEATHSIG sends SIGKILL to the worker when its parent dies.
  If the parent already died before the signal was registered, the parent
  PID no longer matches and the worker exits. The signal is tied to the
  thread that started the worker, so a GuardedPattern must be used and
  closed on one thread (wait_for_message does this within a single call).
- RLIMIT_CPU caps the worker's total CPU time (SIGXCPU/SIGKILL).
- RLIMIT_AS caps its address space (memory errors end the worker).

Each worker is registered with shutdown.py, so a server shutdown kills it at
once; a worker that would start after the shutdown began is killed and the
search fails with RegexTimeout.

The limits are set inside the worker, not through preexec_fn, which is not
safe in a multi-threaded parent. They are resource limits, not a sandbox:
the worker still runs with the user's file system and network permissions.
On Linux a worker that cannot set them refuses to start; on macOS only the
limits the platform supports are applied (no parent-death signal); on
Windows none of them are available.
"""

import json
import os
import selectors
import subprocess
import sys

import shutdown

MATCH_TIMEOUT_SECONDS = 1.0
STARTUP_TIMEOUT_SECONDS = 10.0
# Total CPU seconds per worker. A worker lives for one wait_for_message call
# (at most 120 s) and is single-threaded, so legitimate use stays below this.
WORKER_CPU_LIMIT_SECONDS = 130
# Address space per worker; an idle worker needs about 30 MiB.
WORKER_MEMORY_LIMIT_BYTES = 256 << 20

# The marker comment lets tests find leftover worker processes.
_WORKER = r"""# whatsapp-mcp-regex-worker
import json, os, re, sys
expected_parent, cpu_limit, memory_limit = (int(a) for a in sys.argv[1:4])
try:
    import resource
except ImportError:  # Windows
    resource = None
if sys.platform.startswith("linux"):
    try:
        import ctypes, signal
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:  # PR_SET_PDEATHSIG
            sys.exit(3)
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit + 5))
        resource.setrlimit(resource.RLIMIT_AS, (memory_limit, memory_limit))
    except Exception:
        sys.exit(3)
elif resource is not None:
    for limit, value in ((resource.RLIMIT_CPU, (cpu_limit, cpu_limit + 5)), (resource.RLIMIT_AS, (memory_limit, memory_limit))):
        try:
            resource.setrlimit(limit, value)
        except (ValueError, OSError):
            pass
# The parent may have died before the parent-death signal was registered.
if os.getppid() != expected_parent:
    sys.exit(4)
pattern = re.compile(json.loads(sys.stdin.readline()), re.IGNORECASE)
sys.stdout.write("ready\n")
sys.stdout.flush()
for line in sys.stdin:
    sys.stdout.write("1\n" if pattern.search(json.loads(line)) else "0\n")
    sys.stdout.flush()
"""


class RegexTimeout(Exception):
    """A search exceeded the time limit; the worker has been killed."""


class GuardedPattern:
    """re.search(pattern, text, re.IGNORECASE) with a per-search time limit.

    The worker is started on the first search and reused; always call close()
    (or use it as a context manager).
    """

    def __init__(
        self,
        pattern: str,
        timeout: float = MATCH_TIMEOUT_SECONDS,
        cpu_limit: int = WORKER_CPU_LIMIT_SECONDS,
        memory_limit: int = WORKER_MEMORY_LIMIT_BYTES,
    ):
        self.pattern = pattern
        self.timeout = timeout
        self.cpu_limit = cpu_limit
        self.memory_limit = memory_limit
        self._proc = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _readline(self, timeout: float) -> str:
        with selectors.DefaultSelector() as sel:
            sel.register(self._proc.stdout, selectors.EVENT_READ)
            if not sel.select(timeout):
                self.close()
                raise RegexTimeout("regular expression evaluation exceeded the time limit")
        line = self._proc.stdout.readline()
        if not line:
            self.close()
            raise RegexTimeout("regular expression worker ended unexpectedly")
        return line.strip()

    def _send(self, value: str) -> None:
        try:
            self._proc.stdin.write(json.dumps(value) + "\n")
            self._proc.stdin.flush()
        except OSError:  # the worker ended (e.g. resource limit reached)
            self.close()
            raise RegexTimeout("regular expression worker ended unexpectedly") from None

    def search(self, text: str) -> bool:
        if self._proc is None:
            self._proc = subprocess.Popen(
                [sys.executable, "-I", "-S", "-c", _WORKER,
                 str(os.getpid()), str(self.cpu_limit), str(self.memory_limit)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env={}, text=True, close_fds=True,
            )
            if not shutdown.register_child("regex_worker", self._proc):
                self.close()
                raise RegexTimeout("regular expression worker not started: the server is shutting down")
            self._send(self.pattern)
            if self._readline(STARTUP_TIMEOUT_SECONDS) != "ready":
                self.close()
                raise RegexTimeout("regular expression worker failed to start")
        self._send(text)
        return self._readline(self.timeout) == "1"

    def close(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        shutdown.unregister_child(proc)
        for stream in (proc.stdin, proc.stdout):
            try:
                stream.close()
            except OSError:
                pass
