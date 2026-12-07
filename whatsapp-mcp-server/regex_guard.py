"""Evaluate an untrusted regular expression with a hard time limit.

Python's re module cannot be interrupted, and short patterns such as
"(a+)+$" backtrack exponentially on crafted message contents. Matching
therefore runs in a separate Python process (isolated mode, no site
packages, empty environment, so no token is inherited) that is killed when a
single search exceeds the time limit. The worker only talks to us through
pipes and never writes to our stdout (the MCP stdio channel).
"""

import json
import selectors
import subprocess
import sys

MATCH_TIMEOUT_SECONDS = 1.0
STARTUP_TIMEOUT_SECONDS = 10.0

# The marker comment lets tests find leftover worker processes.
_WORKER = r"""# whatsapp-mcp-regex-worker
import json, re, sys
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

    def __init__(self, pattern: str, timeout: float = MATCH_TIMEOUT_SECONDS):
        self.pattern = pattern
        self.timeout = timeout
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
        self._proc.stdin.write(json.dumps(value) + "\n")
        self._proc.stdin.flush()

    def search(self, text: str) -> bool:
        if self._proc is None:
            self._proc = subprocess.Popen(
                [sys.executable, "-I", "-S", "-c", _WORKER],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env={}, text=True, close_fds=True,
            )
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
        for stream in (proc.stdin, proc.stdout):
            try:
                stream.close()
            except OSError:
                pass
