import contextlib
import os
import re
import secrets
import signal
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import main
import privacy
import regex_guard
import whatsapp
from regex_guard import GuardedPattern, RegexTimeout
from tests import fakes, synthetic_db
from tests.synthetic_db import CHAT_A

EVIL_PATTERN = r"(a+)+$"          # 7 characters, exponential backtracking
EVIL_CONTENT = "a" * 40 + "!"     # would take hours with plain re.search


class HardTimeLimit(BaseException):
    """BaseException, so the code under test cannot swallow it."""


@contextlib.contextmanager
def hard_time_limit(seconds):
    """Abort a hanging call in the main thread. CPython's re checks for
    signals during matching and select() is interrupted, so this also stops
    an unguarded catastrophic regex instead of hanging the test run."""
    def handler(signum, frame):
        raise HardTimeLimit(f"call did not finish within {seconds} s")

    old = signal.signal(signal.SIGALRM, handler)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def is_worker_cmdline(raw: bytes) -> bool:
    """True only for the exact argv of a regex worker. A substring match would
    also count unrelated processes (e.g. a shell whose command line mentions
    the marker) and make the leak checks fail spuriously."""
    argv = raw.split(b"\0")
    return (
        len(argv) >= 5
        and argv[1:4] == [b"-I", b"-S", b"-c"]
        and argv[4].startswith(b"# whatsapp-mcp-regex-worker\n")
    )


def worker_pids():
    pids = []
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                if is_worker_cmdline((entry / "cmdline").read_bytes()):
                    pids.append(int(entry.name))
            except OSError:
                pass
    return pids


class WorkerDetectionTests(unittest.TestCase):
    """Regression: the leak check must not count unrelated processes."""

    def test_process_mentioning_marker_is_not_a_worker(self):
        import subprocess
        import sys
        decoy = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)", "# whatsapp-mcp-regex-worker"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            time.sleep(0.2)
            self.assertNotIn(decoy.pid, worker_pids())
        finally:
            decoy.kill()
            decoy.wait()

    def test_real_worker_is_detected(self):
        with GuardedPattern("a") as g:
            g.search("a")
            self.assertIn(g._proc.pid, worker_pids())
        self.assertEqual(worker_pids(), [])


class GuardedPatternTests(unittest.TestCase):
    def tearDown(self):
        self.assertEqual(worker_pids(), [], "regex worker processes left behind")

    def test_same_results_as_re_search(self):
        cases = [("hello", "Say HELLO world"), (r"^\d{3}$", "123"), (r"^\d{3}$", "1234"), ("ä+", "ÄÄ"), ("x", "")]
        for pattern, text in cases:
            with self.subTest(pattern=pattern, text=text), GuardedPattern(pattern) as g:
                self.assertEqual(g.search(text), bool(re.search(pattern, text, re.IGNORECASE)))

    def test_worker_is_reused(self):
        with GuardedPattern("a") as g:
            g.search("a")
            pid = g._proc.pid
            for text in ("b", "aa", "ba"):
                g.search(text)
            self.assertEqual(g._proc.pid, pid)

    def test_catastrophic_backtracking_is_aborted(self):
        with GuardedPattern(EVIL_PATTERN, timeout=0.5) as g:
            self.assertTrue(g.search("aaa"))  # worker started, normal input fine
            proc = g._proc
            outcome = {}

            def evil_search():
                try:
                    outcome["result"] = g.search(EVIL_CONTENT)
                except RegexTimeout:
                    outcome["result"] = "timeout"

            # Run in a thread so that a missing time limit fails the test
            # instead of hanging it.
            t = threading.Thread(target=evil_search, daemon=True)
            start = time.monotonic()
            t.start()
            t.join(5)
            if t.is_alive():
                proc.kill()
                t.join(5)
                self.fail("regex evaluation was not aborted within 5 s")
            self.assertEqual(outcome.get("result"), "timeout")
            self.assertLess(time.monotonic() - start, 3)
            self.assertIsNotNone(proc.poll(), "worker must be killed")

    def test_worker_has_empty_environment(self):
        with mock.patch.dict(os.environ, {"WHATSAPP_BRIDGE_TOKEN": secrets.token_hex(32)}), GuardedPattern("a") as g:
            g.search("a")
            environ = Path(f"/proc/{g._proc.pid}/environ").read_bytes()
        self.assertEqual(environ, b"", "the worker must not inherit the token or other variables")


SERVER_DIR = Path(__file__).resolve().parent.parent

# Runs in a separate process: starts a worker on a catastrophic search, prints
# the worker PID and then either blocks (to be SIGKILLed) or exits abruptly
# without calling close().
PARENT_SCRIPT = r"""
import os, sys, threading
sys.path.insert(0, sys.argv[1])
import regex_guard
g = regex_guard.GuardedPattern(r"(a+)+$", timeout=600)
g.search("a")
print(g._proc.pid, flush=True)
if sys.argv[2] == "exit":
    sys.stdin.readline()  # wait until the test has seen the worker
    os._exit(0)
g.search("a" * 40 + "!")
"""


def wait_gone(pid, seconds=5.0):
    """True once pid no longer exists (or is only an unreaped zombie)."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except OSError:
            return True
        if state == "Z":
            return True
        time.sleep(0.05)
    return False


@unittest.skipUnless(sys.platform.startswith("linux"), "resource limits and parent-death signal are Linux-specific")
class WorkerLimitTests(unittest.TestCase):
    def tearDown(self):
        self.assertEqual(worker_pids(), [], "regex worker processes left behind")

    def proc_limits(self, pid):
        limits = {}
        for line in Path(f"/proc/{pid}/limits").read_text().splitlines()[1:]:
            name = line[:26].strip()
            limits[name] = line[26:].split()[:2]
        return limits

    def test_limits_are_applied(self):
        with GuardedPattern("a") as g:
            g.search("a")
            limits = self.proc_limits(g._proc.pid)
        cpu = regex_guard.WORKER_CPU_LIMIT_SECONDS
        self.assertEqual(limits["Max cpu time"], [str(cpu), str(cpu + 5)])
        mem = str(regex_guard.WORKER_MEMORY_LIMIT_BYTES)
        self.assertEqual(limits["Max address space"], [mem, mem])

    def test_maximum_message_size_fits_memory_limit(self):
        text = "ä" * 65536 + "needle"
        with GuardedPattern("NEEDLE$") as g:
            self.assertTrue(g.search(text))

    def test_cpu_limit_ends_runaway_worker(self):
        with GuardedPattern(EVIL_PATTERN, timeout=30, cpu_limit=1) as g:
            g.search("a")
            proc = g._proc
            start = time.monotonic()
            with hard_time_limit(15), self.assertRaises(RegexTimeout):
                g.search(EVIL_CONTENT)
            self.assertLess(time.monotonic() - start, 10, "the CPU limit, not the 30 s timeout, must end the search")
        self.assertIn(proc.returncode, (-signal.SIGXCPU, -signal.SIGKILL))

    def test_memory_limit_ends_worker(self):
        with GuardedPattern("x", memory_limit=64 << 20) as g:
            g.search("x")
            proc = g._proc
            with hard_time_limit(30), self.assertRaises(RegexTimeout):
                g.search("a" * (100 << 20))
        self.assertNotEqual(proc.returncode, 0)

    def run_parent(self, mode):
        import subprocess
        parent = subprocess.Popen(
            [sys.executable, "-I", "-c", PARENT_SCRIPT, str(SERVER_DIR), mode],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        worker = int(parent.stdout.readline())
        self.assertIn(worker, worker_pids())
        return parent, worker

    def test_worker_dies_when_parent_is_killed(self):
        parent, worker = self.run_parent("block")
        time.sleep(0.3)  # worker is now busy with the catastrophic search
        parent.kill()
        parent.communicate()
        self.assertTrue(wait_gone(worker), "worker survived SIGKILL of its parent")

    def test_worker_dies_when_parent_exits_without_cleanup(self):
        parent, worker = self.run_parent("exit")
        parent.communicate("go\n")
        self.assertTrue(wait_gone(worker), "worker survived the abrupt exit of its parent")

    def test_worker_refuses_to_run_if_parent_already_gone(self):
        """Race: the parent died before the parent-death signal was registered."""
        import subprocess
        wrong_parent = os.getpid() + 1_000_000
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-c", regex_guard._WORKER, str(wrong_parent),
             str(regex_guard.WORKER_CPU_LIMIT_SECONDS), str(regex_guard.WORKER_MEMORY_LIMIT_BYTES)],
            input='"a"\n"a"\n', capture_output=True, text=True, env={}, timeout=30,
        )
        self.assertEqual(result.returncode, 4)
        self.assertNotIn("ready", result.stdout)


class WaitForMessageRegexTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "messages.db")
        synthetic_db.create(self.db)
        self.env = mock.patch.dict(os.environ, {"WHATSAPP_CHAT_SYNC_MODE": "allowlist", "WHATSAPP_CHAT_ALLOWLIST": CHAT_A})
        self.env.start()
        self.patches = [mock.patch.object(whatsapp, "MESSAGES_DB_PATH", self.db),
                        mock.patch.object(privacy, "fetch_bridge_policy", side_effect=fakes.matching_bridge_policy)]
        for p in self.patches:
            p.start()
        privacy.reset_sync_policy()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.env.stop()
        privacy.reset_sync_policy()
        self.tmp.cleanup()
        self.assertEqual(worker_pids(), [], "regex worker processes left behind")

    def insert_later(self, delay, msg_id, content):
        t = threading.Timer(delay, synthetic_db.insert_message, (self.db, msg_id, CHAT_A, content))
        t.start()
        return t

    def test_redos_message_aborts_wait_quickly(self):
        t = self.insert_later(0.2, "A8", EVIL_CONTENT)
        start = time.monotonic()
        try:
            with hard_time_limit(10):
                result = main.wait_for_message(chat_jid=CHAT_A, content_pattern=EVIL_PATTERN, timeout_seconds=30)
        except HardTimeLimit as e:
            t.join()
            self.fail(f"catastrophic backtracking was not aborted: {e}")
        t.join()
        self.assertFalse(result["success"])
        self.assertIn("aborted", result["message"])
        self.assertLess(time.monotonic() - start, 1 + regex_guard.MATCH_TIMEOUT_SECONDS + 5)

    def test_normal_pattern_still_matches(self):
        t1 = self.insert_later(0.2, "A8", "no match here")
        t2 = self.insert_later(0.4, "A9", "Order 4711 confirmed")
        with mock.patch.object(regex_guard, "GuardedPattern", wraps=regex_guard.GuardedPattern) as guarded, \
                hard_time_limit(10):
            result = main.wait_for_message(chat_jid=CHAT_A, content_pattern=r"order \d+ CONFIRMED", timeout_seconds=5)
        guarded.assert_called_once()  # the pattern is evaluated only through the guard
        t1.join(); t2.join()
        self.assertTrue(result["success"])
        self.assertEqual(result["message"]["id"], "A9")


if __name__ == "__main__":
    unittest.main()
