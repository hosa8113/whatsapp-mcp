"""WHATSAPP_MAX_OPEN_FILES: parsing, limit calculation and the real
RLIMIT_NOFILE of the MCP server and its child processes.

Real limits are only changed in subprocesses; the test process keeps its
own limits (checked in tearDownModule)."""
import json
import os
import resource
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path

import config
from config import ConfigError

SERVER_DIR = Path(__file__).resolve().parent.parent
_OWN_LIMITS = resource.getrlimit(resource.RLIMIT_NOFILE)


def tearDownModule():
    if resource.getrlimit(resource.RLIMIT_NOFILE) != _OWN_LIMITS:
        raise AssertionError("the test process's RLIMIT_NOFILE changed")


def clean_env(**extra):
    env = {"PATH": "/usr/bin:/bin"}
    env.update(extra)
    return env


class LoadMaxOpenFilesTests(unittest.TestCase):
    def test_valid_values(self):
        for raw, want in (("", 1024), ("1024", 1024), ("256", 256), ("65536", 65536), ("4096", 4096)):
            with self.subTest(raw=raw):
                self.assertEqual(config.load_max_open_files({config.ENV_MAX_OPEN_FILES: raw}), want)
        self.assertEqual(config.load_max_open_files({}), 1024)

    def test_invalid_values(self):
        for raw in ("abc", "-1", "0", "255", "65537", "01024", "+1024", " 1024", "1024 ", "1e3", "1024.0", "0x400",
                    "unlimited", "infinity", "18446744073709551615", "9" * 30, "1_024", "１０２４", "1024\n"):
            with self.subTest(raw=raw), self.assertRaises(ConfigError) as cm:
                config.load_max_open_files({config.ENV_MAX_OPEN_FILES: raw})
            if len(raw.strip()) > 2:
                self.assertNotIn(raw.strip(), str(cm.exception))


class OpenFilesTargetTests(unittest.TestCase):
    INF = resource.RLIM_INFINITY

    def test_target(self):
        inf = self.INF
        for limit, soft, hard, want in (
            (1024, 1048576, 1048576, (1024, 1024)),
            (1024, 512, 1048576, (512, 1024)),
            (1024, 512, 800, (512, 800)),
            (65536, 1024, 1024, (1024, 1024)),
            (1024, inf, inf, (1024, 1024)),
            (1024, 2000, inf, (1024, 1024)),
            (1024, inf, 4096, (1024, 1024)),
            (1024, 300, inf, (300, 1024)),
        ):
            with self.subTest(limit=limit, soft=soft, hard=hard):
                got = config.open_files_target(limit, soft, hard, inf)
                self.assertEqual(got, want)
                self.assertLessEqual(got[0], got[1])


class FakeResource:
    RLIMIT_NOFILE = 7
    RLIM_INFINITY = -1

    def __init__(self, soft, hard, set_error=None, get_error=None, ignore_set=False):
        self.limits, self.calls = (soft, hard), []
        self.set_error, self.get_error, self.ignore_set = set_error, get_error, ignore_set

    def getrlimit(self, which):
        assert which == self.RLIMIT_NOFILE
        if self.get_error:
            raise self.get_error
        return self.limits

    def setrlimit(self, which, value):
        self.calls.append(tuple(value))
        if self.set_error:
            raise self.set_error
        if not self.ignore_set:
            self.limits = tuple(value)


class ApplyOpenFilesLimitTests(unittest.TestCase):
    def test_sets_both_limits(self):
        fake = FakeResource(1048576, 1048576)
        self.assertEqual(config.apply_open_files_limit(1024, fake), (1024, 1024))
        self.assertEqual(fake.calls, [(1024, 1024)])

    def test_infinity(self):
        fake = FakeResource(-1, -1)
        self.assertEqual(config.apply_open_files_limit(1024, fake), (1024, 1024))

    def test_failures_fail_closed(self):
        for name, fake in (
            ("setrlimit error", FakeResource(1048576, 1048576, set_error=OSError(1, "EPERM"))),
            ("setrlimit value error", FakeResource(1048576, 1048576, set_error=ValueError("bad"))),
            ("getrlimit error", FakeResource(1048576, 1048576, get_error=OSError(14, "EFAULT"))),
            ("not applied", FakeResource(1048576, 1048576, ignore_set=True)),
        ):
            with self.subTest(name), self.assertRaises(ConfigError):
                config.apply_open_files_limit(1024, fake)


PROBE = textwrap.dedent("""
    import json, os, resource, subprocess, sys, time
    sys.path.insert(0, sys.argv[1])
    pre = os.environ.get("PRE")
    if pre:
        resource.setrlimit(resource.RLIMIT_NOFILE, tuple(int(x) for x in pre.split("/")))
    import config, regex_guard
    res = {}
    try:
        res["applied"] = list(config.apply_open_files_limit(int(os.environ["LIMIT"])))
    except config.ConfigError as e:
        res["error"] = str(e)
    def nofile(path):
        for line in open(path):
            if line.startswith("Max open files"):
                f = line.split()
                return f[3] + "/" + f[4]
    res["self"] = nofile("/proc/self/limits")
    res["child"] = subprocess.run(["/bin/cat", "/proc/self/limits"], capture_output=True, text=True,
                                  check=True).stdout.split("Max open files")[1].split()[0:2]
    g = regex_guard.GuardedPattern("never-[0-9]+")
    g.search("synthetic text")
    res["regex_worker"] = nofile(f"/proc/{g._proc.pid}/limits")
    with open(f"/proc/{g._proc.pid}/limits") as f:
        res["regex_worker_cpu"] = [l.split()[3] for l in f if l.startswith("Max cpu time")][0]
    g.close()
    print(json.dumps(res))
""")


class RealLimitTests(unittest.TestCase):
    def probe(self, limit, pre=""):
        out = subprocess.run([sys.executable, "-I", "-B", "-c", PROBE, str(SERVER_DIR)], capture_output=True, text=True,
                             env=clean_env(LIMIT=str(limit), PRE=pre), timeout=60, check=True)
        return json.loads(out.stdout)

    def test_limits_in_process_and_children(self):
        # Cases relative to the inherited hard limit (container builds run with 1024/1024)
        soft, hard = _OWN_LIMITS
        hard = 1 << 20 if hard == resource.RLIM_INFINITY else hard
        if hard < 600:
            self.fail(f"hard limit {hard} of the test process is too low for this test")
        default = f"{min(1024, hard)}/{min(1024, hard)}"
        for limit, pre, want in ((1024, "", default), (300, "", "300/300"), (1024, "200/600", "200/600"),
                                 (1024, f"256/{hard}", f"256/{min(1024, hard)}"), (65536, "512/512", "512/512")):
            with self.subTest(limit=limit, pre=pre):
                res = self.probe(limit, pre)
                self.assertNotIn("error", res)
                self.assertEqual("/".join(map(str, res["applied"])), want)
                self.assertEqual(res["self"], want)
                self.assertEqual("/".join(res["child"]), want)
                self.assertEqual(res["regex_worker"], want)  # inherited by the regex worker
                self.assertNotEqual(res["regex_worker_cpu"], "unlimited")  # its own RLIMIT_CPU stays

    def run_main(self, **env):
        return subprocess.run([sys.executable, "-B", "main.py"], cwd=SERVER_DIR, capture_output=True, text=True,
                              env=clean_env(WHATSAPP_LOG_FORMAT="json", **env), stdin=subprocess.DEVNULL, timeout=60)

    def test_server_applies_limit_without_tool_groups(self):
        proc = self.run_main(WHATSAPP_MAX_OPEN_FILES="300")
        self.assertEqual(proc.returncode, 0, proc.stderr[-500:])
        self.assertEqual(proc.stdout, "")
        events = [json.loads(line) for line in proc.stderr.splitlines() if line.startswith("{")]
        start = [e for e in events if e.get("event") == "mcp_server_starting"]
        self.assertEqual(len(start), 1, proc.stderr[-500:])
        self.assertEqual(start[0].get("open_files"), "300/300")
        self.assertEqual(start[0].get("tool_groups"), "none")

    def test_server_refuses_invalid_value(self):
        proc = self.run_main(WHATSAPP_MAX_OPEN_FILES="unlimited")
        self.assertEqual(proc.returncode, 2)
        self.assertIn(config.ENV_MAX_OPEN_FILES, proc.stderr)
        self.assertNotIn("mcp_server_starting", proc.stderr)
        self.assertEqual(proc.stdout, "")


if __name__ == "__main__":
    unittest.main()
