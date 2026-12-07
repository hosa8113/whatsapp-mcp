"""WHATSAPP_BRIDGE_TOKEN_FILE: same rules as whatsapp-bridge/token_file.go.

Synthetic tokens from secrets only; files live in private temp directories.
"""

import os
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import bridge_client
import config
from config import (
    ConfigError,
    ENV_BRIDGE_TOKEN,
    ENV_BRIDGE_TOKEN_FILE,
    MAX_TOKEN_FILE_BYTES,
    load_bridge_settings,
    load_bridge_token,
)
from tests.test_bridge_client import RecordingServer

SERVER_DIR = Path(__file__).resolve().parent.parent


def random_token() -> str:
    return secrets.token_hex(32)


class TokenFileTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o700)
        self.dir = self.tmp.name
        self.token = random_token()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, content, mode=0o600, name="bridge_token") -> str:
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(content.encode() if isinstance(content, str) else content)
        os.chmod(path, mode)
        return path

    def assert_rejected(self, env, fragment):
        with self.assertRaises(ConfigError) as ctx:
            load_bridge_token(env)
        message = str(ctx.exception)
        self.assertIn(fragment, message)
        self.assertNotIn(self.dir, message, "error must not contain the file path")
        self.assertNotIn(self.token, message, "error must not contain the token")
        self.assertIsNone(ctx.exception.__cause__)
        return message


class ValidTokenFileTests(TokenFileTestCase):
    def test_valid_files(self):
        for content, mode in [(self.token, 0o600), (self.token, 0o400), (self.token + "\n", 0o600)]:
            with self.subTest(mode=oct(mode), newline=content.endswith("\n")):
                path = self.write(content, mode)
                self.assertEqual(load_bridge_token({ENV_BRIDGE_TOKEN_FILE: path}), self.token)
                settings = load_bridge_settings({ENV_BRIDGE_TOKEN_FILE: path})
                self.assertEqual(settings.token, self.token)
                self.assertNotIn(self.token, repr(settings))
                os.unlink(path)

    def test_environment_variable_still_supported(self):
        self.assertEqual(load_bridge_token({ENV_BRIDGE_TOKEN: self.token}), self.token)

    def test_symlinked_parent_directory_allowed(self):
        real = os.path.join(self.dir, "real")
        os.mkdir(real, 0o700)
        with open(os.path.join(real, "bridge_token"), "w") as f:
            f.write(self.token)
        os.chmod(os.path.join(real, "bridge_token"), 0o600)
        os.symlink(real, os.path.join(self.dir, "link"))
        path = os.path.join(self.dir, "link", "bridge_token")
        self.assertEqual(load_bridge_token({ENV_BRIDGE_TOKEN_FILE: path}), self.token)

    def test_bridge_client_sends_token_from_file(self):
        path = self.write(self.token + "\n")
        with RecordingServer() as bridge, mock.patch.dict(
            os.environ, {ENV_BRIDGE_TOKEN_FILE: path, "WHATSAPP_BRIDGE_URL": bridge.url}, clear=False
        ):
            os.environ.pop(ENV_BRIDGE_TOKEN, None)
            bridge_client.reset_settings()
            try:
                bridge_client.get("/api/policy")
            finally:
                bridge_client.reset_settings()
        self.assertEqual(bridge.requests[0]["authorization"], [f"Bearer {self.token}"])


class TokenSourceTests(TokenFileTestCase):
    def test_both_sources_rejected(self):
        path = self.write(self.token)
        self.assert_rejected({ENV_BRIDGE_TOKEN: self.token, ENV_BRIDGE_TOKEN_FILE: path}, "not both")
        # Also when the file does not exist: the conflict is reported first
        self.assert_rejected({ENV_BRIDGE_TOKEN: self.token, ENV_BRIDGE_TOKEN_FILE: "/nonexistent"}, "not both")

    def test_missing_token_names_both_variables(self):
        with self.assertRaises(ConfigError) as ctx:
            load_bridge_token({})
        self.assertIn(ENV_BRIDGE_TOKEN, str(ctx.exception))
        self.assertIn(ENV_BRIDGE_TOKEN_FILE, str(ctx.exception))


class InvalidTokenFileTests(TokenFileTestCase):
    def test_missing_or_invalid_path(self):
        cases = {
            os.path.join(self.dir, "absent"): "does not exist",
            "relative/bridge_token": "absolute path",
            self.dir + "/token\n": "control characters",
            self.dir: "regular file",
            "/dev/null": "regular file",
        }
        for path, fragment in cases.items():
            with self.subTest(path=path.replace(self.dir, "<tmp>")):
                self.assert_rejected({ENV_BRIDGE_TOKEN_FILE: path}, fragment)

    def test_invalid_content(self):
        cases = {
            "empty": ("", "empty"),
            "only newline": ("\n", "empty"),
            "two newlines": (self.token + "\n\n", "invalid characters"),
            "crlf": (self.token + "\r\n", "invalid characters"),
            "embedded newline": (self.token[:32] + "\n" + self.token[32:], "invalid characters"),
            "leading space": (" " + self.token, "invalid characters"),
            "nul": (self.token + "\x00", "invalid characters"),
            "non ascii": (self.token + "ä", "invalid characters"),
            "too short": (self.token[:31], "at least"),
            "placeholder": ("replace-me-with-a-real-random-token-value", "placeholder"),
            "too little variety": ("ab" * 32, "variety"),
        }
        for name, (content, fragment) in cases.items():
            with self.subTest(name):
                path = self.write(content)
                message = self.assert_rejected({ENV_BRIDGE_TOKEN_FILE: path}, fragment)
                if fragment not in ("empty",):
                    self.assertIn(ENV_BRIDGE_TOKEN_FILE, message)
                os.unlink(path)

    def test_too_large(self):
        path = self.write(self.token + "a" * MAX_TOKEN_FILE_BYTES)
        self.assert_rejected({ENV_BRIDGE_TOKEN_FILE: path}, "larger than")

    def test_insecure_permissions(self):
        for mode in (0o640, 0o604, 0o644, 0o660, 0o620):
            with self.subTest(mode=oct(mode)):
                path = self.write(self.token, mode)
                self.assert_rejected({ENV_BRIDGE_TOKEN_FILE: path}, "group or others")
                os.unlink(path)

    def test_symlink_rejected(self):
        target = self.write(self.token)
        link = os.path.join(self.dir, "link")
        os.symlink(target, link)
        self.assert_rejected({ENV_BRIDGE_TOKEN_FILE: link}, "symlink")

    def test_hardlink_rejected(self):
        target = self.write(self.token)
        os.link(target, os.path.join(self.dir, "second"))
        self.assert_rejected({ENV_BRIDGE_TOKEN_FILE: target}, "hard link")

    def test_fifo_rejected_without_blocking(self):
        fifo = os.path.join(self.dir, "fifo")
        os.mkfifo(fifo, 0o600)
        result = {}
        worker = threading.Thread(target=lambda: result.setdefault("error", self._try(fifo)), daemon=True)
        worker.start()
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), "reading a FIFO blocked")
        self.assertIn("regular file", result["error"])

    def _try(self, path):
        try:
            load_bridge_token({ENV_BRIDGE_TOKEN_FILE: path})
        except ConfigError as e:
            return str(e)
        return "accepted"

    def test_foreign_owner_rejected(self):
        path = self.write(self.token)
        real = os.stat(path)
        foreign = os.stat_result((real.st_mode, real.st_ino, real.st_dev, 1, real.st_uid + 1, real.st_gid,
                                  real.st_size, 0, 0, 0))
        with mock.patch.object(config.os, "fstat", return_value=foreign), \
                mock.patch.object(config.os, "lstat", return_value=foreign):
            self.assert_rejected({ENV_BRIDGE_TOKEN_FILE: path}, "not owned")

    def test_swap_between_check_and_open_detected(self):
        path = self.write(self.token)
        other = self.write(random_token(), name="other")
        real_open = os.open

        def swapping_open(p, flags, *args, **kwargs):
            if p == path:
                os.replace(other, path)
            return real_open(p, flags, *args, **kwargs)

        with mock.patch.object(config.os, "open", side_effect=swapping_open):
            self.assert_rejected({ENV_BRIDGE_TOKEN_FILE: path}, "replaced")


class StartupTests(TokenFileTestCase):
    def run_server(self, extra_env, wait_for_start):
        env = {k: v for k, v in os.environ.items() if not k.startswith("WHATSAPP_")}
        env.update(extra_env)
        proc = subprocess.Popen(
            [sys.executable, "-B", "main.py"], cwd=SERVER_DIR, env=env, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            if wait_for_start:
                line = proc.stderr.readline()
                running = proc.poll() is None
                return line, running, None
            proc.stdin.close()
            proc.wait(timeout=60)
            return proc.stderr.read(), False, proc.returncode
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                stream.close()

    def test_tool_groups_with_token_file(self):
        path = self.write(self.token + "\n")
        # send needs the bridge policy; the unreachable bridge only removes the send tools
        line, running, _ = self.run_server({
            "WHATSAPP_MCP_TOOL_GROUPS": "read", ENV_BRIDGE_TOKEN_FILE: path,
            "WHATSAPP_BRIDGE_URL": "http://127.0.0.1:9",
        }, wait_for_start=True)
        self.assertIn("event=mcp_server_starting", line)
        self.assertTrue(running)
        self.assertNotIn(self.token, line)

    def test_insecure_token_file_stops_startup(self):
        path = self.write(self.token, 0o644)
        stderr, _, code = self.run_server({"WHATSAPP_MCP_TOOL_GROUPS": "read", ENV_BRIDGE_TOKEN_FILE: path}, False)
        self.assertEqual(code, 2)
        self.assertIn(ENV_BRIDGE_TOKEN_FILE, stderr)
        self.assertNotIn(self.dir, stderr)
        self.assertNotIn(self.token, stderr)
        self.assertNotIn("Traceback", stderr)

    def test_both_sources_stop_startup_even_without_tool_groups(self):
        path = self.write(self.token)
        stderr, _, code = self.run_server({ENV_BRIDGE_TOKEN: self.token, ENV_BRIDGE_TOKEN_FILE: path}, False)
        self.assertEqual(code, 2)
        self.assertIn("not both", stderr)
        self.assertNotIn(self.token, stderr)

    def test_no_tool_groups_never_reads_the_token_file(self):
        # An unusable file is irrelevant without tool groups: the server starts with 0 tools.
        line, running, _ = self.run_server({ENV_BRIDGE_TOKEN_FILE: os.path.join(self.dir, "absent")}, True)
        self.assertIn("tools=0", line)
        self.assertTrue(running)


if __name__ == "__main__":
    unittest.main()
