"""MCP stdio lifecycle: EOF, SIGTERM/SIGINT, running tool calls, child processes.

Subprocess tests run the real `python main.py` with raw JSON-RPC over pipes,
a synthetic messages.db and a fake bridge on loopback. No second stdin reader
is involved: the test writes to the server's stdin and closes it, exactly as
an MCP client does.
"""

import asyncio
import importlib.metadata
import json
import logging
import os
import queue
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import wave
from pathlib import Path
from unittest import mock

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

import app_logging
import audio
import config
import lifecycle
import main
import privacy
import regex_guard
import shutdown
import whatsapp
from tests import fakes, synthetic_db
from tests.test_bridge_client import RecordingServer
from tests.test_regex_guard import worker_pids

SERVER_DIR = Path(__file__).resolve().parent.parent
RECIPIENT = "10000000009"
MARKER = "SYNTHETIC-LIFECYCLE-MARKER"

# Limits under test (lifecycle.py); generous margins for slow CI machines are
# deliberately not added to the idle limits: they are the requirement.
IDLE_LIMIT = 3.0
ACTIVE_LIMIT = 10.0


def policy_body(send_mode="allowlist"):
    vectors = json.loads((config.PROJECT_ROOT / "testdata" / "sync_policy_vectors.json").read_text())
    fingerprint = next(f["fingerprint"] for f in vectors["fingerprints"] if f["name"] == "single")
    return {
        "success": True, "policy_version": vectors["policy_version"], "sync_mode": "allowlist",
        "monitor_write_enabled": False, "static_allowlist_fingerprint": fingerprint,
        "send_mode": send_mode, "send_allowlist_fingerprint": fakes.EMPTY_SEND_ALLOWLIST_FINGERPRINT,
    }


class FakeBridge:
    """Loopback bridge: answers the policy; can hold chosen paths until released."""

    def __init__(self, hold=None, hold_seconds=0.0, drip=None):
        self.hold = set(hold or ())
        self.hold_seconds = hold_seconds
        self.drip = set(drip or ())  # headers at once, then one body byte per second
        self.release = threading.Event()
        self.arrived = {}
        self.active = 0
        self.max_active = 0
        self._lock = threading.Lock()
        self.server = RecordingServer(self._respond)

    def _respond(self, handler):
        path = handler.path.split("?")[0]
        with self._lock:
            self.arrived.setdefault(path, threading.Event()).set()
            counted = path != "/api/policy"
            if counted:
                self.active += 1
                self.max_active = max(self.max_active, self.active)
        try:
            if path in self.drip:
                handler.send_response(200)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", "1000")
                handler.end_headers()
                handler.wfile.flush()
                while not self.release.wait(1.0):
                    handler.wfile.write(b" ")
                    handler.wfile.flush()
                return
            if path in self.hold:
                self.release.wait(self.hold_seconds)
            if path == "/api/policy":
                body = policy_body()
            elif path == "/api/send/check":
                body = fakes.ALLOWED_CHECK
            elif path == "/api/monitor":
                body = {"success": True, "filtering_active": False, "entries": []}
            else:
                body = {"success": True, "message": "Message sent"}
            payload = json.dumps(body).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)
        except OSError:
            pass
        finally:
            if counted:
                with self._lock:
                    self.active -= 1

    def wait_for(self, path, timeout=20):
        with self._lock:
            event = self.arrived.setdefault(path, threading.Event())
        return event.wait(timeout)

    def count(self, method, path):
        return sum(1 for r in self.server.requests if r["method"] == method and r["path"] == path)

    def __enter__(self):
        self.server.__enter__()
        return self

    def __exit__(self, *exc):
        self.release.set()
        self.server.__exit__(*exc)

    @property
    def url(self):
        return self.server.url


class McpProcess:
    """A real MCP server process driven through raw JSON-RPC over its pipes."""

    def __init__(self, test, bridge_url, groups="read,send,media,admin", extra_env=None):
        self.test = test
        self.token = secrets.token_hex(32)
        env = {k: v for k, v in os.environ.items() if not k.startswith("WHATSAPP_")}
        env.update({
            "WHATSAPP_MCP_TOOL_GROUPS": groups, "WHATSAPP_BRIDGE_TOKEN": self.token,
            "WHATSAPP_BRIDGE_URL": bridge_url, "WHATSAPP_MESSAGES_DB": test.db,
            "WHATSAPP_CHAT_SYNC_MODE": "allowlist", "WHATSAPP_CHAT_ALLOWLIST": synthetic_db.CHAT_A,
            "WHATSAPP_MEDIA_UPLOAD_DIR": str(test.upload), "WHATSAPP_LOG_FORMAT": "json",
        })
        env.update(extra_env or {})
        self.proc = subprocess.Popen(
            [sys.executable, "-B", "main.py"], cwd=SERVER_DIR, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.raw_stdout = bytearray()
        self.messages: "queue.Queue[dict]" = queue.Queue()
        self.stderr_chunks = []
        self.responses = {}
        self._threads = [threading.Thread(target=self._read_stdout, daemon=True),
                         threading.Thread(target=self._read_stderr, daemon=True)]
        for t in self._threads:
            t.start()
        self.trigger_time = None
        test.addCleanup(self.cleanup)

    def _read_stdout(self):
        for line in iter(self.proc.stdout.readline, b""):
            self.raw_stdout += line
            try:
                self.messages.put(json.loads(line))
            except ValueError:
                self.messages.put({"invalid": line})

    def _read_stderr(self):
        for chunk in iter(lambda: self.proc.stderr.read(4096), b""):
            self.stderr_chunks.append(chunk)

    def send(self, message):
        self.proc.stdin.write((json.dumps(message) + "\n").encode())
        self.proc.stdin.flush()

    def call(self, rid, name, arguments):
        self.send({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                   "params": {"name": name, "arguments": arguments}})

    def response(self, rid, timeout=30):
        deadline = time.monotonic() + timeout
        while rid not in self.responses:
            msg = self.messages.get(timeout=max(0.01, deadline - time.monotonic()))
            if "id" in msg:
                self.responses[msg["id"]] = msg
        return self.responses[rid]

    def initialize(self):
        self.send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}})
        result = self.response(0)
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return result

    def close_stdin(self):
        self.trigger_time = self.trigger_time or time.monotonic()
        self.proc.stdin.close()

    def signal(self, signum):
        self.trigger_time = self.trigger_time or time.monotonic()
        self.proc.send_signal(signum)

    def wait_exit(self, timeout=20):
        """Exit code and seconds from the first trigger to the exit."""
        rc = self.proc.wait(timeout=timeout)
        elapsed = time.monotonic() - self.trigger_time if self.trigger_time else None
        for t in self._threads:
            t.join(timeout=5)
        while not self.messages.empty():
            msg = self.messages.get()
            if "id" in msg:
                self.responses[msg["id"]] = msg
        return rc, elapsed

    @property
    def stderr(self):
        return b"".join(self.stderr_chunks).decode("utf-8", "replace")

    def events(self):
        return [json.loads(line) for line in self.stderr.splitlines() if line.strip()]

    def assert_clean_protocol(self):
        """stdout: only complete JSON-RPC 2.0 lines (the last one terminated too)."""
        raw = bytes(self.raw_stdout)
        if raw:
            self.test.assertTrue(raw.endswith(b"\n"), "truncated last stdout line")
        for line in raw.splitlines():
            self.test.assertEqual(json.loads(line).get("jsonrpc"), "2.0", f"non-protocol output: {line[:80]!r}")
        for entry in self.events():  # every stderr line is a log entry, no traceback
            self.test.assertEqual(entry["component"], "mcp-server")
        for secret in (self.token, RECIPIENT, MARKER, synthetic_db.CHAT_A, "Traceback"):
            self.test.assertNotIn(secret, self.stderr)

    def cleanup(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                stream.close()
            except OSError:
                pass


def text_of(response):
    return "".join(c.get("text", "") for c in response["result"]["content"])


def pid_running(pid):
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except OSError:
        return False
    return state != "Z"


def kill_fake_ffmpeg(pid):
    """Kill a leftover fake ffmpeg of a failed test, only if it is still that exact process."""
    try:
        if Path(f"/proc/{pid}/cmdline").read_bytes() == b"sleep\x0060\x00":
            os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def wait_gone(pid, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not pid_running(pid):
            return True
        time.sleep(0.05)
    return False


class LifecycleTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.db = str(base / "messages.db")
        synthetic_db.create(self.db)
        self.upload = base / "uploads"
        self.upload.mkdir(mode=0o700)
        self.base = base

    def tearDown(self):
        self.assertEqual(worker_pids(), [], "regex worker processes left behind")

    def start(self, bridge, **kwargs):
        mcp = McpProcess(self, bridge.url, **kwargs)
        mcp.initialize()
        return mcp

    def assert_stopped(self, mcp, rc, elapsed, code, limit):
        self.assertEqual(rc, code, mcp.stderr[-2000:])
        self.assertLess(elapsed, limit)
        mcp.assert_clean_protocol()
        stopped = [e for e in mcp.events() if e["event"] == "mcp_server_stopped"]
        self.assertEqual(len(stopped), 1)
        self.assertEqual(stopped[0]["exit_code"], code)


class IdleShutdownTests(LifecycleTestCase):
    def test_handshake_and_tools_list(self):
        with FakeBridge() as bridge:
            mcp = McpProcess(self, bridge.url)
            init = mcp.initialize()
            self.assertEqual(init["result"]["serverInfo"]["name"], "whatsapp")
            self.assertIn("tools", init["result"]["capabilities"])
            mcp.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            names = {t["name"] for t in mcp.response(1)["result"]["tools"]}
            self.assertEqual(len(names), 16)
            mcp.close_stdin()
            rc, elapsed = mcp.wait_exit()
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, IDLE_LIMIT)

    def test_eof_immediately_after_start(self):
        with FakeBridge() as bridge:
            mcp = McpProcess(self, bridge.url)
            mcp.close_stdin()
            rc, _ = mcp.wait_exit()
        self.assertEqual(rc, lifecycle.EXIT_OK, mcp.stderr[-2000:])
        self.assertEqual(bytes(mcp.raw_stdout), b"")
        self.assertIn("mcp_server_stopped", mcp.stderr)

    def test_eof_after_initialize(self):
        with FakeBridge() as bridge:
            mcp = self.start(bridge)
            mcp.close_stdin()
            rc, elapsed = mcp.wait_exit()
        self.assertIn(0, mcp.responses)
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, IDLE_LIMIT)

    def test_eof_right_after_complete_request_is_answered(self):
        with FakeBridge() as bridge:
            mcp = self.start(bridge)
            mcp.send({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
            mcp.call(6, "list_chats", {})
            mcp.close_stdin()
            rc, elapsed = mcp.wait_exit()
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, IDLE_LIMIT)
        self.assertEqual(len(mcp.responses[5]["result"]["tools"]), 16)
        # Received before EOF: answered, either executed or explicitly not executed
        chats = mcp.responses[6]["result"]
        if chats["isError"]:
            self.assertIn(lifecycle.NOT_EXECUTED, text_of(mcp.responses[6]))
        else:
            self.assertIn("Synthetic A", text_of(mcp.responses[6]))

    def test_signals_when_idle(self):
        for signum in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(signal=signum.name), FakeBridge() as bridge:
                mcp = self.start(bridge)
                mcp.signal(signum)
                rc, elapsed = mcp.wait_exit()
                self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, IDLE_LIMIT)
                stopping = [e for e in mcp.events() if e["event"] == "mcp_server_stopping"]
                self.assertEqual([e["reason"] for e in stopping], [signum.name.lower()])

    def test_sigterm_during_startup_policy_query(self):
        """Known limit: a signal during the startup policy query (at most 8 s) is handled after it."""
        with FakeBridge(hold={"/api/policy"}, hold_seconds=2.0) as bridge:
            mcp = McpProcess(self, bridge.url)
            self.assertTrue(bridge.wait_for("/api/policy"))
            mcp.signal(signal.SIGTERM)
            rc, elapsed = mcp.wait_exit()
            policy_requests = bridge.count("GET", "/api/policy")
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, 2.0 + IDLE_LIMIT)
        self.assertEqual(bytes(mcp.raw_stdout), b"")
        self.assertEqual(policy_requests, 1)
        stopping = [e for e in mcp.events() if e["event"] == "mcp_server_stopping"]
        self.assertEqual([e["reason"] for e in stopping], ["sigterm"])

    def test_repeated_triggers_are_safe(self):
        with FakeBridge() as bridge:
            mcp = self.start(bridge)
            mcp.call(1, "wait_for_message", {"timeout_seconds": 60})
            time.sleep(0.5)
            mcp.signal(signal.SIGTERM)
            mcp.signal(signal.SIGINT)
            mcp.signal(signal.SIGTERM)
            mcp.close_stdin()
            rc, elapsed = mcp.wait_exit()
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, IDLE_LIMIT)
        self.assertEqual(sum(e["event"] == "mcp_server_stopping" for e in mcp.events()), 1)
        self.assertIn(whatsapp.WAIT_STOPPED, text_of(mcp.responses[1]))


class TransportFailureTests(LifecycleTestCase):
    def test_invalid_json_line_does_not_stop_the_server(self):
        with FakeBridge() as bridge:
            mcp = self.start(bridge)
            mcp.proc.stdin.write(b"this is not json\n")
            mcp.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertIn("tools", mcp.response(1)["result"])
            mcp.close_stdin()
            rc, elapsed = mcp.wait_exit()
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, IDLE_LIMIT)

    def test_sdk_session_failure_ends_without_traceback(self):
        """SDK 1.6.0 ends its session on an unknown request method; already sent answers stay intact."""
        with FakeBridge() as bridge:
            mcp = self.start(bridge)
            mcp.trigger_time = time.monotonic()
            mcp.send({"jsonrpc": "2.0", "id": 9, "method": "synthetic/unknown"})
            rc, elapsed = mcp.wait_exit()
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_TRANSPORT_ERROR, IDLE_LIMIT)
        self.assertIn(0, mcp.responses)
        self.assertIn("mcp_transport_failed", mcp.stderr)

    def test_closed_stdout_ends_the_server(self):
        with FakeBridge() as bridge:
            env = {k: v for k, v in os.environ.items() if not k.startswith("WHATSAPP_")}
            env.update({"WHATSAPP_LOG_FORMAT": "json", "WHATSAPP_BRIDGE_URL": bridge.url})
            proc = subprocess.Popen([sys.executable, "-B", "main.py"], cwd=SERVER_DIR, env=env,
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.addCleanup(lambda: proc.poll() is None and (proc.kill(), proc.wait()))
            init = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
                "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
            proc.stdin.write((json.dumps(init) + "\n").encode())
            proc.stdin.flush()
            self.assertEqual(json.loads(proc.stdout.readline())["id"], 0)
            proc.stdin.write(b'{"jsonrpc": "2.0", "method": "notifications/initialized"}\n')
            proc.stdin.flush()
            proc.stdout.close()
            started = time.monotonic()
            proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n").encode())
            proc.stdin.flush()
            rc = proc.wait(timeout=20)
            elapsed = time.monotonic() - started
            stderr = proc.stderr.read().decode()
            proc.stdin.close()
            proc.stderr.close()
        self.assertEqual(rc, lifecycle.EXIT_TRANSPORT_ERROR, stderr[-2000:])
        self.assertLess(elapsed, IDLE_LIMIT)
        self.assertIn('"reason":"output_closed"', stderr)
        self.assertNotIn("Traceback", stderr)


class ActiveCallShutdownTests(LifecycleTestCase):
    def test_eof_and_sigterm_end_wait_for_message(self):
        for trigger in ("eof", "sigterm"):
            with self.subTest(trigger=trigger), FakeBridge() as bridge:
                mcp = self.start(bridge)
                mcp.call(1, "wait_for_message", {"chat_jid": synthetic_db.CHAT_A, "timeout_seconds": 120})
                time.sleep(0.7)
                mcp.close_stdin() if trigger == "eof" else mcp.signal(signal.SIGTERM)
                rc, elapsed = mcp.wait_exit()
                self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, IDLE_LIMIT)
                body = json.loads(text_of(mcp.responses[1]))
                self.assertEqual(body, {"success": False, "message": whatsapp.WAIT_STOPPED})

    def test_eof_during_active_regex_worker(self):
        with FakeBridge() as bridge:
            mcp = self.start(bridge)
            mcp.call(1, "wait_for_message", {"chat_jid": synthetic_db.CHAT_A,
                                             "content_pattern": "never-matches-xyz", "timeout_seconds": 120})
            time.sleep(0.5)
            synthetic_db.insert_message(self.db, "A7", synthetic_db.CHAT_A, "no match")
            deadline = time.monotonic() + 10
            while not worker_pids() and time.monotonic() < deadline:
                time.sleep(0.05)
            workers = worker_pids()
            self.assertEqual(len(workers), 1, "the regex worker must be running")
            mcp.close_stdin()
            rc, elapsed = mcp.wait_exit()
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, IDLE_LIMIT)
        self.assertTrue(wait_gone(workers[0]), "regex worker survived the shutdown")
        self.assertIn(whatsapp.WAIT_STOPPED, text_of(mcp.responses[1]))

    def test_delayed_rest_call_finishes_within_grace(self):
        for trigger in ("eof", "sigterm"):
            with self.subTest(trigger=trigger), FakeBridge(hold={"/api/monitor"}, hold_seconds=2.0) as bridge:
                mcp = self.start(bridge)
                mcp.call(1, "list_monitored_chats", {})
                self.assertTrue(bridge.wait_for("/api/monitor"))
                mcp.close_stdin() if trigger == "eof" else mcp.signal(signal.SIGTERM)
                rc, elapsed = mcp.wait_exit()
                self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, ACTIVE_LIMIT)
                self.assertGreater(elapsed, 1.0, "the running call was waited for")
                self.assertFalse(mcp.responses[1]["result"]["isError"])
                self.assertTrue(json.loads(text_of(mcp.responses[1]))["success"])

    def test_sigterm_during_send_delivers_result_and_refuses_new_calls(self):
        with FakeBridge(hold={"/api/send"}, hold_seconds=2.0) as bridge:
            mcp = self.start(bridge)
            mcp.call(1, "send_message", {"recipient": RECIPIENT, "message": MARKER})
            self.assertTrue(bridge.wait_for("/api/send"))
            mcp.signal(signal.SIGTERM)
            time.sleep(0.2)
            mcp.call(2, "send_message", {"recipient": RECIPIENT, "message": MARKER})
            mcp.call(3, "list_chats", {})
            rc, elapsed = mcp.wait_exit()
            sends = bridge.count("POST", "/api/send")
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, ACTIVE_LIMIT)
        self.assertEqual(sends, 1, "exactly one send, never repeated")
        self.assertEqual(json.loads(text_of(mcp.responses[1])), {"success": True, "message": "Message sent"})
        for rid, text in ((2, lifecycle.NOT_SENT_NOT_EXECUTED), (3, lifecycle.NOT_EXECUTED)):
            self.assertTrue(mcp.responses[rid]["result"]["isError"])
            self.assertIn(text, text_of(mcp.responses[rid]))

    def test_send_outlasting_grace_is_forced_and_reported_unknown(self):
        with FakeBridge(hold={"/api/send"}, hold_seconds=60) as bridge:
            mcp = self.start(bridge)
            mcp.call(1, "send_message", {"recipient": RECIPIENT, "message": MARKER})
            self.assertTrue(bridge.wait_for("/api/send"))
            mcp.signal(signal.SIGTERM)
            rc, elapsed = mcp.wait_exit()
            sends = bridge.count("POST", "/api/send")
            # A new server start never repeats the interrupted send
            restarted = self.start(bridge)
            restarted.close_stdin()
            restarted_rc, _ = restarted.wait_exit()
            sends_after_restart = bridge.count("POST", "/api/send")
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_FORCED, ACTIVE_LIMIT)
        self.assertGreaterEqual(elapsed, lifecycle.SHUTDOWN_GRACE_SECONDS)
        self.assertEqual(sends, 1)
        self.assertEqual(restarted_rc, lifecycle.EXIT_OK)
        self.assertEqual(sends_after_restart, 1)
        self.assertTrue(mcp.responses[1]["result"]["isError"])
        self.assertIn(lifecycle.DELIVERY_UNKNOWN_INTERRUPTED, text_of(mcp.responses[1]))
        interrupted = [e for e in mcp.events() if e["event"] == "tool_call_interrupted"]
        self.assertEqual([(e["tool"], e["send_started"]) for e in interrupted], [("send_message", True)])
        self.assertTrue(any(e["event"] == "mcp_shutdown_timeout" for e in mcp.events()))

    def test_slow_precheck_ends_within_grace_as_not_sent(self):
        """The recipient pre-check times out (5 s read timeout) before the grace period ends."""
        (self.upload / "photo.jpg").write_bytes(b"synthetic image")
        with FakeBridge(hold={"/api/send/check"}, hold_seconds=60) as bridge:
            mcp = self.start(bridge)
            mcp.call(1, "send_file", {"recipient": RECIPIENT, "media_path": "photo.jpg"})
            self.assertTrue(bridge.wait_for("/api/send/check"))
            mcp.signal(signal.SIGTERM)
            rc, elapsed = mcp.wait_exit()
            sends = bridge.count("POST", "/api/send")
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, ACTIVE_LIMIT)
        self.assertEqual(sends, 0)
        self.assertEqual(json.loads(text_of(mcp.responses[1]))["message"], whatsapp.send_guard.UNVERIFIED)

    def test_forced_before_handover_reports_not_sent(self):
        (self.upload / "photo.jpg").write_bytes(b"synthetic image")
        with FakeBridge(drip={"/api/send/check"}) as bridge:
            mcp = self.start(bridge)
            mcp.call(1, "send_file", {"recipient": RECIPIENT, "media_path": "photo.jpg"})
            self.assertTrue(bridge.wait_for("/api/send/check"))
            mcp.signal(signal.SIGTERM)
            rc, elapsed = mcp.wait_exit()
            sends = bridge.count("POST", "/api/send")
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_FORCED, ACTIVE_LIMIT)
        self.assertEqual(sends, 0)
        self.assertIn(lifecycle.NOT_SENT_INTERRUPTED, text_of(mcp.responses[1]))

    def test_sigterm_during_ffmpeg(self):
        fakebin = self.base / "bin"
        fakebin.mkdir()
        pidfile = self.base / "ffmpeg.pid"
        script = fakebin / "ffmpeg"
        script.write_text(f"#!/bin/sh\necho $$ > {pidfile}\nexec sleep 60\n")
        script.chmod(0o700)
        with wave.open(str(self.upload / "voice.wav"), "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(8000)
            w.writeframes(b"\0\0" * 800)
        with FakeBridge() as bridge:
            mcp = self.start(bridge, extra_env={"PATH": f"{fakebin}{os.pathsep}{os.environ.get('PATH', '')}"})
            mcp.call(1, "send_audio_message", {"recipient": RECIPIENT, "media_path": "voice.wav"})
            deadline = time.monotonic() + 10
            while not (pidfile.exists() and pidfile.read_text().strip()) and time.monotonic() < deadline:
                time.sleep(0.05)
            pid = int(pidfile.read_text())
            self.addCleanup(kill_fake_ffmpeg, pid)
            self.assertTrue(pid_running(pid))
            mcp.signal(signal.SIGTERM)
            rc, elapsed = mcp.wait_exit()
            sends = bridge.count("POST", "/api/send")
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, IDLE_LIMIT)
        self.assertTrue(wait_gone(pid), "ffmpeg survived the shutdown")
        self.assertEqual(sends, 0)
        self.assertEqual(json.loads(text_of(mcp.responses[1])), {"success": False, "message": audio.STOPPED})
        self.assertEqual([p for p in self.upload.iterdir() if p.name.startswith(".mcp-audio-")], [])
        self.assertIn({"process": "ffmpeg", "phase": "shutdown"},
                      [{k: e.get(k) for k in ("process", "phase")} for e in mcp.events()
                       if e["event"] == "mcp_child_terminated"])

    def test_tool_calls_run_one_at_a_time(self):
        with FakeBridge(hold={"/api/monitor"}, hold_seconds=0.5) as bridge:
            mcp = self.start(bridge)
            for rid in (1, 2, 3):
                mcp.call(rid, "list_monitored_chats", {})
            for rid in (1, 2, 3):
                self.assertFalse(mcp.response(rid)["result"]["isError"])
            mcp.close_stdin()
            rc, elapsed = mcp.wait_exit()
            max_active = bridge.max_active
        self.assert_stopped(mcp, rc, elapsed, lifecycle.EXIT_OK, IDLE_LIMIT)
        self.assertEqual(max_active, 1, "tool calls must not run in parallel")


class ToolRunnerTests(unittest.TestCase):
    def setUp(self):
        shutdown.reset_for_tests()
        self.addCleanup(shutdown.reset_for_tests)

    def test_calls_are_serialised(self):
        runner = lifecycle.ToolRunner()
        state = {"active": 0, "max": 0}
        lock = threading.Lock()

        def work():
            with lock:
                state["active"] += 1
                state["max"] = max(state["max"], state["active"])
            time.sleep(0.05)
            with lock:
                state["active"] -= 1
            return threading.current_thread().name

        async def run():
            return await asyncio.gather(*(runner.call(work, (), {}) for _ in range(5)))

        names = asyncio.run(run())
        self.assertEqual(state["max"], 1)
        self.assertNotIn("MainThread", names)
        self.assertEqual(runner.running, 0)

    def test_cancelled_call_keeps_the_slot_until_its_thread_ends(self):
        runner = lifecycle.ToolRunner()
        release = threading.Event()
        order = []

        def slow():
            release.wait(5)
            order.append("slow-end")

        def fast():
            order.append("fast")

        async def run():
            first = asyncio.ensure_future(runner.call(slow, (), {}))
            await asyncio.sleep(0.1)
            first.cancel()
            second = asyncio.ensure_future(runner.call(fast, (), {}))
            await asyncio.sleep(0.2)
            self.assertEqual(order, [], "next call started while the cancelled one still runs")
            release.set()
            await second
            with self.assertRaises(asyncio.CancelledError):
                await first

        asyncio.run(run())
        self.assertEqual(order, ["slow-end", "fast"])

    def test_refused_once_stopping(self):
        runner = lifecycle.ToolRunner()
        called = []
        shutdown.request_stop("test")
        for name in ("send_message", "list_chats"):
            fn = lambda: called.append(1)
            fn.__name__ = name
            with self.subTest(tool=name), self.assertRaises(ToolError) as ctx:
                asyncio.run(runner.call(fn, (), {}))
            self.assertEqual(str(ctx.exception), lifecycle.refused_message(name))
        self.assertEqual(called, [])

    def test_waiting_calls_are_refused_when_shutdown_begins(self):
        runner = lifecycle.ToolRunner()
        release = threading.Event()
        called = []

        def slow():
            release.wait(5)
            return "done"

        def queued():
            called.append(1)

        async def run():
            first = asyncio.ensure_future(runner.call(slow, (), {}))
            await asyncio.sleep(0.05)
            second = asyncio.ensure_future(runner.call(queued, (), {}))
            await asyncio.sleep(0.05)
            shutdown.request_stop("test")
            runner.on_stop()
            with self.assertRaises(ToolError):
                await second
            release.set()
            return await first

        self.assertEqual(asyncio.run(run()), "done")
        self.assertEqual(called, [])

    def test_waiting_calls_are_bounded(self):
        runner = lifecycle.ToolRunner()
        release = threading.Event()
        called = []

        def slow():
            release.wait(5)

        def queued():
            called.append(1)

        send = lambda: called.append("sent")  # noqa: E731
        send.__name__ = "send_message"

        async def run():
            first = asyncio.ensure_future(runner.call(slow, (), {}))
            await asyncio.sleep(0.05)
            waiting = [asyncio.ensure_future(runner.call(queued, (), {}))
                       for _ in range(lifecycle.MAX_WAITING_CALLS)]
            await asyncio.sleep(0.05)
            self.assertEqual(runner.waiting, lifecycle.MAX_WAITING_CALLS)
            for fn, expected in ((queued, lifecycle.BUSY), (send, lifecycle.NOT_SENT_BUSY)):
                with self.assertRaises(ToolError) as ctx:
                    await runner.call(fn, (), {})
                self.assertEqual(str(ctx.exception), expected)
            self.assertEqual(runner.running, 1)
            release.set()
            await first
            await asyncio.gather(*waiting)
            self.assertEqual(runner.waiting, 0)

        with self.assertLogs(app_logging.LOGGER_NAME, logging.WARNING) as logs:
            asyncio.run(run())
        self.assertEqual(called, [1] * lifecycle.MAX_WAITING_CALLS)
        self.assertEqual(sum("tool_call_refused" in line for line in logs.output), 2)

    def test_abandon_messages_by_phase(self):
        cases = {
            ("send_message", True): lifecycle.DELIVERY_UNKNOWN_INTERRUPTED,
            ("send_file", False): lifecycle.NOT_SENT_INTERRUPTED,
            ("monitor_chat", False): lifecycle.INTERRUPTED,
        }
        for (tool, started), expected in cases.items():
            with self.subTest(tool=tool):
                runner = lifecycle.ToolRunner()
                release = threading.Event()

                def blocked(started=started):
                    if started:
                        self.assertTrue(shutdown.begin_send())
                    release.wait(5)

                blocked.__name__ = tool

                async def run():
                    task = asyncio.ensure_future(runner.call(blocked, (), {}))
                    await asyncio.sleep(0.1)
                    runner.abandon()
                    try:
                        return await task
                    finally:
                        release.set()

                with self.assertRaises(ToolError) as ctx:
                    asyncio.run(run())
                self.assertEqual(str(ctx.exception), expected)

    def test_tool_exception_is_passed_on(self):
        runner = lifecycle.ToolRunner()

        def broken():
            raise ValueError("synthetic failure")

        with self.assertRaisesRegex(ValueError, "synthetic failure"):
            asyncio.run(runner.call(broken, (), {}))
        self.assertEqual(runner.running, 0)


class ShutdownStateTests(unittest.TestCase):
    def setUp(self):
        shutdown.reset_for_tests()
        self.addCleanup(shutdown.reset_for_tests)

    def test_begin_send_refused_after_stop(self):
        state = shutdown.CallState("send_message")
        shutdown.bind_call(state)
        self.addCleanup(shutdown.bind_call, None)
        self.assertTrue(shutdown.begin_send())
        self.assertTrue(state.send_started)
        self.assertTrue(shutdown.request_stop("test"))
        self.assertFalse(shutdown.request_stop("again"), "only the first request counts")
        self.assertEqual(shutdown.reason(), "test")
        self.assertFalse(shutdown.begin_send())

    def test_send_tools_do_not_reach_bridge_after_stop(self):
        shutdown.request_stop("test")
        with mock.patch("bridge_client.post") as post:
            self.assertEqual(whatsapp.send_message(RECIPIENT, MARKER), (False, whatsapp.NOT_SENT_SHUTTING_DOWN))
        post.assert_not_called()

    def test_registry_kills_only_registered_children(self):
        registered = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            self.assertTrue(shutdown.register_child("test", registered))
            self.assertEqual(shutdown.kill_children(), ["test"])
            self.assertEqual(registered.wait(timeout=5), -signal.SIGKILL)
            self.assertIsNone(unrelated.poll(), "an unregistered process must never be signalled")
            shutdown.unregister_child(registered)
            self.assertEqual(shutdown.child_count(), 0)
            self.assertEqual(shutdown.kill_children(), [])
        finally:
            unrelated.kill()
            unrelated.wait()

    def test_child_started_after_stop_is_refused(self):
        shutdown.request_stop("test")
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            self.assertFalse(shutdown.register_child("test", proc))
            self.assertEqual(shutdown.child_count(), 0)
        finally:
            proc.kill()
            proc.wait()
        with self.assertRaises(regex_guard.RegexTimeout):
            regex_guard.GuardedPattern("a").search("a")
        self.assertEqual(worker_pids(), [])

    def test_ffmpeg_gets_no_secret_environment(self):
        with mock.patch.dict(os.environ, {"WHATSAPP_BRIDGE_TOKEN": "a" * 64, "SYNTHETIC_SECRET": MARKER}):
            env = audio.ffmpeg_environment()
            with tempfile.TemporaryFile() as src, tempfile.TemporaryFile() as dst, \
                    mock.patch.object(audio.subprocess, "Popen", side_effect=FileNotFoundError) as popen:
                with self.assertRaises(audio.AudioConversionError):
                    audio.convert_fd_to_opus_ogg(src.fileno(), dst.fileno(), 100, 5)
        self.assertEqual(set(env), {"PATH"})
        self.assertEqual(popen.call_args.kwargs["env"], env)

    def test_wait_for_message_ends_when_stopping(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = os.path.join(tmp.name, "messages.db")
        synthetic_db.create(db)
        with mock.patch.dict(os.environ, {"WHATSAPP_CHAT_SYNC_MODE": "allowlist",
                                          "WHATSAPP_CHAT_ALLOWLIST": synthetic_db.CHAT_A}), \
                mock.patch.object(whatsapp, "MESSAGES_DB_PATH", db), \
                mock.patch.object(privacy, "fetch_bridge_policy", side_effect=fakes.matching_bridge_policy):
            privacy.reset_sync_policy()
            self.addCleanup(privacy.reset_sync_policy)
            threading.Timer(0.3, shutdown.request_stop, ("test",)).start()
            started = time.monotonic()
            result = main.wait_for_message(chat_jid=synthetic_db.CHAT_A, timeout_seconds=60)
        self.assertEqual(result, {"success": False, "message": whatsapp.WAIT_STOPPED})
        self.assertLess(time.monotonic() - started, 2)


class ImageModuleListTests(unittest.TestCase):
    def test_mcp_image_copies_every_server_module(self):
        dockerfile = config.PROJECT_ROOT / "deploy" / "Dockerfile.mcp"
        if not dockerfile.exists():
            self.skipTest("deploy/ is not part of the test image")
        copied = set(re.findall(r"whatsapp-mcp-server/([a-z_]+\.py)", dockerfile.read_text()))
        self.assertEqual(copied, {p.name for p in SERVER_DIR.glob("*.py")})


class SdkCompatibilityTests(unittest.TestCase):
    """build_lowlevel_server mirrors FastMCP's own wiring; re-check on every SDK upgrade (stage 08)."""

    def test_sdk_version_reviewed(self):
        self.assertEqual(importlib.metadata.version("mcp"), "1.6.0",
                         "lifecycle.py was reviewed against MCP SDK 1.6.0; review it again before upgrading")

    def test_lowlevel_server_matches_fastmcp(self):
        app = main.build_server(config.TOOL_GROUP_NAMES)
        ours = lifecycle.build_lowlevel_server(app)
        reference = app._mcp_server  # private, in this test only
        self.assertEqual(set(ours.request_handlers), set(reference.request_handlers))
        self.assertEqual(set(ours.notification_handlers), set(reference.notification_handlers))
        self.assertEqual(ours.create_initialization_options().model_dump(),
                         reference.create_initialization_options().model_dump())

    def test_registered_tools_are_async_and_keep_their_schema(self):
        app = main.build_server(config.TOOL_GROUP_NAMES)
        for tool in app._tool_manager.list_tools():
            with self.subTest(tool=tool.name):
                self.assertTrue(tool.is_async, "tools must not run in the event loop")
        self.assertIsInstance(app, FastMCP)


if __name__ == "__main__":
    unittest.main()
