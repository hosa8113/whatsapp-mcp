import ast
import datetime
import io
import json
import logging
import os
import secrets
import tempfile
import unittest
import zoneinfo
from pathlib import Path
from unittest import mock

import requests

import app_logging
import bridge_client
import main
import privacy
import whatsapp
from app_logging import SafeFormatter, configure_logging, log_event
from config import ConfigError, load_log_config
from tests import fakes, synthetic_db
from tests.synthetic_db import CHAT_A, CHAT_B, SECRET_B
from tests.test_bridge_client import RecordingServer, free_loopback_port

SERVER_DIR = Path(__file__).resolve().parent.parent
MARKERS = ("SYNTHETIC-CONTENT-MARKER", "10000000001", "/synthetic/private/path-marker.jpg", "SYNTHETICMSGID0001", SECRET_B)


class CapturedLogs:
    """Routes all logging through SafeFormatter into a buffer (like production)."""

    def __init__(self, level="DEBUG", fmt="json"):
        self.cfg = load_log_config({"WHATSAPP_LOG_LEVEL": level, "WHATSAPP_LOG_FORMAT": fmt, "WHATSAPP_LOG_TIMEZONE": "UTC"})
        self.buffer = io.StringIO()

    def __enter__(self):
        root = logging.getLogger()
        self.saved = (list(root.handlers), root.level)
        configure_logging(self.cfg, self.buffer)
        return self

    def __exit__(self, *exc):
        root = logging.getLogger()
        for h in list(root.handlers):
            root.removeHandler(h)
        for h in self.saved[0]:
            root.addHandler(h)
        root.setLevel(self.saved[1])
        logging.captureWarnings(False)

    @property
    def text(self):
        return self.buffer.getvalue()

    def entries(self):
        return [json.loads(line) for line in self.text.splitlines()]


class LogConfigTests(unittest.TestCase):
    def test_levels_and_formats(self):
        for raw, level in {"": 20, "DEBUG": 10, "INFO": 20, "WARN": 30, "ERROR": 40}.items():
            self.assertEqual(load_log_config({"WHATSAPP_LOG_LEVEL": raw}).level, level)
        for raw in ("info", "TRACE", "WARNING", "debug ", "5"):
            with self.subTest(level=raw), self.assertRaises(ConfigError):
                load_log_config({"WHATSAPP_LOG_LEVEL": raw})
        self.assertFalse(load_log_config({}).json)
        self.assertTrue(load_log_config({"WHATSAPP_LOG_FORMAT": "json"}).json)
        for raw in ("JSON", "yaml", "logfmt"):
            with self.subTest(fmt=raw), self.assertRaises(ConfigError):
                load_log_config({"WHATSAPP_LOG_FORMAT": raw})

    def test_timezones(self):
        cfg = load_log_config({})
        self.assertEqual(cfg.tz_name, "Europe/Zurich")
        self.assertFalse(cfg.tz_fallback)
        self.assertIs(load_log_config({"WHATSAPP_LOG_TIMEZONE": "UTC"}).tz, datetime.timezone.utc)
        for raw in ("Local", "Mars/Olympus", "../etc/passwd", "+01:00"):
            with self.subTest(tz=raw), self.assertRaises(ConfigError):
                load_log_config({"WHATSAPP_LOG_TIMEZONE": raw})

    def test_utc_fallback_without_tzdata(self):
        with mock.patch.object(zoneinfo, "ZoneInfo", side_effect=zoneinfo.ZoneInfoNotFoundError("x")), \
                mock.patch.object(zoneinfo, "available_timezones", return_value=set()):
            cfg = load_log_config({})
        self.assertTrue(cfg.tz_fallback)
        self.assertIs(cfg.tz, datetime.timezone.utc)
        with CapturedLogs() as logs:
            configure_logging(cfg, logs.buffer)
            self.assertIn("log_timezone_fallback", logs.text)

    def test_server_rejects_invalid_log_config_before_start(self):
        import subprocess, sys
        env = {k: v for k, v in os.environ.items() if not k.startswith("WHATSAPP_")}
        env["WHATSAPP_LOG_LEVEL"] = "TRACE"
        result = subprocess.run([sys.executable, "-B", "main.py"], cwd=SERVER_DIR, env=env, capture_output=True,
                                text=True, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("WHATSAPP_LOG_LEVEL", result.stderr)


class FormatTests(unittest.TestCase):
    def test_json_lines(self):
        with CapturedLogs("DEBUG", "json") as logs:
            log_event(logging.INFO, "event_one", count=3)
            log_event(logging.DEBUG, "event_two", flag=True)
            log_event(logging.WARNING, "event_three")
        entries = logs.entries()
        self.assertEqual([e["event"] for e in entries], ["event_one", "event_two", "event_three"])
        for e in entries:
            self.assertEqual(e["component"], "mcp-server")
            self.assertIn(e["level"], ("DEBUG", "INFO", "WARN", "ERROR"))
            datetime.datetime.fromisoformat(e["time"])
        self.assertEqual(entries[2]["level"], "WARN")

    def test_iso_time_in_zurich(self):
        tz = zoneinfo.ZoneInfo("Europe/Zurich")
        record = logging.LogRecord("whatsapp_mcp", logging.INFO, __file__, 1, "evt", None, None)
        record.created = datetime.datetime(2026, 12, 7, 12, 0, tzinfo=datetime.timezone.utc).timestamp()
        out = json.loads(SafeFormatter(True, tz).format(record))
        self.assertEqual(out["time"], "2026-12-07T13:00:00.000+01:00")

    def test_text_format_and_injection(self):
        with CapturedLogs("INFO", "text") as logs:
            log_event(logging.INFO, "injection_test", value="x\nlevel=ERROR event=forged\r\x1b[31m", n=1)
            log_event(logging.INFO, "Not A Valid Event\nforged=1")
        lines = logs.text.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("component=mcp-server event=injection_test", lines[0])
        self.assertIn("event=invalid_event", lines[1])
        self.assertNotIn("forged=1", logs.text)

    def test_logs_go_to_stderr_only(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            saved = (list(logging.getLogger().handlers), logging.getLogger().level)
            try:
                configure_logging(load_log_config({"WHATSAPP_LOG_LEVEL": "DEBUG"}))
                log_event(logging.ERROR, "stderr_test")
                logging.getLogger("mcp.server").warning("library %s", "message")
            finally:
                root = logging.getLogger()
                for h in list(root.handlers):
                    root.removeHandler(h)
                for h in saved[0]:
                    root.addHandler(h)
                root.setLevel(saved[1])
                logging.captureWarnings(False)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("stderr_test", err.getvalue())

    def test_library_records_lose_text_and_tracebacks(self):
        with CapturedLogs("DEBUG", "json") as logs:
            lib = logging.getLogger("mcp.server.lowlevel")
            lib.info(f"Processing {MARKERS[0]} for {CHAT_A}")
            lib.warning("Tool failed: %s", MARKERS[3])
            try:
                raise ValueError(f"Message with ID {MARKERS[3]} not found in {CHAT_B}")
            except ValueError:
                lib.exception("Error executing tool")
        for marker in MARKERS + (CHAT_A, CHAT_B, "Traceback"):
            self.assertNotIn(marker, logs.text)
        entries = logs.entries()
        self.assertTrue(all(e["event"] == "library_log" and e["logger"] == "mcp.server.lowlevel" for e in entries))
        self.assertEqual(entries[-1]["exception_type"], "ValueError")

    def test_no_print_or_stdout_in_server_code(self):
        # The single permitted use: lifecycle._CountingStdout hands the SDK's own
        # stdout writer the same file it would create itself (sys.stdout.buffer).
        permitted = []
        for path in SERVER_DIR.glob("*.py"):
            tree = ast.parse(path.read_text())
            parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print":
                    to_stderr = any(k.arg == "file" and ast.unparse(k.value) == "sys.stderr" for k in node.keywords)
                    self.assertTrue(to_stderr, f"{path.name}:{node.lineno} prints to stdout")
                if isinstance(node, ast.Attribute) and ast.unparse(node) == "sys.stdout":
                    scope = node
                    while scope in parents and not isinstance(scope, ast.FunctionDef):
                        scope = parents[scope]
                    klass = parents.get(scope)
                    if (path.name == "lifecycle.py" and ast.unparse(parents[node]) == "sys.stdout.buffer"
                            and getattr(scope, "name", None) == "__init__"
                            and getattr(klass, "name", None) == "_CountingStdout"):
                        permitted.append(node.lineno)
                        continue
                    self.fail(f"{path.name}:{node.lineno} uses sys.stdout")
        self.assertEqual(len(permitted), 1)


class PrivacyInLogsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "messages.db")
        synthetic_db.create(self.db)
        self.token = secrets.token_hex(32)
        self.env = mock.patch.dict(os.environ, {
            "WHATSAPP_BRIDGE_TOKEN": self.token, "WHATSAPP_CHAT_SYNC_MODE": "allowlist",
            "WHATSAPP_CHAT_ALLOWLIST": CHAT_A, "WHATSAPP_MEDIA_UPLOAD_DIR": self.tmp.name,
        })
        self.env.start()
        os.environ.pop("WHATSAPP_BRIDGE_URL", None)
        self.db_patch = mock.patch.object(whatsapp, "MESSAGES_DB_PATH", self.db)
        self.db_patch.start()
        privacy.reset_sync_policy()
        bridge_client.reset_settings()

    def tearDown(self):
        self.db_patch.stop()
        self.env.stop()
        privacy.reset_sync_policy()
        bridge_client.reset_settings()
        self.tmp.cleanup()

    def test_no_private_data_on_any_level(self):
        for level in ("DEBUG", "INFO", "WARN", "ERROR"):
            for fmt in ("json", "text"):
                with self.subTest(level=level, fmt=fmt), CapturedLogs(level, fmt) as logs:
                    with RecordingServer(fakes.json_responder(fakes.policy_response(privacy.get_sync_policy()))) as bridge:
                        os.environ["WHATSAPP_BRIDGE_URL"] = bridge.url
                        bridge_client.reset_settings()
                        main.list_messages(query="hello")
                        main.list_chats()
                        main.get_message_context("A1")
                        main.download_media("A2", CHAT_A)
                        main.download_media("B2", CHAT_B)
                        whatsapp.send_message(MARKERS[1], MARKERS[0])
                        whatsapp.send_file(MARKERS[1], MARKERS[2])
                        whatsapp.send_file(MARKERS[1], "missing-" + MARKERS[3] + ".jpg")
                        main.wait_for_message(chat_jid=CHAT_A, content_pattern=MARKERS[0], timeout_seconds=0.3)
                    # Broken database and unreachable bridge
                    with mock.patch.object(whatsapp, "MESSAGES_DB_PATH", os.path.join(self.tmp.name, "absent.db")), \
                            mock.patch.object(privacy, "fetch_bridge_policy", side_effect=fakes.matching_bridge_policy):
                        main.list_chats()
                    os.environ["WHATSAPP_BRIDGE_URL"] = f"http://127.0.0.1:{free_loopback_port()}"
                    bridge_client.reset_settings()
                    whatsapp.send_message(MARKERS[1], MARKERS[0])
                    whatsapp.monitor_chat(CHAT_A, MARKERS[0])
                    for secret in MARKERS + (self.token, CHAT_A, CHAT_B, self.tmp.name, "Traceback"):
                        self.assertNotIn(secret, logs.text)
                    if level == "DEBUG":
                        self.assertIn("bridge_request", logs.text)
                        self.assertIn("db_query_failed", logs.text)


class RequestIdAndTimeoutTests(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"WHATSAPP_BRIDGE_TOKEN": secrets.token_hex(32)})
        self.env.start()
        bridge_client.reset_settings()

    def tearDown(self):
        self.env.stop()
        bridge_client.reset_settings()

    def use(self, url):
        os.environ["WHATSAPP_BRIDGE_URL"] = url
        bridge_client.reset_settings()

    @staticmethod
    def responder_with_id(ids, seen, status=200):
        """Bridge stand-in returning the given X-Request-ID values in turn."""
        def respond(handler):
            seen.append(handler.headers.get_all("X-Request-ID"))
            payload = b'{"success": true}'
            handler.send_response(status)
            value = ids.pop(0)
            if value is not None:
                handler.send_header("X-Request-ID", value)
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)
        return respond

    def test_bridge_generated_request_id_is_logged(self):
        bridge_ids = [secrets.token_hex(16), secrets.token_hex(16)]
        seen = []
        with RecordingServer(self.responder_with_id(list(bridge_ids), seen)) as bridge, \
                CapturedLogs("INFO", "json") as logs:
            self.use(bridge.url)
            bridge_client.get("/api/monitor")
            bridge_client.get("/api/monitor")
        self.assertEqual(seen, [None, None], "the client must not send its own request ID")
        entries = [e for e in logs.entries() if e["event"] == "bridge_request"]
        self.assertEqual([e["request_id"] for e in entries], bridge_ids)
        for e in entries:
            self.assertEqual((e["method"], e["route"], e["status"]), ("GET", "monitor", 200))
            self.assertIsInstance(e["duration_ms"], int)

    def test_bridge_request_id_on_error_status(self):
        bridge_id = secrets.token_hex(16)
        with RecordingServer(self.responder_with_id([bridge_id], [], status=401)) as bridge, \
                CapturedLogs("INFO", "json") as logs:
            self.use(bridge.url)
            bridge_client.get("/api/monitor")
        entry = [e for e in logs.entries() if e["event"] == "bridge_request"][0]
        self.assertEqual((entry["request_id"], entry["status"]), (bridge_id, 401))

    def test_foreign_request_id_values_are_not_logged(self):
        markers = ["10000000001-synthetic-phone", "Synthetic-Person-Name", "0123456789ABCDEF0123456789ABCDEF",
                   "0123456789abcdef", None]
        with RecordingServer(self.responder_with_id(list(markers), [])) as bridge, \
                CapturedLogs("INFO", "json") as logs:
            self.use(bridge.url)
            for _ in markers:
                bridge_client.get("/api/monitor")
        entries = [e for e in logs.entries() if e["event"] == "bridge_request"]
        self.assertEqual(len(entries), len(markers))
        self.assertTrue(all(e["request_id"] is None for e in entries))
        for m in filter(None, markers):
            self.assertNotIn(m, logs.text)

    def test_read_timeout(self):
        import time

        def never(handler):
            time.sleep(3)

        with RecordingServer(never) as bridge:
            self.use(bridge.url)
            start = time.monotonic()
            with self.assertRaises(requests.Timeout):
                bridge_client.get("/api/monitor", timeout=bridge_client.BridgeTimeouts(1, 0.5, 5))
            self.assertLess(time.monotonic() - start, 2.5)

    def test_total_timeout_for_dripping_response(self):
        """A read timeout alone would not stop a body that trickles in slowly."""
        import time

        def drip(handler):
            handler.send_response(200)
            handler.send_header("Content-Length", "100")
            handler.end_headers()
            try:
                for _ in range(20):
                    handler.wfile.write(b" ")
                    handler.wfile.flush()
                    time.sleep(0.2)
            except (BrokenPipeError, ConnectionResetError):
                pass  # the client gave up, as intended

        with RecordingServer(drip) as bridge:
            self.use(bridge.url)
            start = time.monotonic()
            with self.assertRaises(bridge_client.BridgeTotalTimeout):
                bridge_client.get("/api/monitor", timeout=bridge_client.BridgeTimeouts(1, 1, 1))
            self.assertLess(time.monotonic() - start, 3)

    def test_oversized_response_rejected(self):
        def big(handler):
            payload = b" " * (bridge_client.MAX_RESPONSE_BYTES + 10)
            handler.send_response(200)
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            try:
                handler.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass

        with RecordingServer(big) as bridge:
            self.use(bridge.url)
            with self.assertRaises(bridge_client.BridgeResponseTooLarge):
                bridge_client.get("/api/monitor")


class UnclearSendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        Path(self.tmp.name, "doc.pdf").write_bytes(b"synthetic")
        self.env = mock.patch.dict(os.environ, {"WHATSAPP_BRIDGE_TOKEN": secrets.token_hex(32),
                                                "WHATSAPP_MEDIA_UPLOAD_DIR": self.tmp.name})
        self.env.start()
        os.environ.pop("WHATSAPP_BRIDGE_URL", None)
        bridge_client.reset_settings()

    def tearDown(self):
        self.env.stop()
        bridge_client.reset_settings()
        self.tmp.cleanup()

    def sends(self):
        return [lambda: whatsapp.send_message("10000000009", "hi"), lambda: whatsapp.send_file("10000000009", "doc.pdf")]

    def test_timeout_is_unknown_and_never_retried(self):
        for exc in (requests.ReadTimeout("read timed out"), bridge_client.BridgeTotalTimeout("total"),
                    requests.ConnectionError("connection reset during response")):
            for send in self.sends():
                with self.subTest(exc=type(exc).__name__), \
                        mock.patch.object(requests.Session, "request", autospec=True, side_effect=fakes.session_router(exc)) as req:
                    success, message = send()
                self.assertFalse(success)
                self.assertEqual(message, whatsapp.UNKNOWN_DELIVERY)
                self.assertEqual(len(fakes.send_calls(req)), 1, "an unclear send must never be retried")

    def test_connect_failure_is_definitely_not_sent(self):
        with mock.patch.object(requests.Session, "request", autospec=True, side_effect=requests.ConnectTimeout("x")) as req:
            success, message = whatsapp.send_message("10000000009", "hi")
        self.assertEqual((success, message), (False, "Bridge not reachable; the message was not sent"))
        self.assertEqual(req.call_count, 1)

    def test_bridge_reports_unknown_or_failed(self):
        cases = {
            504: ({"success": False, "status": "unknown", "message": "Delivery status unknown (timeout): the message may have been delivered. Do not resend automatically."}, "may have been delivered"),
            500: ({"success": False, "status": "failed", "message": "Error sending message (upstream_error)"}, "Error: HTTP 500"),
            200: ({"success": True, "status": "sent", "message": "Message sent"}, "Message sent"),
        }
        for status, (body, expected) in cases.items():
            with self.subTest(status=status), mock.patch.object(
                    requests.Session, "request", autospec=True, side_effect=lambda *a, b=body, s=status, **k: fakes.response(s, b)) as req:
                success, message = whatsapp.send_message("10000000009", "hi")
            self.assertIn(expected, message)
            self.assertEqual(success, status == 200)
            self.assertEqual(req.call_count, 1)


class WaitForMessageLimitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "messages.db")
        synthetic_db.create(self.db)
        self.env = mock.patch.dict(os.environ, {"WHATSAPP_CHAT_SYNC_MODE": "allowlist", "WHATSAPP_CHAT_ALLOWLIST": CHAT_A})
        self.env.start()
        self.db_patch = mock.patch.object(whatsapp, "MESSAGES_DB_PATH", self.db)
        self.db_patch.start()
        privacy.reset_sync_policy()

    def tearDown(self):
        self.db_patch.stop()
        self.env.stop()
        privacy.reset_sync_policy()
        self.tmp.cleanup()

    def fake_clock(self):
        """Simulated monotonic clock: sleeping only advances the clock."""
        state = {"now": 1000.0, "slept": 0.0}

        def clock():
            return state["now"]

        def sleep(seconds):
            state["now"] += seconds
            state["slept"] += seconds
            # Guard: never simulate more than the maximum wait. Turns an
            # unbounded wait into a detectable failure instead of a hang.
            if state["slept"] > whatsapp.MAX_WAIT_SECONDS + 1:
                raise AssertionError("waited longer than MAX_WAIT_SECONDS")

        return state, mock.patch.object(whatsapp, "_clock", clock), mock.patch.object(whatsapp, "_sleep", sleep)

    def test_boundary_timeouts_accepted(self):
        import time
        for value in (119, 120, 120.0, 0.5):
            state, clock_patch, sleep_patch = self.fake_clock()
            with self.subTest(timeout=value), clock_patch, sleep_patch, \
                    mock.patch.object(privacy, "fetch_bridge_policy", side_effect=fakes.matching_bridge_policy):
                started = time.monotonic()
                result = main.wait_for_message(chat_jid=CHAT_A, timeout_seconds=value)
                self.assertFalse(result["success"])
                self.assertEqual(result["message"], f"Timed out after {value}s waiting for a matching message")
                self.assertGreaterEqual(state["slept"], value - 1e-9, "accepted value must be waited for (simulated)")
                self.assertLessEqual(state["slept"], value + whatsapp.WAIT_POLL_INTERVAL_SECONDS)
                self.assertLess(time.monotonic() - started, 20, "simulated clock: no real waiting")

    def test_invalid_timeouts_rejected_before_any_access(self):
        invalid = (120.5, 121, 1e9, -1, -0.5, 0, 0.0, float("nan"), float("inf"), float("-inf"),
                   True, False, "5", None, [], {}, b"5")
        state, clock_patch, sleep_patch = self.fake_clock()
        with clock_patch, sleep_patch, \
                mock.patch.object(privacy, "fetch_bridge_policy", side_effect=fakes.matching_bridge_policy) as fetch, \
                mock.patch.object(privacy, "connect_messages_db") as connect, \
                mock.patch.object(privacy, "max_message_rowid") as rowid:
            for value in invalid:
                with self.subTest(timeout=repr(value)):
                    result = main.wait_for_message(timeout_seconds=value)
                    self.assertFalse(result["success"])
                    self.assertEqual(result["message"], "timeout_seconds must be a number greater than 0 and at most 120")
                    # Also the inner function (defence in depth) rejects it on its own
                    self.assertIn("timeout_seconds", whatsapp.wait_for_message(timeout_seconds=value)["message"])
        fetch.assert_not_called()   # no network access
        connect.assert_not_called()  # no database access
        rowid.assert_not_called()
        self.assertEqual(state["slept"], 0)

    def test_invalid_and_overlong_patterns(self):
        with mock.patch.object(privacy, "fetch_bridge_policy", side_effect=fakes.matching_bridge_policy):
            r1 = main.wait_for_message(content_pattern="(unclosed", timeout_seconds=0.2)
            r2 = main.wait_for_message(content_pattern="a" * (whatsapp.MAX_CONTENT_PATTERN_LENGTH + 1), timeout_seconds=0.2)
        self.assertIn("Invalid regex", r1["message"])
        self.assertNotIn("(unclosed", r1["message"])
        self.assertIn("at most", r2["message"])

    def test_total_duration_includes_slow_policy_checks(self):
        import time

        def slow_policy():
            time.sleep(0.4)
            return fakes.matching_bridge_policy()

        with mock.patch.object(privacy, "fetch_bridge_policy", side_effect=slow_policy), \
                mock.patch.object(whatsapp, "WAIT_POLICY_RECHECK_SECONDS", 0.1):
            start = time.monotonic()
            result = main.wait_for_message(chat_jid=CHAT_A, timeout_seconds=1.0)
            elapsed = time.monotonic() - start
        self.assertFalse(result["success"])
        self.assertLess(elapsed, 2.5, "the wait must end near its deadline despite slow policy checks")
        self.assertGreaterEqual(elapsed, 1.0)


if __name__ == "__main__":
    unittest.main()
