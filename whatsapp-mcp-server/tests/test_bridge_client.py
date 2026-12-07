import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import requests

import bridge_client
import privacy
import whatsapp
from tests import fakes
from config import ENV_BRIDGE_TOKEN, ENV_BRIDGE_URL

SERVER_DIR = Path(__file__).resolve().parent.parent


class RecordingServer:
    """Isolated loopback HTTP server that records requests.

    respond(handler) decides the reply; by default a JSON success body.
    """

    def __init__(self, respond=None):
        self.requests = []
        self._respond = respond
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                outer.requests.append({
                    "method": self.command,
                    "path": self.path,
                    "authorization": self.headers.get_all("Authorization") or [],
                    "body": body,
                })
                if outer._respond:
                    outer._respond(self)
                else:
                    payload = json.dumps({"success": True, "message": "ok", "path": "/tmp/x"}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

            do_GET = do_POST = do_DELETE = _handle

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def redirect_to(location, status=302):
    def respond(handler):
        handler.send_response(status)
        handler.send_header("Location", location)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
    return respond


def free_loopback_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class BridgeTestCase(unittest.TestCase):
    """Runs each test with a temporary token and a controlled environment."""

    def setUp(self):
        self.token = secrets.token_hex(32)
        # Bridge-call tests are independent of the storage policy; "all" lets
        # download_media pass its policy pre-check without a database.
        self.env = mock.patch.dict(
            os.environ, {ENV_BRIDGE_TOKEN: self.token, "WHATSAPP_CHAT_SYNC_MODE": "all"}, clear=False
        )
        self.env.start()
        os.environ.pop(ENV_BRIDGE_URL, None)
        os.environ.pop("WHATSAPP_CHAT_ALLOWLIST", None)
        bridge_client.reset_settings()
        privacy.reset_sync_policy()

    def tearDown(self):
        self.env.stop()
        bridge_client.reset_settings()
        privacy.reset_sync_policy()

    def with_verified_policy(self, fn, *args):
        """Run fn like a policy-checked tool, with a bridge that agrees on the policy."""
        with mock.patch.object(privacy, "fetch_bridge_policy", side_effect=fakes.matching_bridge_policy):
            with privacy.verified_policy():
                return fn(*args)

    def use_url(self, url):
        os.environ[ENV_BRIDGE_URL] = url
        bridge_client.reset_settings()

    def assert_no_token(self, *values):
        for value in values:
            self.assertNotIn(self.token, str(value))


class MockedRequestTests(BridgeTestCase):
    def ok_response(self):
        return fakes.response()

    def test_authorization_header_and_request_options(self):
        with mock.patch.object(requests.Session, "request", autospec=True, return_value=self.ok_response()) as req:
            bridge_client.get("/api/monitor")
        session, method, url = req.call_args.args
        kwargs = req.call_args.kwargs
        self.assertEqual(method, "GET")
        self.assertEqual(url, "http://127.0.0.1:8080/api/monitor")
        self.assertEqual(kwargs["headers"]["Authorization"], f"Bearer {self.token}")
        self.assertFalse(kwargs["allow_redirects"])
        self.assertIsNotNone(kwargs["timeout"])
        self.assertFalse(session.trust_env)
        self.assertNotIn(self.token, url)

    def test_header_set_on_all_bridge_calls(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"WHATSAPP_MEDIA_UPLOAD_DIR": tmp}):
            media = Path(tmp) / "file.jpg"
            media.write_bytes(b"x")
            voice = Path(tmp) / "voice.ogg"
            voice.write_bytes(b"OggS")
            send = [("POST", "/api/send")]
            checked_send = [("POST", "/api/send/check"), ("POST", "/api/send")]
            calls = [
                (send, lambda: whatsapp.send_message("123", "hi")),
                (send, lambda: whatsapp.send_message("123", "hi", "opt", "list", "ABC")),
                (checked_send, lambda: whatsapp.send_file("123", str(media))),
                (checked_send, lambda: whatsapp.send_audio_message("123", str(voice))),
                ([("POST", "/api/download")],
                 lambda: self.with_verified_policy(whatsapp.download_media, "id", "123@s.whatsapp.net")),
                ([("POST", "/api/monitor")], lambda: whatsapp.monitor_chat("123", "label")),
                ([("DELETE", "/api/monitor")], lambda: whatsapp.unmonitor_chat("123")),
                ([("GET", "/api/monitor")], lambda: whatsapp.list_monitored_chats()),
            ]
            for expected, call in calls:
                with self.subTest(calls=expected):
                    with mock.patch.object(requests.Session, "request", autospec=True,
                                           side_effect=fakes.session_router(self.ok_response())) as req:
                        with mock.patch("builtins.print"):
                            call()
                    self.assertEqual([(c.args[1], c.args[2]) for c in req.call_args_list],
                                     [(m, "http://127.0.0.1:8080" + p) for m, p in expected])
                    for c in req.call_args_list:
                        self.assertEqual(c.kwargs["headers"]["Authorization"], f"Bearer {self.token}")
                        self.assertFalse(c.kwargs["allow_redirects"])
                        self.assertIsNotNone(c.kwargs["timeout"])

    def test_disallowed_path_is_rejected_without_request(self):
        with mock.patch.object(requests.Session, "request", autospec=True) as req:
            for path in ["/api/other", "/", "//evil.example/api/send", "/api/send?x=1", "@evil.example/api/send"]:
                with self.subTest(path=path):
                    with self.assertRaises(ValueError):
                        bridge_client.post(path)
        req.assert_not_called()

    def test_missing_token_blocks_request(self):
        os.environ.pop(ENV_BRIDGE_TOKEN)
        bridge_client.reset_settings()
        with mock.patch.object(requests.Session, "request", autospec=True) as req:
            success, message = whatsapp.send_message("123", "hi")
        req.assert_not_called()
        self.assertFalse(success)
        self.assertIn(ENV_BRIDGE_TOKEN, message)

    def test_invalid_url_blocks_request(self):
        self.use_url("http://192.168.1.10:8080")
        with mock.patch.object(requests.Session, "request", autospec=True) as req:
            success, message = whatsapp.monitor_chat("123")
        req.assert_not_called()
        self.assertFalse(success)
        self.assert_no_token(message)


class LocalServerTests(BridgeTestCase):
    def test_token_reaches_bridge_only_in_authorization_header(self):
        with RecordingServer() as bridge:
            self.use_url(bridge.url)
            success, _ = whatsapp.send_message("123", "hi")
        self.assertTrue(success)
        self.assertEqual(len(bridge.requests), 1)
        req = bridge.requests[0]
        self.assertEqual(req["authorization"], [f"Bearer {self.token}"])
        self.assertNotIn(self.token, req["path"])
        self.assertNotIn(self.token.encode(), req["body"])

    def test_redirects_are_not_followed_to_other_hosts(self):
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                with RecordingServer() as foreign:
                    for target in (foreign.url + "/api/send", f"http://localhost:{foreign.port}/collect"):
                        with RecordingServer(redirect_to(target, status)) as bridge:
                            self.use_url(bridge.url)
                            with self.assertRaises(bridge_client.BridgeRedirectError) as ctx:
                                bridge_client.post("/api/send", json={"recipient": "1", "message": "x"})
                            self.assertEqual(len(bridge.requests), 1)
                            self.assert_no_token(ctx.exception)
                    self.assertEqual(foreign.requests, [], "redirect target must never be contacted")

    def test_redirect_through_tool_returns_error_without_token(self):
        with RecordingServer() as foreign, RecordingServer(redirect_to(foreign.url + "/api/send", 307)) as bridge:
            self.use_url(bridge.url)
            success, message = whatsapp.send_message("123", "hi")
            monitored = whatsapp.list_monitored_chats()
        self.assertFalse(success)
        self.assertIn("not sent", message)
        self.assertFalse(monitored["success"])
        self.assertEqual(foreign.requests, [])
        self.assert_no_token(message, monitored)

    def test_proxy_and_netrc_from_environment_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp, RecordingServer() as proxy, RecordingServer() as bridge:
            netrc = Path(tmp) / "netrc"
            netrc.write_text("machine 127.0.0.1 login netrc-user password netrc-password\n")
            netrc.chmod(0o600)
            with mock.patch.dict(os.environ, {
                "HTTP_PROXY": proxy.url, "http_proxy": proxy.url,
                "ALL_PROXY": proxy.url, "NO_PROXY": "", "no_proxy": "",
                "NETRC": str(netrc),
            }):
                self.use_url(bridge.url)
                bridge_client.get("/api/monitor")
        self.assertEqual(proxy.requests, [], "proxy from environment must not be used")
        self.assertEqual(bridge.requests[0]["authorization"], [f"Bearer {self.token}"])

    def test_error_outputs_do_not_contain_token(self):
        def unauthorized(handler):
            body = b'{"success": false, "message": "unauthorized"}'
            handler.send_response(401)
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)

        outputs = []
        with RecordingServer(unauthorized) as bridge:
            self.use_url(bridge.url)
            outputs += [whatsapp.send_message("123", "hi"), whatsapp.monitor_chat("123"),
                        whatsapp.unmonitor_chat("123"), whatsapp.list_monitored_chats()]
        # Connection refused on an unused loopback port
        self.use_url(f"http://127.0.0.1:{free_loopback_port()}")
        with self.assertLogs("whatsapp_mcp", level="DEBUG") as logs:
            outputs += [whatsapp.send_message("123", "hi"), whatsapp.monitor_chat("123"),
                        self.with_verified_policy(whatsapp.download_media, "id", "123@s.whatsapp.net")]
        logged = [str(getattr(r, "wa_fields", "")) + r.getMessage() for r in logs.records]
        self.assertEqual(len(outputs), 7)
        self.assertTrue(any("media_download" in line for line in logged), "download_media logs its failure")
        self.assertEqual(outputs[4], (False, "Bridge not reachable; the message was not sent"))
        self.assert_no_token(*outputs, *logged)


class ImportSideEffectTests(unittest.TestCase):
    def test_module_import_without_network_access(self):
        script = (
            "import socket, sys\n"
            "attempts = []\n"
            "def blocked(*a, **k):\n"
            "    attempts.append(a)\n"
            "    raise OSError('network blocked')\n"
            "socket.socket.connect = blocked\n"
            "socket.create_connection = blocked\n"
            "socket.getaddrinfo = blocked\n"
            "import main, whatsapp, bridge_client, config, privacy\n"
            "assert bridge_client._settings is None, 'settings loaded at import'\n"
            "assert privacy._policy is None, 'policy loaded at import'\n"
            "print(len(attempts))\n"
        )
        env = {k: v for k, v in os.environ.items() if not k.startswith("WHATSAPP_")}
        result = subprocess.run(
            [sys.executable, "-B", "-c", script],
            cwd=SERVER_DIR, env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "0")

    def test_server_start_fails_fast_without_token(self):
        for groups in ("send", "read", "media", "admin"):
            with self.subTest(groups=groups):
                env = {k: v for k, v in os.environ.items() if not k.startswith("WHATSAPP_")}
                env["WHATSAPP_MCP_TOOL_GROUPS"] = groups
                result = subprocess.run(
                    [sys.executable, "-B", "main.py"],
                    cwd=SERVER_DIR, env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                )
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "", "stdout is reserved for the MCP stdio protocol")
                self.assertIn(ENV_BRIDGE_TOKEN, result.stderr)

    def test_server_without_tool_groups_starts_without_token(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("WHATSAPP_")}
        proc = subprocess.Popen(
            [sys.executable, "-B", "main.py"],
            cwd=SERVER_DIR, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            # The startup summary is printed before the stdio loop starts.
            line = proc.stderr.readline()
            self.assertIn("event=mcp_server_starting", line)
            self.assertIn("tools=0", line)
            self.assertIsNone(proc.poll(), "server must keep running without a token")
        finally:
            proc.kill()
            proc.wait(timeout=10)
            proc.stdin.close()
            proc.stdout.close()
            proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
