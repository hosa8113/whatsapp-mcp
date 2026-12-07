"""MCP server side of the bridge send policy (stage 05.4a).

The bridge is the security boundary; these tests cover what the MCP server
adds on top: send tools are only registered for send_mode allowlist/all,
refusals are reported as "not sent" without retry, and local media is not
touched (no file access, no ffmpeg) for a refused recipient.
"""

import asyncio
import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

import audio
import bridge_client
import main
import media_files
import privacy
import send_guard
import whatsapp
from tests import fakes
from tests.test_bridge_client import RecordingServer, free_loopback_port
from tests.test_logging import CapturedLogs

SERVER_DIR = Path(__file__).resolve().parent.parent
READ = {
    "search_contacts", "list_messages", "list_chats", "get_chat", "get_direct_chat_by_contact",
    "get_contact_chats", "get_last_interaction", "get_message_context", "wait_for_message",
}
SEND = {"send_message", "send_file", "send_audio_message"}
RECIPIENT = "10000000031"            # synthetic
TEXT = "SYNTHETIC-SEND-POLICY-TEXT"   # synthetic


def policy_body(send_mode="allowlist", **overrides):
    body = fakes.policy_response(privacy.get_sync_policy(), send_mode=send_mode)
    body.update(overrides)
    return body


class SendPolicyTestCase(unittest.TestCase):
    def setUp(self):
        self.token = secrets.token_hex(32)
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {
            "WHATSAPP_BRIDGE_TOKEN": self.token, "WHATSAPP_CHAT_SYNC_MODE": "none",
            "WHATSAPP_MEDIA_UPLOAD_DIR": self.tmp.name,
        })
        self.env.start()
        for name in ("WHATSAPP_BRIDGE_URL", "WHATSAPP_CHAT_ALLOWLIST"):
            os.environ.pop(name, None)
        bridge_client.reset_settings()
        privacy.reset_sync_policy()

    def tearDown(self):
        self.env.stop()
        bridge_client.reset_settings()
        privacy.reset_sync_policy()
        self.tmp.cleanup()

    def use_bridge(self, url):
        os.environ["WHATSAPP_BRIDGE_URL"] = url
        bridge_client.reset_settings()


class SendToolRegistrationTests(SendPolicyTestCase):
    def groups_with(self, body=None, status=200, raw=None, groups=("send",)):
        with RecordingServer(fakes.json_responder(body, status=status, raw=raw)) as bridge:
            self.use_bridge(bridge.url)
            result = main.effective_groups(groups)
        return result, bridge.requests

    def test_no_groups_needs_no_bridge(self):
        with mock.patch.object(requests.Session, "request", autospec=True) as req:
            self.assertEqual(main.effective_groups(()), ())
            self.assertEqual(main.effective_groups(("read",)), ("read",))
        req.assert_not_called()

    def test_send_mode_none_registers_no_send_tools(self):
        groups, calls = self.groups_with(policy_body("none"), groups=("read", "send"))
        self.assertEqual(groups, ("read",))
        self.assertEqual([c["path"] for c in calls], ["/api/policy"])
        self.assertEqual(calls[0]["authorization"], [f"Bearer {self.token}"])

    def test_allowlist_and_all_register_send_tools(self):
        for mode in ("allowlist", "all"):
            with self.subTest(mode=mode):
                groups, _ = self.groups_with(policy_body(mode))
                self.assertEqual(groups, ("send",))

    def test_unreachable_bridge_fails_closed(self):
        self.use_bridge(f"http://127.0.0.1:{free_loopback_port()}")
        with CapturedLogs("INFO", "text") as logs:
            self.assertEqual(main.effective_groups(("send",)), ())
        self.assertIn("send_tools_disabled", logs.text)
        self.assertIn("bridge_policy_unverified", logs.text)

    def test_unknown_policy_version_fails_closed(self):
        for version in (1, 3, 0, "2", True, 2.0, None):
            with self.subTest(version=version):
                groups, _ = self.groups_with(policy_body("all", policy_version=version))
                self.assertEqual(groups, ())

    def test_invalid_policy_answers_fail_closed(self):
        good = policy_body("all")
        missing_mode = {k: v for k, v in good.items() if k != "send_mode"}
        missing_fp = {k: v for k, v in good.items() if k != "send_allowlist_fingerprint"}
        cases = {
            "missing send_mode": (missing_mode, 200, None),
            "missing fingerprint": (missing_fp, 200, None),
            "mode upper case": (dict(good, send_mode="ALL"), 200, None),
            "mode null": (dict(good, send_mode=None), 200, None),
            "mode list": (dict(good, send_mode=["all"]), 200, None),
            "mode wildcard": (dict(good, send_mode="*"), 200, None),
            "fingerprint number": (dict(good, send_allowlist_fingerprint=1), 200, None),
            "success false": (dict(good, success=False), 200, None),
            "401": (good, 401, None),
            "500": (good, 500, None),
            "not json": (None, 200, b"send_mode=all"),
            "json list": (None, 200, b'["all"]'),
        }
        for name, (body, status, raw) in cases.items():
            with self.subTest(case=name):
                groups, _ = self.groups_with(body, status=status, raw=raw)
                self.assertEqual(groups, ())

    def test_read_tools_need_policy_version_2(self):
        """The version bump also guards the read path (old bridges are refused)."""
        with RecordingServer(fakes.json_responder(policy_body("none", policy_version=1))) as bridge:
            self.use_bridge(bridge.url)
            with self.assertRaises(privacy.PolicyVerificationError):
                privacy.verify_bridge_policy()
        for field in ("send_mode", "send_allowlist_fingerprint"):
            body = {k: v for k, v in policy_body("none").items() if k != field}
            with self.subTest(missing=field), RecordingServer(fakes.json_responder(body)) as bridge:
                self.use_bridge(bridge.url)
                with self.assertRaises(privacy.PolicyVerificationError):
                    privacy.verify_bridge_policy()

    def test_send_mode_does_not_affect_read_verification(self):
        for mode in ("none", "allowlist", "all"):
            with self.subTest(mode=mode), RecordingServer(fakes.json_responder(policy_body(mode))) as bridge:
                self.use_bridge(bridge.url)
                self.assertIs(privacy.verify_bridge_policy(), privacy.get_sync_policy())


class DeniedSendTests(SendPolicyTestCase):
    DENIALS = {
        "send_disabled": (403, {"success": False, "status": "denied", "error": "send_disabled", "message": "x"}),
        "recipient_not_allowed": (403, {"success": False, "status": "denied", "error": "recipient_not_allowed", "message": "x"}),
        "invalid_recipient": (400, {"success": False, "status": "failed", "error": "invalid_recipient", "message": "x"}),
    }

    def test_denied_send_message_is_not_sent_and_not_retried(self):
        for reason, (status, body) in self.DENIALS.items():
            with self.subTest(reason=reason), CapturedLogs("DEBUG", "text") as logs, \
                    mock.patch.object(requests.Session, "request", autospec=True,
                                      side_effect=lambda *a, s=status, b=body, **k: fakes.response(s, b)) as req:
                success, message = whatsapp.send_message(RECIPIENT, TEXT)
                self.assertFalse(success)
                self.assertTrue(message.startswith("Not sent:"), message)
                self.assertEqual(message, send_guard.REFUSALS[reason])
                self.assertEqual(req.call_count, 1, "a refused send must never be retried")
                self.assertIn("event=send_denied", logs.text)
                self.assertIn("reason=" + reason, logs.text)
                for secret in (RECIPIENT, TEXT, self.token):
                    self.assertNotIn(secret, logs.text + message)

    def test_unknown_denial_category_is_still_not_sent(self):
        body = {"success": False, "status": "denied", "error": "something_new", "message": RECIPIENT}
        with mock.patch.object(requests.Session, "request", autospec=True,
                               side_effect=lambda *a, **k: fakes.response(403, body)) as req:
            success, message = whatsapp.send_message(RECIPIENT, TEXT)
        self.assertFalse(success)
        self.assertTrue(message.startswith("Not sent:"))
        self.assertNotIn(RECIPIENT, message)
        self.assertEqual(req.call_count, 1)

    def test_mcp_tool_reports_denied(self):
        body = self.DENIALS["recipient_not_allowed"][1]
        with mock.patch.object(requests.Session, "request", autospec=True,
                               side_effect=lambda *a, **k: fakes.response(403, body)):
            result = main.send_message(RECIPIENT, TEXT)
        self.assertEqual(result, {"success": False, "message": send_guard.REFUSALS["recipient_not_allowed"]})


class MediaPrecheckTests(SendPolicyTestCase):
    """A refused recipient never leads to file access or ffmpeg."""

    def setUp(self):
        super().setUp()
        for name in ("doc.pdf", "voice.wav", "voice.ogg"):
            (Path(self.tmp.name) / name).write_bytes(b"synthetic " + TEXT.encode())

    def assert_no_media_work(self, call, router):
        with mock.patch.object(requests.Session, "request", autospec=True, side_effect=router) as req, \
                mock.patch.object(media_files, "check_upload", wraps=media_files.check_upload) as check, \
                mock.patch.object(media_files, "voice_message_file", wraps=media_files.voice_message_file) as voice, \
                mock.patch.object(audio, "convert_fd_to_opus_ogg") as convert, \
                mock.patch.object(subprocess, "Popen") as popen, \
                mock.patch("builtins.open", wraps=open) as opened, \
                mock.patch.object(os, "open", wraps=os.open) as os_opened:
            success, message = call()
        self.assertFalse(success)
        self.assertTrue(message.startswith("Not sent:"), message)
        self.assertEqual(fakes.send_calls(req), [], "refused recipient reached /api/send")
        for m in (check, voice, convert, popen):
            m.assert_not_called()
        touched = [c for c in opened.call_args_list + os_opened.call_args_list if self.tmp.name in str(c.args[:1])]
        self.assertEqual(touched, [], "a media file was opened")
        self.assertNotIn(RECIPIENT, message)
        return req

    def media_calls(self):
        return {
            "send_file": lambda: whatsapp.send_file(RECIPIENT, "doc.pdf"),
            "send_audio_message wav": lambda: whatsapp.send_audio_message(RECIPIENT, "voice.wav"),
            "send_audio_message ogg": lambda: whatsapp.send_audio_message(RECIPIENT, "voice.ogg"),
        }

    def test_refused_recipient(self):
        for reason, (status, body) in DeniedSendTests.DENIALS.items():
            for name, call in self.media_calls().items():
                with self.subTest(reason=reason, tool=name):
                    req = self.assert_no_media_work(call, fakes.session_router(check_status=status, check_body=body))
                    self.assertEqual(len(req.call_args_list), 1)
                    self.assertEqual(req.call_args.args[2].rsplit("/api", 1)[1], "/send/check")
                    self.assertEqual(req.call_args.kwargs["json"], {"recipient": RECIPIENT})

    def test_unverifiable_check_fails_closed(self):
        routers = {
            "unreachable": lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError("down")),
            "timeout": lambda *a, **k: (_ for _ in ()).throw(requests.ReadTimeout("slow")),
            "200 without allowed": fakes.session_router(check_body={"success": True, "message": "ok"}),
            "500": fakes.session_router(check_status=500, check_body={"success": False}),
            "401": fakes.session_router(check_status=401, check_body={"success": False}),
            "not json": lambda *a, **k: fakes.response(200, "allowed"),
        }
        for name, router in routers.items():
            for tool, call in self.media_calls().items():
                with self.subTest(case=name, tool=tool):
                    self.assert_no_media_work(call, router)

    def test_permitted_recipient_proceeds(self):
        with mock.patch.object(requests.Session, "request", autospec=True, side_effect=fakes.session_router()) as req:
            success, _ = whatsapp.send_file(RECIPIENT, "doc.pdf")
        self.assertTrue(success)
        self.assertEqual([c.args[2].rsplit("/api", 1)[1] for c in req.call_args_list], ["/send/check", "/send"])

    def test_send_message_has_no_extra_check(self):
        with mock.patch.object(requests.Session, "request", autospec=True, side_effect=fakes.session_router()) as req:
            whatsapp.send_message(RECIPIENT, TEXT)
        self.assertEqual([c.args[2].rsplit("/api", 1)[1] for c in req.call_args_list], ["/send"])


class SendStdioProtocolTests(unittest.TestCase):
    """Real MCP stdio round-trips against `python main.py` with a fake bridge."""

    def run_session(self, groups, body, calls=()):
        token = secrets.token_hex(32)
        upload = tempfile.TemporaryDirectory()
        self.addCleanup(upload.cleanup)
        with RecordingServer(fakes.json_responder(body)) as bridge:
            env = {k: v for k, v in os.environ.items() if not k.startswith("WHATSAPP_")}
            env.update({
                "WHATSAPP_MCP_TOOL_GROUPS": groups, "WHATSAPP_BRIDGE_TOKEN": token, "WHATSAPP_BRIDGE_URL": bridge.url,
                "WHATSAPP_MEDIA_UPLOAD_DIR": upload.name, "WHATSAPP_LOG_LEVEL": "DEBUG",
            })
            params = StdioServerParameters(command=sys.executable, args=["-B", "main.py"], env=env, cwd=str(SERVER_DIR))

            async def session():
                with tempfile.TemporaryFile("w+") as errlog:
                    async with stdio_client(params, errlog=errlog) as (read, write):
                        async with ClientSession(read, write) as s:
                            await s.initialize()
                            listed = await s.list_tools()
                            results = {name: await s.call_tool(name, args) for name, args in calls}
                    errlog.seek(0)
                    return {t.name for t in listed.tools}, results, errlog.read()

            names, results, stderr = asyncio.run(asyncio.wait_for(session(), timeout=60))
        self.assertNotIn(token, stderr)
        return names, results, stderr, bridge.requests

    def body(self, mode):
        return {"success": True, "policy_version": 2, "sync_mode": "none", "monitor_write_enabled": False,
                "static_allowlist_fingerprint": "sha256:" + "0" * 64, "send_mode": mode,
                "send_allowlist_fingerprint": fakes.EMPTY_SEND_ALLOWLIST_FINGERPRINT}

    def test_send_mode_none_offers_no_send_tools(self):
        names, results, stderr, reqs = self.run_session("send", self.body("none"),
                                                        [("send_message", {"recipient": RECIPIENT, "message": TEXT})])
        self.assertEqual(names, set())
        self.assertTrue(results["send_message"].isError)
        self.assertEqual([r["path"] for r in reqs], ["/api/policy"], "no send request may reach the bridge")
        self.assertIn("send_tools_disabled", stderr)
        self.assertIn("tools=0", stderr)

    def test_send_mode_none_keeps_read_tools(self):
        names, _, _, _ = self.run_session("read,send", self.body("none"))
        self.assertEqual(names, READ)

    def test_allowlist_offers_send_tools(self):
        names, results, stderr, reqs = self.run_session("send", self.body("allowlist"),
                                                        [("send_message", {"recipient": RECIPIENT, "message": TEXT})])
        self.assertEqual(names, SEND)
        self.assertFalse(results["send_message"].isError)
        self.assertEqual([r["path"] for r in reqs], ["/api/policy", "/api/send"])
        self.assertEqual(json.loads(reqs[1]["body"]), {"recipient": RECIPIENT, "message": TEXT})
        for secret in (RECIPIENT, TEXT):
            self.assertNotIn(secret, stderr)

    def test_unreachable_bridge_offers_no_send_tools(self):
        token = secrets.token_hex(32)
        env = {k: v for k, v in os.environ.items() if not k.startswith("WHATSAPP_")}
        env.update({"WHATSAPP_MCP_TOOL_GROUPS": "send", "WHATSAPP_BRIDGE_TOKEN": token,
                    "WHATSAPP_BRIDGE_URL": f"http://127.0.0.1:{free_loopback_port()}",
                    "WHATSAPP_MEDIA_UPLOAD_DIR": tempfile.gettempdir()})
        proc = subprocess.Popen([sys.executable, "-B", "main.py"], cwd=SERVER_DIR, env=env, text=True,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        lines = []
        try:
            while len(lines) < 10 and not (lines and "event=mcp_server_starting" in lines[-1]):
                lines.append(proc.stderr.readline())
        finally:
            proc.kill()
            proc.wait(timeout=10)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                stream.close()
        disabled = [l for l in lines if "event=send_tools_disabled" in l]
        self.assertEqual(len(disabled), 1, lines)
        self.assertIn("reason=bridge_policy_unverified", disabled[0])
        self.assertIn("event=mcp_server_starting", lines[-1])
        self.assertIn("tools=0", lines[-1])
        self.assertNotIn(token, "".join(lines))


if __name__ == "__main__":
    unittest.main()
