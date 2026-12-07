import ast
import contextlib
import io
import json
import os
import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import bridge_client
import config
import main
import privacy
import whatsapp
from config import POLICY_VERSION, load_sync_policy
from privacy import PolicyVerificationError
from tests import fakes, synthetic_db
from tests.synthetic_db import CHAT_A, GROUP_G, SECRET_B
from tests.test_bridge_client import RecordingServer, free_loopback_port, redirect_to

VECTORS = json.loads((config.PROJECT_ROOT / "testdata" / "sync_policy_vectors.json").read_text())
SERVER_DIR = Path(__file__).resolve().parent.parent
POLICY_VARS = ("WHATSAPP_CHAT_SYNC_MODE", "WHATSAPP_CHAT_ALLOWLIST", "WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE")


class PolicyTestCase(unittest.TestCase):
    def setUp(self):
        self.token = secrets.token_hex(32)
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "messages.db")
        synthetic_db.create(self.db)
        self.env = mock.patch.dict(os.environ, {"WHATSAPP_BRIDGE_TOKEN": self.token})
        self.env.start()
        for name in POLICY_VARS + ("WHATSAPP_BRIDGE_URL",):
            os.environ.pop(name, None)
        os.environ.update({"WHATSAPP_CHAT_SYNC_MODE": "allowlist", "WHATSAPP_CHAT_ALLOWLIST": f"{CHAT_A},{GROUP_G}"})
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

    def use_bridge(self, url):
        os.environ["WHATSAPP_BRIDGE_URL"] = url
        bridge_client.reset_settings()

    def local(self):
        return privacy.get_sync_policy()

    def assert_denied(self, body=None, status=200, raw=None, expect=None):
        """Every data tool must refuse; the bridge answers /api/policy with body."""
        with RecordingServer(fakes.json_responder(body, status, raw)) as bridge:
            self.use_bridge(bridge.url)
            with self.assertRaises(PolicyVerificationError) as ctx:
                privacy.verify_bridge_policy()
            for tool, args in [(main.list_chats, ()), (main.list_messages, ()), (main.search_contacts, ("",)),
                               (main.get_chat, (CHAT_A,)), (main.download_media, ("A2", CHAT_A))]:
                with self.assertRaises(PolicyVerificationError):
                    tool(*args)
            with self.assertRaises(PolicyVerificationError):
                main.wait_for_message(timeout_seconds=0.1)
            data_requests = [r for r in bridge.requests if not r["path"].startswith("/api/policy")]
            self.assertEqual(data_requests, [], "no data request after a failed verification")
        message = str(ctx.exception)
        for secret in (self.token, CHAT_A, "10000000001", self.local().allowlist_fingerprint(), SECRET_B):
            self.assertNotIn(secret, message)
        if expect:
            self.assertIn(expect, message)
        return message


class FingerprintVectorTests(unittest.TestCase):
    def test_policy_version_matches_vectors(self):
        self.assertEqual(VECTORS["policy_version"], POLICY_VERSION)

    def test_fingerprints_match_shared_vectors(self):
        self.assertTrue(VECTORS["fingerprints"])
        for case in VECTORS["fingerprints"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(load_sync_policy(case["env"]).allowlist_fingerprint(), case["fingerprint"])


class PolicyMatchTests(PolicyTestCase):
    def test_matching_go_and_python_policy(self):
        """The bridge answer is built from the shared vectors (verified against Go)."""
        for case in VECTORS["fingerprints"]:
            with self.subTest(case=case["name"]):
                policy = load_sync_policy(case["env"])
                body = {"success": True, "policy_version": VECTORS["policy_version"], "sync_mode": policy.mode,
                        "monitor_write_enabled": policy.allow_monitor_write,
                        "static_allowlist_fingerprint": case["fingerprint"],
                        "send_mode": "none", "send_allowlist_fingerprint": fakes.EMPTY_SEND_ALLOWLIST_FINGERPRINT}
                with RecordingServer(fakes.json_responder(body)) as bridge:
                    self.use_bridge(bridge.url)
                    self.assertIs(privacy.verify_bridge_policy(policy), policy)
                self.assertEqual(bridge.requests[0]["authorization"], [f"Bearer {self.token}"])

    def test_matching_policy_allows_read_tools(self):
        with RecordingServer(fakes.json_responder(fakes.policy_response(self.local()))) as bridge:
            self.use_bridge(bridge.url)
            chats = main.list_chats()
        self.assertEqual({c.jid for c in chats}, {CHAT_A, GROUP_G})


class PolicyMismatchTests(PolicyTestCase):
    def test_different_sync_mode(self):
        for mode in ("none", "all"):
            with self.subTest(mode=mode):
                self.assert_denied(fakes.policy_response(self.local(), sync_mode=mode), expect="sync mode differs")

    def test_different_static_allowlist(self):
        other = load_sync_policy({"WHATSAPP_CHAT_SYNC_MODE": "allowlist", "WHATSAPP_CHAT_ALLOWLIST": CHAT_A})
        body = fakes.policy_response(self.local(), static_allowlist_fingerprint=other.allowlist_fingerprint())
        self.assert_denied(body, expect="allowlist differs")

    def test_different_monitor_write_setting(self):
        self.assert_denied(fakes.policy_response(self.local(), monitor_write_enabled=True), expect="monitor write")

    def test_unknown_policy_version(self):
        for version in (POLICY_VERSION + 1, 0):
            with self.subTest(version=version):
                self.assert_denied(fakes.policy_response(self.local(), policy_version=version), expect="unsupported policy version")


class PolicyUnverifiableTests(PolicyTestCase):
    def test_bridge_unreachable(self):
        self.use_bridge(f"http://127.0.0.1:{free_loopback_port()}")
        with self.assertRaises(PolicyVerificationError) as ctx:
            main.list_chats()
        self.assertIn("unreachable", str(ctx.exception))
        with self.assertRaises(PolicyVerificationError):
            main.wait_for_message(timeout_seconds=0.1)

    def test_invalid_authentication(self):
        self.assert_denied({"success": False, "message": "unauthorized"}, status=401, expect="authentication failed")

    def test_server_errors(self):
        for status in (403, 404, 500, 503):
            with self.subTest(status=status):
                self.assert_denied({"success": False}, status=status, expect=f"HTTP {status}")

    def test_invalid_policy_responses(self):
        good = fakes.policy_response(self.local())
        cases = {
            "not json": (None, b"<html>"),
            "json list": ([good], None),
            "json string": ("ok", None),
            "empty object": ({}, None),
            "success false": (dict(good, success=False), None),
            "success missing": ({k: v for k, v in good.items() if k != "success"}, None),
            "version as string": (dict(good, policy_version="1"), None),
            "version as bool": (dict(good, policy_version=True), None),
            "version as float": (dict(good, policy_version=1.0), None),
            "unknown mode": (dict(good, sync_mode="everything"), None),
            "mode null": (dict(good, sync_mode=None), None),
            "write as string": (dict(good, monitor_write_enabled="false"), None),
            "write as int": (dict(good, monitor_write_enabled=0), None),
            "fingerprint missing": ({k: v for k, v in good.items() if k != "static_allowlist_fingerprint"}, None),
            "fingerprint number": (dict(good, static_allowlist_fingerprint=1), None),
        }
        for name, (body, raw) in cases.items():
            with self.subTest(case=name):
                self.assert_denied(body, raw=raw)

    def test_redirect_is_not_followed(self):
        with RecordingServer() as foreign, RecordingServer(redirect_to(foreign.url + "/api/policy", 307)) as bridge:
            self.use_bridge(bridge.url)
            with self.assertRaises(PolicyVerificationError):
                main.list_chats()
        self.assertEqual(foreign.requests, [])

    def test_unverifiable_policy_is_never_full_access(self):
        """Even with mode=all locally, a failed check never grants access."""
        os.environ.update({"WHATSAPP_CHAT_SYNC_MODE": "all", "WHATSAPP_CHAT_ALLOWLIST": ""})
        privacy.reset_sync_policy()
        self.use_bridge(f"http://127.0.0.1:{free_loopback_port()}")
        with self.assertRaises(PolicyVerificationError):
            main.list_messages(query=SECRET_B)


class DatabaseGuardTests(PolicyTestCase):
    def test_no_database_access_outside_verified_call(self):
        with self.assertRaises(PolicyVerificationError):
            privacy.connect_messages_db(self.db)
        with self.assertRaises(PolicyVerificationError):
            privacy.chat_allowed(self.db, CHAT_A)
        with self.assertRaises(PolicyVerificationError):
            privacy.max_message_rowid(self.db)
        with self.assertRaises(PolicyVerificationError):
            whatsapp.list_chats()

    def test_authorizer_blocks_direct_and_structural_access(self):
        conn = privacy.connect_messages_db(self.db, self.local())
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 3)
            for sql in [
                "SELECT * FROM main.messages",
                "SELECT COUNT(*) FROM main.messages",
                "SELECT name FROM main.chats",
                "SELECT (SELECT COUNT(*) FROM main.messages)",
                "WITH r AS (SELECT * FROM main.messages) SELECT * FROM r",
                "SELECT * FROM messages WHERE id IN (SELECT id FROM main.messages)",
                "SELECT jid FROM main.monitored_jids",
                "SELECT sql FROM sqlite_master",
                f"ATTACH DATABASE '{self.db}' AS other",
                "DROP VIEW temp.messages",
                "CREATE TEMP VIEW leak AS SELECT * FROM main.messages",
                "PRAGMA table_info(messages)",
                "INSERT INTO main.chats VALUES ('x', 'y', NULL)",
                "DELETE FROM messages",
            ]:
                with self.subTest(sql=sql):
                    with self.assertRaises(sqlite3.DatabaseError):
                        conn.execute(sql).fetchall()
        finally:
            conn.close()

    def test_all_sql_in_whatsapp_goes_through_privacy(self):
        """Regression rule: whatsapp.py never opens SQLite itself."""
        source = (SERVER_DIR / "whatsapp.py").read_text()
        tree = ast.parse(source)
        connects = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "connect"
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "sqlite3"
        ]
        self.assertEqual(connects, [], "use privacy.connect_messages_db instead of sqlite3.connect")
        self.assertNotIn("main.messages", source)
        self.assertNotIn("main.chats", source)
        for path in SERVER_DIR.glob("*.py"):
            if path.name != "privacy.py":
                self.assertNotIn("sqlite3.connect(", path.read_text(), path.name)

    def test_every_data_tool_is_policy_checked(self):
        for fn in main.TOOL_GROUPS["read"] + main.TOOL_GROUPS["media"]:
            with self.subTest(tool=fn.__name__):
                self.assertTrue(hasattr(fn, "__wrapped__"), "data tools must use _policy_checked")


class NoSecretsInOutputTests(PolicyTestCase):
    def test_policy_errors_do_not_leak_to_stdout_or_stderr(self):
        out, err = io.StringIO(), io.StringIO()
        body = fakes.policy_response(self.local(), sync_mode="all")
        with RecordingServer(fakes.json_responder(body)) as bridge, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.use_bridge(bridge.url)
            with self.assertRaises(PolicyVerificationError):
                main.list_chats()
            with self.assertRaises(PolicyVerificationError):
                main.download_media("A2", CHAT_A)
        captured = out.getvalue() + err.getvalue()
        for secret in (self.token, CHAT_A, self.local().allowlist_fingerprint(), SECRET_B):
            self.assertNotIn(secret, captured)


if __name__ == "__main__":
    unittest.main()
