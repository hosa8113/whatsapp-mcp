import hashlib
import os
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import requests

import bridge_client
import main
import privacy
import whatsapp
from tests import fakes, synthetic_db
from tests.synthetic_db import CHAT_A, CHAT_B, GROUP_G, LID_A, SECRET_B

POLICY_VARS = ("WHATSAPP_CHAT_SYNC_MODE", "WHATSAPP_CHAT_ALLOWLIST", "WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE")


class ReadPrivacyTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "messages.db")
        synthetic_db.create(self.db)
        self.db_patch = mock.patch.object(whatsapp, "MESSAGES_DB_PATH", self.db)
        self.db_patch.start()
        self.env = mock.patch.dict(os.environ, {"WHATSAPP_BRIDGE_TOKEN": secrets.token_hex(32)})
        self.env.start()
        os.environ.pop("WHATSAPP_BRIDGE_URL", None)
        self.set_policy(mode="allowlist", allowlist=f"{CHAT_A},{GROUP_G}")
        # A bridge configured identically to this process.
        self.fetch_patch = mock.patch.object(privacy, "fetch_bridge_policy", side_effect=fakes.matching_bridge_policy)
        self.fetch = self.fetch_patch.start()

    def tearDown(self):
        self.fetch_patch.stop()
        self.db_patch.stop()
        self.env.stop()
        privacy.reset_sync_policy()
        bridge_client.reset_settings()
        self.tmp.cleanup()

    def set_policy(self, mode=None, allowlist=None, write=None):
        for name in POLICY_VARS:
            os.environ.pop(name, None)
        for name, value in zip(POLICY_VARS, (mode, allowlist, write)):
            if value is not None:
                os.environ[name] = value
        privacy.reset_sync_policy()

    def call(self, fn, *args, **kwargs):
        try:
            return str(fn(*args, **kwargs))
        except Exception as e:  # tools may raise, e.g. "message not found"
            return f"ERROR {e}"

    def all_read_outputs(self):
        """Every read tool, called broadly and targeted at the non-permitted chat."""
        with mock.patch("builtins.print"):
            return [
                self.call(main.search_contacts, ""),
                self.call(main.search_contacts, "10000000002"),
                self.call(main.list_messages, limit=100),
                self.call(main.list_messages, chat_jid=CHAT_B),
                self.call(main.list_messages, query=SECRET_B),
                self.call(main.list_messages, sender_phone_number="10000000002", limit=100),
                self.call(main.list_chats, limit=100),
                self.call(main.list_chats, query="SYNTHETIC"),
                self.call(main.get_chat, CHAT_B),
                self.call(main.get_direct_chat_by_contact, "10000000002"),
                self.call(main.get_contact_chats, CHAT_B),
                self.call(main.get_contact_chats, "10000000002"),
                self.call(main.get_last_interaction, CHAT_B),
                self.call(main.get_message_context, "B1"),
                self.call(main.get_message_context, "A1", 10, 10),
                self.call(main.get_chat, LID_A),
            ]

    def assert_hidden(self, outputs):
        for out in outputs:
            self.assertNotIn(SECRET_B, out)
            self.assertNotIn(CHAT_B, out)


class AllowlistReadTests(ReadPrivacyTestCase):
    def test_non_permitted_and_old_data_is_hidden(self):
        outputs = self.all_read_outputs()
        self.assert_hidden(outputs)
        joined = "\n".join(outputs)
        self.assertIn("hello from A", joined)
        self.assertIn("group message", joined)

    def test_targeted_lookups_return_nothing(self):
        with mock.patch("builtins.print"):
            self.assertIsNone(main.get_chat(CHAT_B))
            self.assertIsNone(main.get_direct_chat_by_contact("10000000002"))
            self.assertIsNone(main.get_last_interaction(CHAT_B))
            self.assertEqual(main.get_contact_chats(CHAT_B), [])
            self.assertEqual(main.list_messages(chat_jid=CHAT_B), "No messages to display.")
            with self.assertRaises(ValueError):
                main.get_message_context("B1")

    def test_sender_name_from_non_permitted_chat_not_revealed(self):
        with mock.patch("builtins.print"):
            out = main.list_messages(chat_jid=GROUP_G)
        self.assertIn("group message", out)
        self.assertNotIn(f"{SECRET_B} name", out)

    def test_lid_and_phone_identities_are_not_merged(self):
        outputs = self.all_read_outputs()
        for out in outputs:
            self.assertNotIn("via lid", out)

    def test_database_is_opened_read_only_and_unchanged(self):
        before = hashlib.sha256(Path(self.db).read_bytes()).hexdigest()
        self.all_read_outputs()
        self.assertEqual(hashlib.sha256(Path(self.db).read_bytes()).hexdigest(), before)
        conn = privacy.connect_messages_db(self.db, privacy.get_sync_policy())
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("INSERT INTO main.chats VALUES ('x', 'y', NULL)")
        finally:
            conn.close()
        raw = sqlite3.connect(Path(self.db).as_uri() + "?mode=ro", uri=True)
        try:
            with self.assertRaises(sqlite3.OperationalError):  # read-only even without the authorizer
                raw.execute("INSERT INTO main.chats VALUES ('x', 'y', NULL)")
        finally:
            raw.close()

    def test_missing_database_is_not_created(self):
        missing = os.path.join(self.tmp.name, "absent.db")
        with mock.patch.object(whatsapp, "MESSAGES_DB_PATH", missing), mock.patch("builtins.print"):
            self.assertEqual(main.list_chats(), [])
        self.assertFalse(os.path.exists(missing))


class ModeReadTests(ReadPrivacyTestCase):
    def test_none_returns_nothing(self):
        self.set_policy(mode="none", allowlist=CHAT_A)
        outputs = self.all_read_outputs()
        self.assert_hidden(outputs)
        for out in outputs:
            self.assertNotIn("hello from A", out)
        with mock.patch("builtins.print"):
            self.assertEqual(main.list_chats(), [])

    def test_default_policy_returns_nothing(self):
        self.set_policy()
        with mock.patch("builtins.print"):
            self.assertEqual(main.list_chats(), [])
            self.assertEqual(main.search_contacts(""), [])

    def test_all_mode_shows_everything(self):
        self.set_policy(mode="all")
        self.assertIn(SECRET_B, "\n".join(self.all_read_outputs()))

    def test_write_enabled_uses_intersection(self):
        self.set_policy(mode="allowlist", allowlist=f"{CHAT_A},{CHAT_B}", write="true")
        synthetic_db.set_monitored(self.db, [CHAT_A, LID_A])
        joined = "\n".join(self.all_read_outputs())
        self.assertIn("hello from A", joined)
        self.assertNotIn(SECRET_B, joined)

    def test_write_enabled_empty_dynamic_table_hides_everything(self):
        self.set_policy(mode="allowlist", allowlist=f"{CHAT_A},{CHAT_B}", write="true")
        with mock.patch("builtins.print"):
            self.assertEqual(main.list_chats(), [])

    def test_unreadable_dynamic_table_fails_closed(self):
        self.set_policy(mode="allowlist", allowlist=CHAT_A, write="true")
        conn = sqlite3.connect(self.db)
        conn.execute("DROP TABLE monitored_jids")
        conn.commit()
        conn.close()
        with mock.patch("builtins.print"):
            self.assertEqual(main.list_chats(), [])
        self.assertFalse(privacy.chat_allowed(self.db, CHAT_A, privacy.get_sync_policy()))


class WaitForMessageTests(ReadPrivacyTestCase):
    def insert_later(self, delay, *args):
        def run():
            time.sleep(delay)
            synthetic_db.insert_message(self.db, *args)
        t = threading.Thread(target=run)
        t.start()
        return t

    def test_ignores_non_permitted_new_messages(self):
        t1 = self.insert_later(0.2, "B9", CHAT_B, f"{SECRET_B} new")
        t2 = self.insert_later(0.6, "A9", CHAT_A, "new permitted message")
        result = main.wait_for_message(timeout_seconds=5)
        t1.join(); t2.join()
        self.assertTrue(result["success"])
        self.assertEqual(result["message"]["id"], "A9")

    def test_targeting_non_permitted_chat_times_out(self):
        t = self.insert_later(0.2, "B8", CHAT_B, f"{SECRET_B} new")
        result = main.wait_for_message(chat_jid=CHAT_B, timeout_seconds=1)
        t.join()
        self.assertFalse(result["success"])
        self.assertNotIn(SECRET_B, str(result))

    def test_old_messages_are_never_returned(self):
        result = main.wait_for_message(chat_jid=CHAT_A, timeout_seconds=0.6)
        self.assertFalse(result["success"])

    def later(self, delay, fn, *args):
        def run():
            time.sleep(delay)
            fn(*args)
        t = threading.Thread(target=run)
        t.start()
        return t

    def test_permission_revoked_during_wait(self):
        self.set_policy(mode="allowlist", allowlist=CHAT_A, write="true")
        synthetic_db.set_monitored(self.db, [CHAT_A])
        t1 = self.later(0.2, synthetic_db.set_monitored, self.db, [])
        t2 = self.later(0.5, synthetic_db.insert_message, self.db, "A7", CHAT_A, "after revocation")
        result = main.wait_for_message(chat_jid=CHAT_A, timeout_seconds=1.5)
        t1.join(); t2.join()
        self.assertFalse(result["success"])
        self.assertNotIn("after revocation", str(result))

    def test_permission_revoked_right_before_return(self):
        self.set_policy(mode="allowlist", allowlist=CHAT_A, write="true")
        synthetic_db.set_monitored(self.db, [CHAT_A])
        t = self.later(0.2, synthetic_db.insert_message, self.db, "A6", CHAT_A, "candidate")
        # The read view still sees the row; the final per-chat check says no.
        with mock.patch.object(privacy, "chat_allowed", return_value=False) as final_check:
            result = main.wait_for_message(chat_jid=CHAT_A, timeout_seconds=1.0)
        t.join()
        self.assertTrue(final_check.called)
        self.assertFalse(result["success"])
        self.assertNotIn("candidate", str(result))

    def test_bridge_unreachable_during_wait(self):
        calls = {"n": 0}

        def flaky():
            calls["n"] += 1
            if calls["n"] > 1:
                raise privacy.PolicyVerificationError("bridge policy could not be verified (bridge unreachable or misconfigured)")
            return fakes.matching_bridge_policy()

        self.fetch.side_effect = flaky
        t = self.later(0.2, synthetic_db.insert_message, self.db, "A5", CHAT_A, "must not leak")
        with mock.patch.object(whatsapp, "WAIT_POLICY_RECHECK_SECONDS", 0.1):
            started = time.monotonic()
            result = main.wait_for_message(chat_jid=CHAT_A, timeout_seconds=5)
        t.join()
        self.assertFalse(result["success"])
        self.assertIn("Access denied", result["message"])
        self.assertLess(time.monotonic() - started, 2, "unreachable bridge must end the wait early")
        self.assertNotIn("must not leak", str(result))
        self.assertNotIn(CHAT_A, str(result))

    def test_final_policy_check_failure_returns_nothing(self):
        calls = {"n": 0}

        def second_fails():
            calls["n"] += 1
            if calls["n"] >= 2:
                raise privacy.PolicyVerificationError("sync mode differs between MCP server and bridge")
            return fakes.matching_bridge_policy()

        self.fetch.side_effect = second_fails
        t = self.later(0.2, synthetic_db.insert_message, self.db, "A4", CHAT_A, "must not leak")
        result = main.wait_for_message(chat_jid=CHAT_A, timeout_seconds=2)
        t.join()
        self.assertFalse(result["success"])
        self.assertNotIn("must not leak", str(result))

    def test_newly_granted_permission_does_not_expose_old_messages(self):
        self.set_policy(mode="allowlist", allowlist=f"{CHAT_A},{CHAT_B}", write="true")
        synthetic_db.set_monitored(self.db, [CHAT_A])
        # Stored earlier (higher rowid than any permitted row), then permitted while waiting.
        synthetic_db.insert_message(self.db, "B7", CHAT_B, f"{SECRET_B} stored before the call")
        t = self.later(0.2, synthetic_db.set_monitored, self.db, [CHAT_A, CHAT_B])
        result = main.wait_for_message(chat_jid=CHAT_B, timeout_seconds=1.0)
        t.join()
        self.assertFalse(result["success"])
        self.assertNotIn(SECRET_B, str(result))

    def test_polling_is_bounded(self):
        with mock.patch.object(privacy, "connect_messages_db", wraps=privacy.connect_messages_db) as connect:
            main.wait_for_message(chat_jid=CHAT_A, timeout_seconds=1.0)
        self.assertLessEqual(connect.call_count, 4, "at most ~2 polls per second")
        self.assertLessEqual(self.fetch.call_count, 2, "policy re-check must not run on every poll")


class MediaPolicyTests(ReadPrivacyTestCase):
    def ok_response(self):
        resp = mock.Mock(spec=requests.Response)
        resp.status_code = 200
        resp.is_redirect = False
        resp.json.return_value = {"success": True, "path": "/tmp/a.jpg"}
        return resp

    def test_non_permitted_media_never_requested(self):
        with mock.patch.object(requests.Session, "request", autospec=True, return_value=self.ok_response()) as req:
            with mock.patch("builtins.print"):
                result = main.download_media("B2", CHAT_B)
                lid = main.download_media("L1", LID_A)
        self.assertFalse(result["success"])
        self.assertFalse(lid["success"])
        req.assert_not_called()

    def test_permitted_media_is_requested(self):
        with mock.patch.object(requests.Session, "request", autospec=True, return_value=self.ok_response()) as req:
            with mock.patch("builtins.print"):
                result = main.download_media("A2", CHAT_A)
        self.assertTrue(result["success"])
        self.assertEqual(req.call_count, 1)

    def test_none_mode_blocks_media(self):
        self.set_policy(mode="none")
        with mock.patch.object(requests.Session, "request", autospec=True) as req:
            with mock.patch("builtins.print"):
                self.assertFalse(main.download_media("A2", CHAT_A)["success"])
        req.assert_not_called()


if __name__ == "__main__":
    unittest.main()
