"""messages.db in its own read-only directory (WHATSAPP_MESSAGES_DIR layout).

Simulates the planned read-only mount of /data/messages: directory 0500,
database 0400, no session database next to it. Synthetic data only.
"""

import hashlib
import os
import sqlite3
import unittest
from pathlib import Path
from unittest import mock

import main
import privacy
import whatsapp
from config import ENV_MESSAGES_DB, resolve_messages_db_path
from tests.synthetic_db import CHAT_A, SECRET_B
from tests.test_read_privacy import ReadPrivacyTestCase


class SeparateReadOnlyMessagesDirTests(ReadPrivacyTestCase):
    def setUp(self):
        super().setUp()
        self.db_patch.stop()
        self.messages_dir = os.path.join(self.tmp.name, "messages")
        os.mkdir(self.messages_dir, 0o700)
        db = os.path.join(self.messages_dir, "messages.db")
        os.replace(self.db, db)
        os.chmod(db, 0o400)
        os.chmod(self.messages_dir, 0o500)
        self.db = db
        self.db_patch = mock.patch.object(whatsapp, "MESSAGES_DB_PATH", db)
        self.db_patch.start()

    def tearDown(self):
        os.chmod(self.messages_dir, 0o700)
        super().tearDown()

    def digest(self):
        return hashlib.sha256(Path(self.db).read_bytes()).hexdigest()

    def test_configured_path_is_used(self):
        self.assertEqual(resolve_messages_db_path({ENV_MESSAGES_DB: self.db}), str(Path(self.db).resolve()))

    def test_filtered_reads_work_and_create_no_files(self):
        before = self.digest()
        chats = self.call(main.list_chats)
        messages = self.call(main.list_messages)
        self.assertIn("Synthetic A", chats)
        self.assertIn("hello from A", messages)
        for out in (chats, messages):
            self.assertNotIn(SECRET_B, out)
        self.assertTrue(self.call(main.get_last_interaction, CHAT_A))
        # No journal, WAL or SHM file and no change of the database
        self.assertEqual(sorted(os.listdir(self.messages_dir)), ["messages.db"])
        self.assertEqual(self.digest(), before)

    def test_writes_are_impossible(self):
        with self.assertRaises(sqlite3.DatabaseError):
            with privacy.verified_policy() as policy:
                conn = privacy.connect_messages_db(self.db, policy)
                try:
                    conn.execute("DELETE FROM main.messages")
                finally:
                    conn.close()
        raw = sqlite3.connect(Path(self.db).as_uri() + "?mode=ro", uri=True)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                raw.execute("INSERT INTO chats VALUES ('10000000009@s.whatsapp.net', 'x', NULL)")
        finally:
            raw.close()
        self.assertEqual(sorted(os.listdir(self.messages_dir)), ["messages.db"])


if __name__ == "__main__":
    unittest.main()
