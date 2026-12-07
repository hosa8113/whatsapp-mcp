import json
import unittest

import config
from config import ConfigError, load_sync_policy, parse_chat_jid

VECTORS = json.loads((config.PROJECT_ROOT / "testdata" / "sync_policy_vectors.json").read_text())


def dynamic_lookup(entries, error):
    def lookup(jid):
        if error:
            raise RuntimeError("simulated database error")
        return jid in entries
    return lookup


class SharedVectorTests(unittest.TestCase):
    """Same vectors as whatsapp-bridge/sync_policy_test.go."""

    def test_vectors_present(self):
        for key in ("valid_jids", "invalid_jids", "configs", "decisions"):
            self.assertTrue(VECTORS[key], key)

    def test_valid_jids(self):
        for jid in VECTORS["valid_jids"]:
            with self.subTest(jid=jid):
                self.assertEqual(parse_chat_jid(jid), jid)

    def test_invalid_jids(self):
        for jid in VECTORS["invalid_jids"]:
            with self.subTest(jid=repr(jid)):
                with self.assertRaises(ConfigError):
                    parse_chat_jid(jid)

    def test_configs(self):
        for case in VECTORS["configs"]:
            with self.subTest(case=case["name"]):
                if case["error"]:
                    with self.assertRaises(ConfigError) as ctx:
                        load_sync_policy(case["env"])
                    for value in case["env"].values():
                        if "@" in value:
                            self.assertNotIn(value, str(ctx.exception))
                    continue
                policy = load_sync_policy(case["env"])
                self.assertEqual(policy.mode, case["mode"])
                self.assertEqual(policy.static, frozenset(case["static"]))
                self.assertEqual(policy.allow_monitor_write, case["write"])

    def test_decisions(self):
        for case in VECTORS["decisions"]:
            with self.subTest(case=case["name"]):
                policy = load_sync_policy(case["env"])
                error = case.get("dynamic_error", False)
                self.assertEqual(policy.allows(case["jid"], dynamic_lookup(case["dynamic"], error)), case["allowed"])
                # The set used by the SQLite read views must agree with allows().
                allowed = policy.allowed_set(None if error else case["dynamic"])
                in_set = allowed is None or case["jid"] in allowed
                self.assertEqual(in_set, case["allowed"])


class PolicyDefaultsTests(unittest.TestCase):
    def test_default_is_none(self):
        policy = load_sync_policy({})
        self.assertEqual(policy.mode, "none")
        self.assertEqual(policy.allowed_set([]), frozenset())
        self.assertFalse(policy.allow_monitor_write)


if __name__ == "__main__":
    unittest.main()
