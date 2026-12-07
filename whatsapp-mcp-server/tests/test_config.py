import os
import secrets
import tempfile
import unittest
from pathlib import Path

import config
from config import (
    ConfigError,
    ENV_BRIDGE_TOKEN,
    ENV_BRIDGE_URL,
    ENV_MESSAGES_DB,
    load_bridge_settings,
    resolve_messages_db_path,
)


def random_token() -> str:
    """A random token that exists only for this test run."""
    return secrets.token_hex(32)


def env_example_token() -> str:
    for line in (config.PROJECT_ROOT / ".env.example").read_text().splitlines():
        if line.startswith(ENV_BRIDGE_TOKEN + "="):
            return line.split("=", 1)[1]
    raise AssertionError(".env.example has no token placeholder")


class BridgeUrlTests(unittest.TestCase):
    def load(self, url):
        return load_bridge_settings({ENV_BRIDGE_URL: url, ENV_BRIDGE_TOKEN: random_token()})

    def test_default_bridge_url(self):
        settings = load_bridge_settings({ENV_BRIDGE_TOKEN: random_token()})
        self.assertEqual(settings.base_url, "http://127.0.0.1:8080")

    def test_valid_urls(self):
        cases = {
            "http://127.0.0.1:18080": "http://127.0.0.1:18080",
            "http://127.0.0.1:8080/": "http://127.0.0.1:8080",
            "http://localhost:8080": "http://localhost:8080",
            "http://[::1]:8080": "http://[::1]:8080",
            "http://127.0.0.2:8080": "http://127.0.0.2:8080",
            "https://bridge.internal:8443": "https://bridge.internal:8443",
        }
        for raw, expected in cases.items():
            with self.subTest(url=raw):
                self.assertEqual(self.load(raw).base_url, expected)

    def test_invalid_urls(self):
        for url in [
            "ftp://127.0.0.1:8080",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "127.0.0.1:8080",
            "http://",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:0",
            "http://127.0.0.1:8080/api",
        ]:
            with self.subTest(url=url):
                with self.assertRaises(ConfigError):
                    self.load(url)

    def test_url_with_credentials(self):
        for url in [
            "http://user:secret@127.0.0.1:8080",
            "http://user@127.0.0.1:8080",
            "https://user:secret@bridge.internal",
            "http://:secret@127.0.0.1:8080",
        ]:
            with self.subTest(url=url):
                with self.assertRaises(ConfigError) as ctx:
                    self.load(url)
                self.assertNotIn("secret", str(ctx.exception))

    def test_url_with_query_or_fragment(self):
        token = random_token()
        for url in [
            f"http://127.0.0.1:8080?token={token}",
            f"http://127.0.0.1:8080/?access_token={token}",
            "http://127.0.0.1:8080?",
            f"http://127.0.0.1:8080#{token}",
        ]:
            with self.subTest(url=url):
                with self.assertRaises(ConfigError) as ctx:
                    self.load(url)
                self.assertNotIn(token, str(ctx.exception))

    def test_unencrypted_external_url(self):
        for url in [
            "http://192.168.1.10:8080",
            "http://10.0.0.5:8080",
            "http://0.0.0.0:8080",
            "http://bridge:8080",
            "http://whatsapp-mcp.klf.ch",
            "http://127.0.0.1.nip.io:8080",
        ]:
            with self.subTest(url=url):
                with self.assertRaises(ConfigError) as ctx:
                    self.load(url)
                self.assertIn("loopback", str(ctx.exception))


class TokenTests(unittest.TestCase):
    def test_missing_token(self):
        with self.assertRaises(ConfigError) as ctx:
            load_bridge_settings({})
        self.assertIn(ENV_BRIDGE_TOKEN, str(ctx.exception))

    def test_empty_token(self):
        for token in ["", " ", " " * 40]:
            with self.subTest(token=repr(token)):
                with self.assertRaises(ConfigError):
                    load_bridge_settings({ENV_BRIDGE_TOKEN: token})

    def test_too_short_token(self):
        token = random_token()[:31]
        with self.assertRaises(ConfigError) as ctx:
            load_bridge_settings({ENV_BRIDGE_TOKEN: token})
        self.assertNotIn(token, str(ctx.exception))
        self.assertEqual(len(load_bridge_settings({ENV_BRIDGE_TOKEN: random_token()[:32]}).token), 32)

    def test_insecure_tokens(self):
        for token in [
            "a" * 64,
            "ab" * 32,
            env_example_token(),
            "replace-me-with-a-real-random-token-value",
            "this-is-an-example-token-0123456789abcdef",
        ]:
            with self.subTest(token=token):
                with self.assertRaises(ConfigError) as ctx:
                    load_bridge_settings({ENV_BRIDGE_TOKEN: token})
                self.assertNotIn(token, str(ctx.exception))

    def test_invalid_token_characters(self):
        base = random_token()
        for token in [base + " x", base + "\n", "\t" + base, base + "\r\nX-Injected: 1", base + "ä"]:
            with self.subTest(token=repr(token)):
                with self.assertRaises(ConfigError) as ctx:
                    load_bridge_settings({ENV_BRIDGE_TOKEN: token})
                self.assertNotIn(base, str(ctx.exception))

    def test_settings_repr_hides_token(self):
        token = random_token()
        settings = load_bridge_settings({ENV_BRIDGE_TOKEN: token})
        self.assertEqual(settings.token, token)
        self.assertNotIn(token, repr(settings))
        self.assertNotIn(token, str(settings))


class MessagesDbPathTests(unittest.TestCase):
    def test_default_path_is_absolute_and_cwd_independent(self):
        expected = config.PROJECT_ROOT / "whatsapp-bridge" / "store" / "messages.db"
        old_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                path = resolve_messages_db_path({})
            finally:
                os.chdir(old_cwd)
        self.assertTrue(Path(path).is_absolute())
        self.assertEqual(Path(path), expected)

    def test_configurable_absolute_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = str(Path(tmp).resolve() / "custom.db")
            self.assertEqual(resolve_messages_db_path({ENV_MESSAGES_DB: target}), target)

    def test_relative_path_resolved_against_project_root(self):
        path = resolve_messages_db_path({ENV_MESSAGES_DB: "data/messages.db"})
        self.assertEqual(Path(path), (config.PROJECT_ROOT / "data" / "messages.db").resolve())

    def test_home_expansion(self):
        path = resolve_messages_db_path({ENV_MESSAGES_DB: "~/wa/messages.db"})
        self.assertEqual(Path(path), (Path.home() / "wa" / "messages.db").resolve())


if __name__ == "__main__":
    unittest.main()
