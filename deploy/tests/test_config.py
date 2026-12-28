"""Account ids and the strict account file parser (synthetic values only)."""

import os
import unittest
from pathlib import Path

import preflight
from tests.support import BASE_CONFIG, DeployTestCase, config_text

VALID = dict(BASE_CONFIG, UPLOAD_DIR="/srv/wa/account-a/uploads", TOKEN_FILE="/srv/wa/account-a/secrets/bridge_token")


def parse(**changes):
    values = dict(VALID)
    for key, value in changes.items():
        if value is None:
            values.pop(key, None)
        else:
            values[key] = value
    return preflight.parse_config_text(config_text(values), values.get("ACCOUNT_ID", "account-a"))


class AccountIdTests(unittest.TestCase):
    def test_valid(self):
        for value in ("a", "0", "account-a", "wa-account-1", "a" * 32, "a-b-c", "x1--y2"):
            with self.subTest(value=value):
                self.assertEqual(preflight.check_account_id(value), value)

    def test_invalid(self):
        for value in ("", "-a", "a-", "-", "A", "Account", "a_b", "a.b", "a b", "a/b", "../a", "..", ".",
                      "a" * 33, "a;b", "a$b", "a`b`", "$(id)", "a\nb", "ä", "a\x00"):
            with self.subTest(value=value), self.assertRaises(preflight.UsageError):
                preflight.check_account_id(value)


class ParserTests(unittest.TestCase):
    def test_valid_config_and_defaults(self):
        cfg = parse(SEND_MODE=None, CHAT_SYNC_MODE=None, LOG_FORMAT=None)
        self.assertEqual(cfg.project, "wa-account-a")
        self.assertEqual((cfg["SEND_MODE"], cfg["CHAT_SYNC_MODE"], cfg["MCP_TOOL_GROUPS"]), ("none", "none", ""))
        self.assertEqual((cfg["SECRET_MOUNT"], cfg["ALLOW_DEV_IMAGES"], cfg["LOG_LEVEL"]),
                         ("compose-secret", "false", "INFO"))

    def test_max_open_files(self):
        self.assertEqual(parse(MAX_OPEN_FILES=None)["MAX_OPEN_FILES"], "1024")
        for value in ("256", "1024", "65536"):
            self.assertEqual(parse(MAX_OPEN_FILES=value)["MAX_OPEN_FILES"], value)
        for value in ("0", "255", "65537", "01024", "-1", "+1024", "unlimited", "1e3", "1024.0", "１０２４"):
            with self.subTest(value=value), self.assertRaises(preflight.DeployError):
                parse(MAX_OPEN_FILES=value)

    def test_example_file_is_valid(self):
        text = (Path(preflight.HERE) / "account.conf.example").read_text()
        cfg = preflight.parse_config_text(text, "account-a")
        self.assertEqual((cfg["SEND_MODE"], cfg["CHAT_SYNC_MODE"], cfg["MCP_TOOL_GROUPS"]), ("none", "none", ""))
        self.assertEqual(cfg["BACKEND_SUBNET"].split("/")[1], "28")

    def test_required_keys(self):
        for key in ("ACCOUNT_ID", "RUNTIME", "BRIDGE_IMAGE", "MCP_IMAGE", "BACKEND_SUBNET", "BRIDGE_IP",
                    "EGRESS_SUBNET", "UPLOAD_DIR", "TOKEN_FILE"):
            with self.subTest(key=key), self.assertRaises(preflight.DeployError):
                parse(**{key: None})

    def test_account_id_must_match_file(self):
        with self.assertRaises(preflight.DeployError):
            preflight.parse_config_text(config_text(VALID), "account-b")

    def test_syntax_is_strict(self):
        base = config_text(VALID)
        for line in ("export SEND_MODE=none", "SEND_MODE = none", "SEND_MODE='none'", 'SEND_MODE="none"',
                     "UNKNOWN_KEY=1", "send_mode=none", "SEND_MODE", "SEND_MODE=none # comment",
                     "LOG_LEVEL=INFO\r"):
            with self.subTest(line=line), self.assertRaises(preflight.DeployError):
                preflight.parse_config_text(base + line + "\n", "account-a")
        with self.assertRaises(preflight.DeployError):
            preflight.parse_config_text(base + "RUNTIME=podman\n", "account-a")  # duplicate

    def test_embedded_shell_is_never_executed(self):
        marker = Path(f"/tmp/wa-deploy-marker-{os.getpid()}")
        self.addCleanup(lambda: marker.exists() and marker.unlink())
        for key, value in (("UPLOAD_DIR", f"$(touch {marker})"), ("UPLOAD_DIR", f"`touch {marker}`"),
                           ("SEND_ALLOWLIST", f"1;touch {marker}"), ("BRIDGE_IMAGE", "x|touch"),
                           ("UPLOAD_DIR", "/srv/${HOME}"), ("CHAT_ALLOWLIST", "a&&b"), ("LOG_LEVEL", "INFO>x")):
            with self.subTest(key=key, value=value), self.assertRaises(preflight.DeployError):
                parse(**{key: value})
        self.assertFalse(marker.exists())

    def test_runtime_endpoint(self):
        with self.assertRaises(preflight.DeployError):
            parse(DOCKER_ENDPOINT="unix:///run/user/1/podman/podman.sock")  # podman uses its own socket
        with self.assertRaises(preflight.DeployError):
            parse(RUNTIME="docker")  # docker needs an explicit endpoint
        for bad in ("tcp://10.0.0.1:2375", "unix://relative", "unix:///a/../b", "ssh://host"):
            with self.subTest(endpoint=bad), self.assertRaises(preflight.DeployError):
                parse(RUNTIME="docker", DOCKER_ENDPOINT=bad)
        self.assertEqual(parse(RUNTIME="docker", DOCKER_ENDPOINT="unix:///var/run/docker.sock").runtime, "docker")

    def test_images(self):
        for bad in ("localhost/whatsapp-bridge", "localhost/whatsapp-bridge:latest", "whatsapp-bridge:1",
                    "localhost/other:1", "LOCALHOST/whatsapp-bridge:1", "localhost/whatsapp-bridge:1 x",
                    "localhost/whatsapp-mcp-server:1"):
            with self.subTest(image=bad), self.assertRaises(preflight.DeployError):
                parse(BRIDGE_IMAGE=bad)
        ok = "registry.example.invalid:5000/team/whatsapp-bridge@sha256:" + "a" * 64
        self.assertEqual(parse(BRIDGE_IMAGE=ok)["BRIDGE_IMAGE"], ok)
        for bad in ("abc", "sha256:" + "A" * 64, "sha256:" + "a" * 63):
            with self.subTest(image_id=bad), self.assertRaises(preflight.DeployError):
                parse(BRIDGE_IMAGE_ID=bad)

    def test_policies(self):
        with self.assertRaisesRegex(preflight.DeployError, "loopback"):
            parse(SEND_MODE="all")
        with self.assertRaises(preflight.DeployError):
            parse(SEND_ALLOWLIST="10000000001")  # only with allowlist
        with self.assertRaises(preflight.DeployError):
            parse(CHAT_ALLOWLIST="10000000001@s.whatsapp.net")
        cfg = parse(SEND_MODE="allowlist", SEND_ALLOWLIST="10000000001,120000000000000001@g.us",
                    CHAT_SYNC_MODE="allowlist", CHAT_ALLOWLIST="100000000000001@lid")
        self.assertEqual(cfg["SEND_MODE"], "allowlist")
        for bad in ("read,read", "read,all", "*", "read, send", "Read"):
            with self.subTest(groups=bad), self.assertRaises(preflight.DeployError):
                parse(MCP_TOOL_GROUPS=bad)
        self.assertEqual(parse(MCP_TOOL_GROUPS="read,send,media,admin")["MCP_TOOL_GROUPS"], "read,send,media,admin")

    def test_error_messages_never_echo_values(self):
        secret = "10000000009"
        with self.assertRaises(preflight.DeployError) as ctx:
            parse(SEND_ALLOWLIST=secret)
        self.assertNotIn(secret, str(ctx.exception))
        with self.assertRaises(preflight.DeployError) as ctx:
            parse(SEND_ALLOWLIST=secret + " x")
        self.assertNotIn(secret, str(ctx.exception))

    def test_paths(self):
        for bad in ("relative/dir", "/srv/wa/../x", "/srv/wa/", "/srv//wa", "/srv/wa dir", "/srv/wa:ro",
                    "/srv/wa,x", "/srv/./wa", "/"):
            with self.subTest(path=bad), self.assertRaises(preflight.DeployError):
                parse(UPLOAD_DIR=bad)
        with self.assertRaises(preflight.DeployError):
            parse(UPLOAD_DIR="/srv/wa/account-a/secrets")  # the token's directory
        with self.assertRaises(preflight.DeployError):
            parse(UPLOAD_DIR="/srv/wa/account-a")  # contains the token


class AccountFileTests(DeployTestCase):
    def test_loads(self):
        self.assertEqual(self.ctx().cfg.account, "account-a")

    def test_insecure_files_are_refused(self):
        path = self.config_dir / "accounts" / "account-a.conf"
        for change, mode in (("chmod", 0o640), ("chmod", 0o604)):
            with self.subTest(mode=oct(mode)):
                path.chmod(mode)
                with self.assertRaises(preflight.DeployError):
                    self.ctx()
                path.chmod(0o600)
        link = self.config_dir / "accounts" / "account-b.conf"
        os.link(path, link)
        with self.assertRaisesRegex(preflight.DeployError, "hard link"):
            self.ctx()
        link.unlink()
        target = self.root / "elsewhere.conf"
        path.rename(target)
        path.symlink_to(target)
        with self.assertRaisesRegex(preflight.DeployError, "symlink"):
            self.ctx()

    def test_config_directory_must_be_private(self):
        self.config_dir.chmod(0o755)
        self.addCleanup(self.config_dir.chmod, 0o700)
        with self.assertRaises(preflight.DeployError):
            self.ctx()

    def test_other_invalid_account_denies(self):
        ctx = self.ctx()
        self.write_config(dict(self.values, ACCOUNT_ID="account-b", SEND_MODE="all"), account="account-b")
        with self.assertRaises(preflight.DeployError):
            preflight.load_other_accounts(self.host, ctx.paths, "account-a")


if __name__ == "__main__":
    unittest.main()
