"""The resolved Compose configuration of two synthetic accounts (compose config only).

Needs a Compose client (WA_DEPLOY_COMPOSE_BIN or the default path); only
"config" is run: no engine connection, no container, network or volume.
"""

import json
import os
import subprocess
import unittest
from pathlib import Path

import preflight
from tests.support import DeployTestCase

BIN = os.environ.get("WA_DEPLOY_COMPOSE_BIN") or os.path.expanduser(preflight.DEFAULT_COMPOSE_BIN)
HAVE_COMPOSE = os.path.isfile(BIN) and os.access(BIN, os.X_OK)

ACCOUNT_B = {"ACCOUNT_ID": "account-b", "BACKEND_SUBNET": "172.31.252.0/28", "BRIDGE_IP": "172.31.252.2",
             "EGRESS_SUBNET": "172.31.253.0/28", "SEND_MODE": "allowlist", "SEND_ALLOWLIST": "10000000001",
             "MCP_TOOL_GROUPS": "read,send"}
HARDENING = {"user": "10001:10001", "read_only": True, "cap_drop": ["ALL"],
             "security_opt": ["no-new-privileges:true"], "init": True, "pull_policy": "never",
             # exactly these sysctls, nothing else
             "sysctls": {"net.ipv6.conf.all.disable_ipv6": "1", "net.ipv6.conf.default.disable_ipv6": "1"}}
FORBIDDEN_KEYS = ("ports", "build", "container_name", "network_mode", "pid", "ipc", "cap_add", "devices",
                  "userns_mode", "cgroup_parent", "extra_hosts", "volumes_from", "expose", "shm_size")
TMPFS_RUN = ["/run:rw,nodev,nosuid,noexec,size=1m,mode=0755", "/var/tmp:rw,nodev,nosuid,noexec,size=1m,mode=0755"]


@unittest.skipUnless(HAVE_COMPOSE, "no Compose client")
class ResolvedComposeTests(DeployTestCase):
    def setUp(self):
        super().setUp()
        self.environ["WA_DEPLOY_COMPOSE_BIN"] = BIN
        b_data = self.root / "data" / "account-b"
        (b_data / "secrets").mkdir(parents=True, mode=0o700)
        self.values_b = dict(self.values, UPLOAD_DIR=str(b_data / "uploads"),
                             TOKEN_FILE=str(b_data / "secrets" / "bridge_token"), **ACCOUNT_B)
        self.write_config(self.values_b, account="account-b")

    def resolve(self, account="account-a", profiles=True):
        paths = self.paths()
        ctx = preflight.Context(self.host, paths, preflight.load_account(self.host, paths, account))
        env = preflight.compose_environment(ctx, "unix:///nonexistent/podman.sock")
        argv = preflight.compose_base(BIN, ctx.cfg)
        argv += (["--profile", "mcp", "--profile", "pairing"] if profiles else []) + ["config", "--format", "json"]
        r = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stderr[-500:])
        return json.loads(r.stdout), ctx.cfg

    def test_services_and_hardening(self):
        doc, cfg = self.resolve()
        self.assertEqual(doc["name"], "wa-account-a")
        self.assertEqual(set(doc["services"]), {"bridge", "mcp", "bridge-pair"})
        for name, svc in doc["services"].items():
            with self.subTest(service=name):
                for key, value in HARDENING.items():
                    self.assertEqual(svc.get(key), value, key)
                for key in FORBIDDEN_KEYS:
                    self.assertNotIn(key, svc)
                self.assertFalse(svc.get("privileged"))
                self.assertEqual(svc["image"], cfg["MCP_IMAGE" if name == "mcp" else "BRIDGE_IMAGE"])
                tmpfs = svc["tmpfs"]
                self.assertEqual(len(tmpfs), 3)
                self.assertTrue(tmpfs[0].startswith("/tmp:"))
                self.assertEqual(tmpfs[1:], TMPFS_RUN)  # replaces Podman's writable /run and /var/tmp
                for entry in tmpfs:
                    opts = entry.split(":", 1)[1].split(",")
                    for opt in ("nodev", "nosuid", "noexec"):
                        self.assertIn(opt, opts, entry)
                    self.assertTrue(any(o.startswith("size=") for o in opts), entry)
                self.assertEqual(svc.get("dns"), ["127.0.0.1"] if name == "mcp" else None)
                for secret in svc.get("secrets", []):  # ignored by Compose for file secrets: never pretend
                    self.assertEqual(set(secret), {"source", "target"})
                for vol in svc.get("volumes", []):
                    self.assertNotIn(".sock", vol["source"])
                    self.assertNotIn(vol["source"], ("/", str(self.home), str(preflight.REPO)))
                self.assertEqual(svc["ulimits"]["nofile"], {"soft": 1024, "hard": 1024})

    def test_bridge(self):
        doc, cfg = self.resolve()
        svc = doc["services"]["bridge"]
        self.assertEqual(set(svc["networks"]), {"backend", "egress"})
        self.assertEqual(svc["networks"]["backend"], {"ipv4_address": cfg["BRIDGE_IP"]})
        self.assertFalse(svc["networks"]["egress"])
        env = svc["environment"]
        self.assertEqual((env["WHATSAPP_BRIDGE_HOST"], env["WHATSAPP_BRIDGE_PORT"]), (cfg["BRIDGE_IP"], "8080"))
        self.assertNotEqual(env["WHATSAPP_BRIDGE_HOST"], "0.0.0.0")
        self.assertEqual((env["WHATSAPP_SEND_MODE"], env["WHATSAPP_CHAT_SYNC_MODE"]), ("none", "none"))
        self.assertEqual(env["WHATSAPP_BRIDGE_TOKEN_FILE"], "/run/secrets/bridge_token")
        vols = {v["target"]: v for v in svc["volumes"]}
        self.assertEqual(set(vols), {"/data/session", "/data/messages", "/data/media/downloads", "/data/media/uploads"})
        self.assertFalse(any(v.get("read_only") for v in vols.values()))
        self.assertEqual(vols["/data/media/uploads"]["source"], cfg["UPLOAD_DIR"])
        self.assertFalse(vols["/data/media/uploads"]["bind"]["create_host_path"])
        self.assertEqual(svc["healthcheck"], {"test": ["CMD", "/usr/local/bin/whatsapp-client", "healthcheck"],
                                              "interval": "30s", "timeout": "5s", "retries": 3, "start_period": "1m30s"})
        self.assertEqual((svc["stop_grace_period"], svc["restart"]), ("30s", "unless-stopped"))
        self.assertEqual((svc["cpus"], int(svc["mem_limit"]), svc["pids_limit"]), (1, 384 * 2**20, 128))
        self.assertEqual(svc["secrets"], [{"source": "bridge_token", "target": "bridge_token"}])
        self.assertEqual(svc["logging"]["driver"], "json-file")

    def test_mcp(self):
        doc, cfg = self.resolve()
        svc = doc["services"]["mcp"]
        self.assertEqual(list(svc["networks"]), ["backend"])
        self.assertFalse(svc["networks"]["backend"])  # no fixed MCP address
        self.assertEqual(svc["profiles"], ["mcp"])
        self.assertEqual((svc["stdin_open"], svc.get("tty", False), svc["restart"]), (True, False, "no"))
        self.assertEqual(svc["stop_grace_period"], "15s")
        self.assertNotIn("depends_on", svc)  # readiness is checked by compose.sh; never starts the bridge
        vols = {v["target"]: v for v in svc["volumes"]}
        self.assertEqual(set(vols), {"/data/messages", "/data/media/uploads"})  # no session, no downloads
        self.assertTrue(vols["/data/messages"]["read_only"])
        self.assertFalse(vols["/data/media/uploads"].get("read_only", False))
        env = svc["environment"]
        self.assertEqual(env["WHATSAPP_BRIDGE_URL"], f"http://{cfg['BRIDGE_IP']}:8080")
        self.assertEqual(env["WHATSAPP_BRIDGE_INTERNAL_HTTP"], f"{cfg['BRIDGE_IP']}:8080")
        self.assertEqual(env["WHATSAPP_MCP_TOOL_GROUPS"], "")
        self.assertNotIn("WHATSAPP_SEND_MODE", env)
        self.assertEqual((int(svc["mem_limit"]), svc["pids_limit"]), (512 * 2**20, 64))

    def test_pairing_profile(self):
        doc, cfg = self.resolve()
        svc = doc["services"]["bridge-pair"]
        self.assertEqual(svc["profiles"], ["pairing"])
        self.assertEqual(list(svc["networks"]), ["egress"])
        self.assertEqual((svc["tty"], svc["stdin_open"], svc["restart"]), (True, True, "no"))
        self.assertEqual(svc["logging"], {"driver": "none"})
        env = svc["environment"]
        self.assertEqual((env["WHATSAPP_SEND_MODE"], env["WHATSAPP_CHAT_SYNC_MODE"], env["WHATSAPP_BRIDGE_HOST"]),
                         ("none", "none", "127.0.0.1"))
        self.assertNotIn("WHATSAPP_MCP_TOOL_GROUPS", env)
        self.assertEqual(sorted(v["target"] for v in svc["volumes"]),
                         sorted(v["target"] for v in doc["services"]["bridge"]["volumes"]))

    def test_max_open_files_in_every_service(self):
        doc, cfg = self.resolve()
        self.assertEqual(cfg["MAX_OPEN_FILES"], "1024")
        for name in ("bridge", "mcp", "bridge-pair"):
            with self.subTest(service=name):
                self.assertEqual(doc["services"][name]["environment"]["WHATSAPP_MAX_OPEN_FILES"], "1024")
                if name != "bridge-pair":
                    self.assertEqual(doc["services"][name]["ulimits"]["nofile"], {"soft": 1024, "hard": 1024})

    def test_pairing_never_sends_or_stores_even_if_the_account_does(self):
        doc, cfg = self.resolve("account-b")
        self.assertEqual(cfg["SEND_MODE"], "allowlist")
        env = doc["services"]["bridge-pair"]["environment"]
        self.assertEqual((env["WHATSAPP_SEND_MODE"], env["WHATSAPP_CHAT_SYNC_MODE"]), ("none", "none"))
        self.assertNotIn("WHATSAPP_SEND_ALLOWLIST", env)

    def test_default_profile_starts_only_the_bridge(self):
        doc, _ = self.resolve(profiles=False)
        self.assertEqual(set(doc["services"]), {"bridge"})

    def test_networks_volumes_secrets(self):
        doc, cfg = self.resolve()
        backend, egress = doc["networks"]["backend"], doc["networks"]["egress"]
        # created and verified by init-account/preflight only (internal, no DNS); never by Compose
        self.assertEqual((backend["name"], backend["external"]), ("wa-account-a-backend", True))
        self.assertEqual({k: v for k, v in backend.items() if v not in ({}, None)},
                         {"name": "wa-account-a-backend", "external": True})
        self.assertEqual((egress["name"], egress.get("internal", False)), ("wa-account-a-egress", False))
        self.assertEqual(egress["ipam"]["config"], [{"subnet": cfg["EGRESS_SUBNET"]}])
        for kind in preflight.VOLUME_KINDS:
            self.assertEqual(doc["volumes"][kind], {"name": f"wa-account-a-{kind}", "external": True})
        self.assertEqual(doc["secrets"]["bridge_token"]["file"], cfg["TOKEN_FILE"])

    def test_two_accounts_are_separate(self):
        a, _ = self.resolve("account-a")
        b, cfg_b = self.resolve("account-b")
        self.assertNotEqual(a["name"], b["name"])
        names = lambda doc, key: {v["name"] for v in doc[key].values()}  # noqa: E731
        self.assertFalse(names(a, "networks") & names(b, "networks"))
        self.assertFalse(names(a, "volumes") & names(b, "volumes"))
        self.assertNotEqual(a["secrets"]["bridge_token"]["file"], b["secrets"]["bridge_token"]["file"])
        upload = lambda doc: {v["source"] for s in doc["services"].values() for v in s["volumes"] if v["type"] == "bind"}  # noqa: E731
        self.assertFalse(upload(a) & upload(b))
        self.assertNotEqual(a["networks"]["egress"]["ipam"], b["networks"]["egress"]["ipam"])
        self.assertEqual(b["services"]["bridge"]["environment"]["WHATSAPP_SEND_MODE"], "allowlist")
        for doc in (a, b):
            self.assertFalse(doc["services"]["mcp"]["networks"]["backend"])

    def test_secret_bind_variant(self):
        self.values["SECRET_MOUNT"] = "bind"
        self.write_config()
        doc, cfg = self.resolve()
        self.assertNotIn("secrets", doc)
        for name, svc in doc["services"].items():
            with self.subTest(service=name):
                self.assertNotIn("secrets", svc)
                token = [v for v in svc["volumes"] if v["target"] == "/run/secrets/bridge_token"]
                self.assertEqual(len(token), 1)
                self.assertEqual((token[0]["type"], token[0]["source"], token[0]["read_only"]),
                                 ("bind", cfg["TOKEN_FILE"], True))
                self.assertFalse(token[0]["bind"]["create_host_path"])
        self.assertNotIn("/data/session", [v["target"] for v in doc["services"]["mcp"]["volumes"]])

    def test_no_env_file_and_no_override_file_is_read(self):
        # A planted .env or override next to compose.yaml must not change anything.
        for name in (".env", "compose.override.yaml", "docker-compose.override.yml"):
            self.assertFalse((preflight.HERE / name).exists(), name)
        doc, _ = self.resolve()
        self.assertEqual(doc["services"]["bridge"]["environment"]["WHATSAPP_SEND_MODE"], "none")


class ComposeFileTextTests(unittest.TestCase):
    def test_no_literal_secrets_or_build_in_compose_files(self):
        for path in (preflight.COMPOSE_FILE, preflight.SECRET_BIND_FILE):
            text = "\n".join(line for line in Path(path).read_text().splitlines() if not line.lstrip().startswith("#"))
            for bad in ("build:", "latest", "privileged: true", "network_mode", "ports:", "container_name",
                        "docker.sock", "podman.sock", "WHATSAPP_BRIDGE_TOKEN:", "0.0.0.0"):
                self.assertNotIn(bad, text, f"{bad} in {path.name}")


if __name__ == "__main__":
    unittest.main()
