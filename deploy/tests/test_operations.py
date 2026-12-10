"""Wrapper operations and account initialisation against the synthetic host."""

import contextlib
import io
import json
import os
import unittest

import preflight
from tests.support import MAPPED_GID, MAPPED_UID, REVISION, DeployTestCase, image

PROJECT_FILTER = "label=com.docker.compose.project=wa-account-a"
SESSION_FILTER = "volume=wa-account-a-session"
REASONS = {"older": "older than the minimum", "unverifiable": "cannot be verified", "dev": "development image",
           "policy": "policy-version", "pinned": "pinned image ID", "arch": "linux/amd64", "missing": "not present"}


def container(service, state="running", cid="c1", project="wa-account-a"):
    return {"Id": cid, "State": state, "Labels": {"com.docker.compose.project": project,
                                                   "com.docker.compose.service": service}}


class OperationTestCase(DeployTestCase):
    def run_op(self, operation):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = preflight.run_compose(self.ctx(), operation)
        return rc, out.getvalue(), err.getvalue()

    def exec_args(self):
        self.assertEqual(len(self.host.execs), 1)
        argv, env, fds = self.host.execs[0]
        return argv, env, fds

    def assert_tail(self, argv, expected):
        """Exactly the base arguments, then exactly the operation's fixed arguments."""
        self.assertEqual(argv[-len(expected):], expected)
        self.assertEqual(argv[-len(expected) - 2:-len(expected)], ["--env-file", os.devnull])

    def assert_not_started(self):
        self.assertEqual(self.host.execs, [])
        self.assertEqual(self.destructive_calls(), [])


class ComposeInvocationTests(OperationTestCase):
    def test_config_is_redacted_and_uses_a_clean_environment(self):
        self.host.environ.update({"COMPOSE_FILE": "/evil.yaml", "COMPOSE_PROFILES": "pairing", "DOCKER_CONTEXT": "x",
                                  "WHATSAPP_SEND_MODE": "all", "WA_SEND_MODE": "all", "DOCKER_HOST": "tcp://x:1"})
        rc, out, _ = self.run_op("config")
        self.assertEqual(rc, 0)
        env = json.loads(out)["services"]["bridge"]["environment"]
        self.assertEqual(env["WHATSAPP_SEND_ALLOWLIST"], "<redacted>")
        self.assertEqual(env["WHATSAPP_CHAT_ALLOWLIST"], "<redacted>")
        argv, env = self.host.calls[-1], self.host.envs[-1]
        self.assertEqual(argv[1:9], ["--project-name", "wa-account-a", "--project-directory", str(preflight.HERE),
                                     "--file", str(preflight.COMPOSE_FILE), "--env-file", os.devnull])
        allowed = {"PATH", "HOME", "LANG", "DOCKER_HOST", "DOCKER_CONFIG"}
        self.assertEqual({k for k in env if not k.startswith("WA_")}, allowed)
        self.assertEqual(env["WA_SEND_MODE"], "none")
        self.assertTrue(env["DOCKER_HOST"].endswith("/podman/podman.sock"))
        self.assertTrue(env["DOCKER_HOST"].startswith("unix://" + self.environ["XDG_RUNTIME_DIR"]))
        self.assertEqual(os.listdir(env["DOCKER_CONFIG"]), [])
        self.assertEqual(os.stat(env["DOCKER_CONFIG"]).st_mode & 0o777, 0o700)

    def test_secret_bind_variant_adds_the_override_file(self):
        self.values["SECRET_MOUNT"] = "bind"
        self.write_config()
        self.run_op("config")
        argv = self.host.calls[-1]
        self.assertEqual(argv[argv.index(str(preflight.COMPOSE_FILE)) + 1: argv.index("--env-file")],
                         ["--file", str(preflight.SECRET_BIND_FILE)])

    def test_docker_runtime_uses_the_configured_endpoint_only(self):
        self.values.update(RUNTIME="docker", DOCKER_ENDPOINT="unix:///var/run/docker.sock")
        self.write_config()
        self.host.environ["DOCKER_HOST"] = "unix:///run/user/1/other.sock"
        self.run_op("config")
        self.assertEqual(self.host.envs[-1]["DOCKER_HOST"], "unix:///var/run/docker.sock")

    def test_old_or_missing_compose_client(self):
        self.host._compose = lambda argv: (0, "2.20.0\n") if argv[1] == "version" else (0, "{}")
        with self.assertRaisesRegex(preflight.DeployError, "older"):
            self.run_op("config")
        os.chmod(self.compose_bin, 0o722)
        with self.assertRaisesRegex(preflight.DeployError, "writable"):
            self.run_op("config")
        self.host.environ["WA_DEPLOY_COMPOSE_BIN"] = str(self.root / "missing")
        with self.assertRaisesRegex(preflight.DeployError, "not found"):
            self.run_op("config")

    def test_forbidden_operations(self):
        for op in ("down", "rm", "exec", "build", "pull", "push", "run", "up", "logs", "config --volumes", ""):
            with self.subTest(op=op):
                with self.assertRaises(preflight.UsageError):
                    preflight.run_compose(self.ctx(), op)
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(preflight.main(["compose", "account-a", op], self.host), 2)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(preflight.main(["compose", "account-a", "status", "--volumes"], self.host), 2)
            self.assertEqual(preflight.main(["compose", "../x", "status"], self.host), 2)
            self.assertEqual(preflight.main(["prune"], self.host), 2)
        self.assert_not_started()

    def test_engine_operations_need_an_active_socket(self):
        for op in ("status", "start-bridge", "stop-bridge", "run-mcp", "pair"):
            with self.subTest(op=op), self.assertRaisesRegex(preflight.DeployError, "systemctl --user start"):
                self.run_op(op)
        self.assertFalse(any("systemctl" in c[0] for c in self.host.calls))


class LifecycleOperationTests(OperationTestCase):
    def setUp(self):
        super().setUp()
        self.provision()
        self.fake_socket()

    def test_validate(self):
        rc, out, err = self.run_op("validate")
        self.assertEqual(rc, 0, err)
        self.assertIn("passed", err)
        self.assert_not_started()
        self.assertFalse([c for c in self.host.calls if c[1:3] == ["volume", "create"]])

    def test_start_bridge(self):
        self.run_op("start-bridge")
        argv, env, fds = self.exec_args()
        self.assert_tail(argv, ["up", "--detach", "--no-build", "--pull", "never", "--no-deps", "bridge"])
        self.assertEqual(len(fds), 1)  # the account lock stays held by Compose
        self.assertEqual(self.destructive_calls(), [])

    def test_start_bridge_refused_while_session_in_use(self):
        self.host.containers[SESSION_FILTER] = [container("bridge-pair")]
        with self.assertRaisesRegex(preflight.DeployError, "in use"):
            self.run_op("start-bridge")
        self.host.containers[SESSION_FILTER] = [container("bridge", project="foreign")]
        with self.assertRaisesRegex(preflight.DeployError, "in use"):
            self.run_op("start-bridge")
        self.assert_not_started()

    def test_start_bridge_refused_on_problems(self):
        for breakage in ("images", "volume", "token", "network"):
            with self.subTest(breakage=breakage):
                self.setUp_breakage(breakage)
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(preflight.DeployError):
                    preflight.run_compose(self.ctx(), "start-bridge")
                self.assert_not_started()

    def setUp_breakage(self, breakage):
        self.provision_reset()
        if breakage == "images":
            self.host.images.pop(self.values["MCP_IMAGE"])
        elif breakage == "volume":
            self.host.owner.pop(self.host.volumes["wa-account-a-messages"]["Mountpoint"])
        elif breakage == "token":
            self.host.owner[str(self.token)] = (MAPPED_UID, MAPPED_GID, 0o440)
        else:
            self.host.routes.append({"dst": "172.31.250.0/24", "dev": "tun0"})

    def provision_reset(self):
        self.host.images = {self.values["BRIDGE_IMAGE"]: image("whatsapp-bridge"),
                            self.values["MCP_IMAGE"]: image("whatsapp-mcp-server")}
        for vol in self.host.volumes.values():
            self.host.owner[vol["Mountpoint"]] = (MAPPED_UID, MAPPED_GID, 0o700)
        self.host.owner[str(self.token)] = (MAPPED_UID, MAPPED_GID, 0o400)
        self.host.routes = [{"dst": "default", "dev": "eth0"}]

    def test_lock_serialises_lifecycle_operations(self):
        held = preflight.AccountLock(self.ctx())
        self.addCleanup(os.close, held.fd)
        for op in ("start-bridge", "stop-bridge", "pair"):
            with self.subTest(op=op), self.assertRaisesRegex(preflight.DeployError, "another lifecycle"):
                self.run_op(op)
        self.assert_not_started()

    def test_stop_bridge(self):
        self.run_op("stop-bridge")
        argv, _, _ = self.exec_args()
        self.assert_tail(argv, ["stop", "bridge"])

    def test_pair(self):
        self.host.containers[SESSION_FILTER] = [container("bridge", state="exited")]
        self.run_op("pair")
        argv, env, fds = self.exec_args()
        self.assert_tail(argv, ["--profile", "pairing", "run", "--rm", "--no-deps", "--pull", "never", "bridge-pair"])
        self.assertEqual(len(fds), 1)  # lock held during the whole pairing session

    def test_pair_refused(self):
        for state in ("running", "restarting", "created", "paused"):
            with self.subTest(state=state):
                self.host.containers[SESSION_FILTER] = [container("bridge", state=state)]
                with self.assertRaisesRegex(preflight.DeployError, "in use"):
                    self.run_op("pair")
        self.host.containers[SESSION_FILTER] = []
        self.host.tty = False
        with self.assertRaisesRegex(preflight.DeployError, "terminal"):
            self.run_op("pair")
        self.assert_not_started()

    def test_run_mcp_requires_a_healthy_bridge(self):
        cases = [([], None), ([container("bridge", state="exited")], None),
                 ([container("bridge")], "starting"), ([container("bridge")], "unhealthy")]
        for containers, health in cases:
            with self.subTest(containers=containers, health=health):
                self.host.containers[PROJECT_FILTER] = containers
                self.host.health = {"c1": health} if health else {}
                with self.assertRaisesRegex(preflight.DeployError, "healthy"):
                    self.run_op("run-mcp")
        self.assert_not_started()

    def test_run_mcp(self):
        self.host.containers[PROJECT_FILTER] = [container("bridge")]
        self.host.health = {"c1": "healthy"}
        rc, out, _ = self.run_op("run-mcp")
        self.assertEqual(out, "")  # stdout is the MCP channel
        argv, env, fds = self.exec_args()
        self.assert_tail(argv, ["--profile", "mcp", "run", "--rm", "--no-deps", "--no-TTY", "--pull", "never", "mcp"])
        self.assertEqual(fds, [])
        self.assertNotIn("--service-ports", argv)

    def test_status(self):
        self.host.containers[PROJECT_FILTER] = [container("bridge"), container("mcp", cid="c2")]
        self.host.health = {"c1": "healthy"}
        _, out, _ = self.run_op("status")
        self.assertEqual(out.splitlines(), ["bridge\trunning\thealthy", "mcp\trunning\t-"])
        self.assert_not_started()


class ImageTests(DeployTestCase):
    def setUp(self):
        super().setUp()
        self.provision()

    def problems(self):
        return preflight.image_problems(self.host, self.ctx().cfg)

    def set_image(self, key, **labels):
        title = preflight.IMAGE_TITLES[key]
        self.host.images[self.values[key]] = image(title, **labels)

    def test_matching_release_images(self):
        self.assertEqual(self.problems(), [])
        git = [c for c in self.host.calls if c[0].endswith("git")]
        self.assertEqual(git[0][-4:], ["merge-base", "--is-ancestor", preflight.MIN_REVISION, REVISION])

    def test_refusals(self):
        cases = {
            "missing": lambda: self.host.images.pop(self.values["MCP_IMAGE"]),
            "dev": lambda: [self.set_image(k, **{"ch.klf.whatsapp-mcp.build-kind": "dev"}) for k in preflight.IMAGE_TITLES],
            "revision": lambda: self.set_image("MCP_IMAGE", **{"org.opencontainers.image.revision": "2" * 40}),
            "context": lambda: self.set_image("MCP_IMAGE", **{"ch.klf.whatsapp-mcp.context-sha256": "d" * 64}),
            "policy": lambda: self.set_image("BRIDGE_IMAGE", **{"ch.klf.whatsapp-mcp.policy-version": None}),
            "policy3": lambda: self.set_image("BRIDGE_IMAGE", **{"ch.klf.whatsapp-mcp.policy-version": "3"}),
            "title": lambda: self.set_image("BRIDGE_IMAGE", **{"org.opencontainers.image.title": "other"}),
            "unlabelled": lambda: self.set_image("BRIDGE_IMAGE", **{"ch.klf.whatsapp-mcp.build-kind": None}),
            "arch": lambda: self.host.images[self.values["BRIDGE_IMAGE"]].update(Architecture="arm64"),
            "older": lambda: setattr(self.host, "git_rc", 1),
            "unverifiable": lambda: setattr(self.host, "git_rc", 128),
            "pinned": lambda: (self.values.update(BRIDGE_IMAGE_ID="sha256:" + "e" * 64), self.write_config()),
        }
        for why, breakage in cases.items():
            with self.subTest(case=why):
                self.provision_images()
                breakage()
                problems = self.problems()
                self.assertTrue(problems, why)
                if why in REASONS:
                    self.assertTrue(any(REASONS[why] in p for p in problems), problems)
                self.values.pop("BRIDGE_IMAGE_ID", None)
                self.write_config()
                self.host.git_rc = 0

    def provision_images(self):
        self.host.images = {self.values["BRIDGE_IMAGE"]: image("whatsapp-bridge"),
                            self.values["MCP_IMAGE"]: image("whatsapp-mcp-server")}

    def test_dev_images_only_when_allowed(self):
        for key in preflight.IMAGE_TITLES:
            self.set_image(key, **{"ch.klf.whatsapp-mcp.build-kind": "dev",
                                   "org.opencontainers.image.revision": REVISION + "-dirty"})
        self.assertTrue(self.problems())
        self.values["ALLOW_DEV_IMAGES"] = "true"
        self.write_config()
        self.assertEqual(self.problems(), [])

    def test_pinned_ids(self):
        bridge_id = "sha256:" + self.host.images[self.values["BRIDGE_IMAGE"]]["Id"]
        self.values["BRIDGE_IMAGE_ID"] = bridge_id
        self.write_config()
        self.assertEqual(self.problems(), [])


class InitTests(DeployTestCase):
    def init(self, plan=False):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = preflight.run_init(self.ctx(), plan)
            except preflight.DeployError as exc:
                rc = exc
        return rc, out.getvalue(), err.getvalue()

    def changes(self):
        return [c for c in self.host.calls if c[1:3] == ["volume", "create"] or c[1:3] == ["unshare", "/usr/bin/python3"]]

    def test_plan_changes_nothing(self):
        rc, out, _ = self.init(plan=True)
        self.assertEqual(rc, 0)
        self.assertIn("no changes made", out)
        self.assertEqual(self.changes(), [])
        self.assertFalse((self.data / "uploads").exists())
        self.assertEqual(self.host.lstat(str(self.token)).st_uid, os.getuid())

    def test_init_creates_missing_resources_and_is_idempotent(self):
        rc, out, err = self.init()
        self.assertEqual(rc, 0, err)
        self.assertIn("initialised and verified", out)
        for kind in preflight.VOLUME_KINDS:
            vol = self.host.volumes[f"wa-account-a-{kind}"]
            self.assertEqual(vol["Labels"], {"ch.klf.whatsapp-mcp.account": "account-a",
                                             "ch.klf.whatsapp-mcp.volume": kind,
                                             "ch.klf.whatsapp-mcp.managed-by": "init-account"})
            st = self.host.lstat(vol["Mountpoint"])
            self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o7777), (MAPPED_UID, MAPPED_GID, 0o700))
        st = self.host.lstat(str(self.data / "uploads"))
        self.assertEqual((st.st_uid, st.st_mode & 0o7777), (MAPPED_UID, 0o700))
        st = self.host.lstat(str(self.token))
        self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o7777), (MAPPED_UID, MAPPED_GID, 0o400))
        self.assertNotIn(self.token.read_text().strip(), out + err)
        self.assertEqual(self.destructive_calls(), [])
        before = len(self.changes())
        rc, out, _ = self.init()
        self.assertEqual(rc, 0)
        self.assertIn("already initialised", out)
        self.assertEqual(len(self.changes()), before)

    def test_existing_volume_with_wrong_owner_is_not_changed(self):
        mp = self.host.add_volume("wa-account-a-session", {"ch.klf.whatsapp-mcp.account": "account-a",
                                                           "ch.klf.whatsapp-mcp.volume": "session",
                                                           "ch.klf.whatsapp-mcp.managed-by": "init-account"}, owned=False)
        rc, _, err = self.init()
        self.assertIsInstance(rc, preflight.DeployError)
        self.assertIn("never changed", err)
        self.assertEqual(self.changes(), [])
        self.assertEqual(self.host.lstat(str(mp)).st_uid, os.getuid())

    def test_foreign_volume_blocks_init(self):
        self.host.add_volume("wa-account-a-messages", {"owner": "someone-else"})
        rc, _, _ = self.init()
        self.assertIsInstance(rc, preflight.DeployError)
        self.assertEqual(self.changes(), [])

    def test_existing_upload_dir_with_wrong_owner_is_not_changed(self):
        (self.data / "uploads").mkdir(mode=0o755)
        rc, _, err = self.init()
        self.assertIsInstance(rc, preflight.DeployError)
        self.assertIn("UPLOAD_DIR", err)
        self.assertEqual(self.changes(), [])

    def test_invalid_or_unsafe_token_is_not_provisioned(self):
        for content, mode in (("changeme" * 8, 0o600), ("0123456789abcdef" * 4, 0o644), ("", 0o600)):
            with self.subTest(mode=oct(mode)):
                self.token.write_text(content)
                self.token.chmod(mode)
                rc, _, err = self.init()
                self.assertIsInstance(rc, preflight.DeployError)
                self.assertIn("TOKEN_FILE", err)
                self.assertEqual(self.changes(), [])

    def test_network_conflict_blocks_init_before_any_change(self):
        self.host.routes.append({"dst": "172.31.251.0/24", "dev": "wg0"})
        rc, _, err = self.init()
        self.assertIsInstance(rc, preflight.DeployError)
        self.assertIn("host route", err)
        self.assertEqual(self.changes(), [])

    def test_partial_failure_stops_and_reports_without_cleanup(self):
        original = self.host._runtime
        creates = []

        def runtime(args):
            if args[:2] == ["volume", "create"]:
                creates.append(args[-1])
                if len(creates) == 2:
                    return 1, ""
            return original(args)

        self.host._runtime = runtime
        rc, _, err = self.init()
        self.assertEqual(rc, 1)
        self.assertIn("completed steps", err)
        self.assertEqual(creates, ["wa-account-a-session", "wa-account-a-messages"])
        self.assertIn("wa-account-a-session", self.host.volumes)
        self.assertNotIn("wa-account-a-downloads", self.host.volumes)
        self.assertEqual(self.destructive_calls(), [])

    def test_new_volume_that_is_not_empty_is_not_changed(self):
        original = self.host.add_volume

        def add_volume(name, labels, owned=True):
            mp = original(name, labels, owned)
            (mp / "unexpected").write_text("x")
            return mp

        self.host.add_volume = add_volume
        rc, _, err = self.init()
        self.assertEqual(rc, 1)
        self.assertIn("not an empty directory", err)
        self.assertFalse([c for c in self.changes() if c[1] == "unshare" and "_data" in c[6]])

    def test_docker_prints_admin_steps_and_changes_nothing(self):
        self.values.update(RUNTIME="docker", DOCKER_ENDPOINT="unix:///var/run/docker.sock")
        self.write_config()
        rc, out, _ = self.init()
        self.assertEqual(rc, 0)
        self.assertIn("makes no changes", out)
        self.assertEqual(self.host.calls, [])


if __name__ == "__main__":
    unittest.main()
