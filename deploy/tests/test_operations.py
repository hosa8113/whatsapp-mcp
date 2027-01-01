"""Wrapper operations and account initialisation against the synthetic host."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import unittest
from unittest import mock

import preflight
from tests.support import MAPPED_GID, MAPPED_UID, REVISION, DeployTestCase, image

PROJECT_FILTER = "label=com.docker.compose.project=wa-account-a"
SESSION_FILTER = "volume=wa-account-a-session"
REASONS = {"older": "older than the minimum", "unverifiable": "cannot be verified", "dev": "development image",
           "policy": "policy-version", "pinned": "pinned image ID", "arch": "linux/amd64", "missing": "not present"}


def container(service, state="running", cid="c1", project="wa-account-a"):
    return {"Id": cid, "State": state, "Labels": {"com.docker.compose.project": project,
                                                   "com.docker.compose.service": service}}


def exited(policy="unless-stopped", status="exited", **state):
    """Container inspect overrides of an exited container."""
    return {"State": dict({"Status": status, "Running": False}, **state),
            "HostConfig": {"RestartPolicy": {"Name": policy, "MaximumRetryCount": 0}}}


def stopped_by_user(policy="unless-stopped"):
    return exited(policy, StoppedByUser=True)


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
        self.register_session()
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
        self.assert_tail(argv, ["up", "--detach", "--no-build", "--pull", "never", "--no-deps", "--no-recreate",
                               "bridge"])
        self.assertEqual(len(fds), 1)  # the account lock stays held by Compose
        self.assertEqual(self.destructive_calls(), [])
        self.assert_verified_image_ids(env)

    def assert_verified_image_ids(self, env):
        """Compose gets the IDs from the verifying inspect, never the tags (no re-resolution)."""
        for key in ("BRIDGE_IMAGE", "MCP_IMAGE"):
            self.assertEqual(env[f"WA_{key}"], "sha256:" + self.host.images[self.values[key]]["Id"])
            self.assertNotIn(self.values[key], env.values())

    def test_tag_moved_after_the_check_is_not_used(self):
        verified = self.host.images[self.values["BRIDGE_IMAGE"]]["Id"]
        original = self.host.exec

        def exec_after_retag(argv, env, keep_fds=()):
            # the tag now points elsewhere; Compose must still get the checked ID
            self.host.images[self.values["BRIDGE_IMAGE"]] = image("whatsapp-bridge")
            original(argv, env, keep_fds)

        self.host.exec = exec_after_retag
        self.run_op("start-bridge")
        _, env, _ = self.exec_args()
        self.assertEqual(env["WA_BRIDGE_IMAGE"], "sha256:" + verified)

    def test_tags_only_without_engine_start(self):
        for op in ("stop-bridge", "config"):
            with self.subTest(op=op):
                self.host.execs.clear()
                self.run_op(op)
                env = self.host.execs[0][1] if self.host.execs else self.host.envs[-1]
                self.assertEqual(env["WA_BRIDGE_IMAGE"], self.values["BRIDGE_IMAGE"])

    def test_unexpected_image_id_is_refused(self):
        for bad in ("", "sha256:" + "A" * 64, "abc", None, 5):
            with self.subTest(image_id=bad):
                self.host.images[self.values["BRIDGE_IMAGE"]]["Id"] = bad
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(preflight.DeployError):
                    self.run_op("start-bridge")
        self.assert_not_started()

    def test_unverified_images_never_reach_compose(self):
        ctx = self.ctx()
        for ids in (None, {}, {"BRIDGE_IMAGE": "sha256:" + "a" * 64}, {"BRIDGE_IMAGE": "x", "MCP_IMAGE": "y"}):
            with self.subTest(ids=ids):
                if ids is None:
                    self.assertEqual(preflight.compose_environment(ctx, "unix:///x")["WA_MCP_IMAGE"],
                                     self.values["MCP_IMAGE"])
                    continue
                with self.assertRaisesRegex(preflight.DeployError, "not verified"):
                    preflight.compose_environment(ctx, "unix:///x", ids)

    def test_start_bridge_refused_while_session_in_use(self):
        self.host.containers[SESSION_FILTER] = [container("bridge-pair")]
        with self.assertRaisesRegex(preflight.DeployError, "in use"):
            self.run_op("start-bridge")
        self.host.containers[SESSION_FILTER] = [container("bridge", project="foreign")]
        with self.assertRaisesRegex(preflight.DeployError, "in use"):
            self.run_op("start-bridge")
        self.assert_not_started()

    def test_missing_backend_network_is_reported_before_compose(self):
        self.host.networks = []
        for op in ("validate", "start-bridge", "pair"):
            with self.subTest(op=op):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(preflight.DeployError):
                    preflight.run_compose(self.ctx(), op)
                self.assertIn("wa-account-a-backend is missing (run init-account.sh", err.getvalue())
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
        self.host.inspect["c1"] = stopped_by_user()
        self.run_op("pair")
        argv, env, fds = self.exec_args()
        self.assert_tail(argv, ["--profile", "pairing", "run", "--rm", "--no-deps", "--pull", "never", "bridge-pair"])
        self.assertEqual(len(fds), 1)  # lock held during the whole pairing session
        self.assert_verified_image_ids(env)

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

    def test_restart_policy_decides_whether_an_exited_container_holds_the_session(self):
        """Podman never reports "restarting": exited counts unless no automatic restart is possible."""
        free = {"no policy": exited("no"), "empty policy": exited(""), "stopped by user": stopped_by_user(),
                "stopped state, no policy": exited("no", status="stopped"),
                "on-failure stopped by user": stopped_by_user("on-failure")}
        held = {"unless-stopped": exited(), "always": exited("always"), "on-failure": exited("on-failure"),
                "always stopped by user": stopped_by_user("always"),
                "StoppedByUser false": exited(StoppedByUser=False), "StoppedByUser not boolean": exited(StoppedByUser="true"),
                "stopped state with policy": exited(status="stopped"),
                "inspect says running": {"State": {"Status": "running", "Running": True},
                                         "HostConfig": {"RestartPolicy": {"Name": "no"}}},
                "Running missing": {"State": {"Status": "exited"}, "HostConfig": {"RestartPolicy": {"Name": "no"}}},
                "policy missing": {"State": {"Status": "exited", "Running": False}, "HostConfig": {"RestartPolicy": None}},
                "policy name not a string": exited(None),
                "HostConfig missing": {"State": {"Status": "exited", "Running": False}, "HostConfig": None},
                "inspect fails": "fail"}
        for expected, cases in ((True, free), (False, held)):
            for why, inspect in cases.items():
                with self.subTest(case=why):
                    self.host.execs.clear()
                    self.host.containers[SESSION_FILTER] = [container("bridge", state="exited")]
                    self.host.inspect["c1"] = inspect
                    if expected:
                        self.run_op("pair")
                        self.assertEqual(len(self.host.execs), 1)
                    else:
                        with self.assertRaisesRegex(preflight.DeployError, "in use"):
                            self.run_op("pair")
                        self.assertEqual(self.host.execs, [])

    def test_states_without_inspection(self):
        self.host.inspect["c1"] = stopped_by_user()  # never consulted for these states
        for state in ("running", "created", "paused", "restarting", "stopping", "removing", "configured",
                      "initialized", "unknown", "", "Exited ", "weird"):
            with self.subTest(state=state):
                self.host.containers[SESSION_FILTER] = [container("bridge-pair", state=state, project="foreign")]
                with self.assertRaisesRegex(preflight.DeployError, "in use"):
                    self.run_op("start-bridge")
        self.host.containers[SESSION_FILTER] = [container("bridge", state="dead", project="foreign")]
        self.host.inspect["c1"] = "fail"
        self.run_op("start-bridge")
        self.assertEqual(len(self.host.execs), 1)

    def test_exited_foreign_container_with_restart_policy_blocks_start_bridge(self):
        self.host.containers[SESSION_FILTER] = [container("bridge", state="exited", project="wa-other")]
        self.host.inspect["c1"] = exited()
        with self.assertRaisesRegex(preflight.DeployError, "in use"):
            self.run_op("start-bridge")
        self.host.inspect["c1"] = stopped_by_user()
        self.run_op("start-bridge")
        self.assertEqual(len(self.host.execs), 1)

    def test_docker_restart_state(self):
        self.values.update(RUNTIME="docker", DOCKER_ENDPOINT="unix:///var/run/docker.sock")
        self.write_config()
        cfg = self.ctx().cfg
        c = preflight.Container("c1", "bridge", "wa-account-a", "exited")
        for inspect, holds in ((exited(Restarting=False), False), (exited("on-failure", Restarting=False), False),
                               (exited("always", Restarting=False), True), (exited(Restarting=True), True),
                               (exited(), True), (exited("no"), False), (stopped_by_user("always"), True)):
            with self.subTest(inspect=inspect):
                self.host.inspect["c1"] = inspect
                self.assertEqual(preflight.holds_session(self.host, cfg, c), holds)

    def test_run_mcp_refuses_a_bridge_with_another_image(self):
        self.host.containers[PROJECT_FILTER] = [container("bridge")]
        self.host.health = {"c1": "healthy"}
        for running in ("b" * 64, None, "sha256:" + "B" * 64):
            with self.subTest(image=running):
                self.host.inspect["c1"] = {"Image": running}
                with self.assertRaisesRegex(preflight.DeployError, "verified bridge image"):
                    self.run_op("run-mcp")
        self.host.inspect["c1"] = {"Image": "sha256:" + self.host.bridge_image}  # Docker form
        self.run_op("run-mcp")
        self.assertEqual(len(self.host.execs), 1)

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
        self.assertEqual(out.splitlines(), ["bridge\trunning\thealth=healthy\tlast-health=-",
                                         "mcp\trunning\thealth=-\tlast-health=-", out.splitlines()[-1]])
        self.assertRegex(out.splitlines()[-1], r"^registry\tactive\t")
        self.assert_not_started()


class MinimumRevisionTests(DeployTestCase):
    """The minimum source state checked with the real git against the repository
    (read-only); an unrelated commit lives in a temporary clone."""

    # first commits of stage 07.4f: TTY fix only, then session lock without the
    # MCP server limit; 6765339 is the last state before 07.4f, cba09074 the
    # 07.4e release images
    OLDER = ("629efa8", "b9909ca", "6765339ebcce8f0565fe4cb27ae5c865aa78c7dd",
             "cba09074e1063bea93c5e734eb9370f48dd34394", "754122c706a7563608cc537d0178c3d29f9d9d73")

    def setUp(self):
        super().setUp()
        self.git = shutil.which("git")
        if not self.git or not (preflight.REPO / ".git").exists():
            self.skipTest("no git repository with history")
        self.env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                    "HOME": str(self.root)}
        self.provision()
        fake_run = self.host.run

        def run(argv, cfg=None, timeout=60, env=None):
            if os.path.basename(argv[0]) != "git":
                return fake_run(argv, cfg, timeout, env)
            self.host.calls.append(list(argv))
            r = subprocess.run([self.git, *argv[1:]], env=self.env, capture_output=True, text=True, timeout=60)
            return r.returncode, r.stdout
        self.host.run = run

    def full(self, rev, repo=None):
        r = subprocess.run([self.git, "-C", str(repo or preflight.REPO), "rev-parse", "--verify", rev + "^{commit}"],
                           env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, rev)
        return r.stdout.strip()

    def problems_for(self, revision):
        for key, title in preflight.IMAGE_TITLES.items():
            self.host.images[self.values[key]] = image(title, **{"org.opencontainers.image.revision": revision})
        return preflight.image_problems(self.host, self.ctx().cfg)

    def test_minimum_contains_the_required_changes(self):
        files = subprocess.run([self.git, "-C", str(preflight.REPO), "ls-tree", "-r", "--name-only", preflight.MIN_REVISION],
                               env=self.env, capture_output=True, text=True, timeout=60, check=True).stdout.split()
        for name in ("whatsapp-bridge/tty_linux.go", "whatsapp-bridge/sessionlock_linux.go", "whatsapp-bridge/rlimit.go",
                     "whatsapp-mcp-server/tests/test_open_files_limit.py"):
            self.assertIn(name, files)

    def test_minimum_and_descendants_accepted(self):
        for rev in (preflight.MIN_REVISION, self.full("HEAD")):
            with self.subTest(rev=rev[:12]):
                self.assertEqual(self.problems_for(rev), [])
                self.assertEqual(self.problems_for(rev + "-dirty"), [])

    def test_older_revisions_refused(self):
        for rev in self.OLDER:
            with self.subTest(rev=rev[:12]):
                problems = self.problems_for(self.full(rev))
                self.assertTrue(any("older than the minimum" in p for p in problems), problems)

    def test_unrelated_revision_refused(self):
        clone = self.root / "clone"
        subprocess.run([self.git, "clone", "--quiet", "--no-checkout", "--no-hardlinks", str(preflight.REPO), str(clone)],
                       env=self.env, check=True, capture_output=True, timeout=120)
        tree = subprocess.run([self.git, "-C", str(clone), "mktree"], input="", env=self.env, capture_output=True,
                              text=True, check=True, timeout=60).stdout.strip()
        orphan = subprocess.run([self.git, "-C", str(clone), "commit-tree", tree, "-m", "synthetic orphan"],
                                env=dict(self.env, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                                         GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid"),
                                capture_output=True, text=True, check=True, timeout=60).stdout.strip()
        with mock.patch.object(preflight, "REPO", clone):
            problems = self.problems_for(orphan)  # known to the repository, not a descendant
        self.assertTrue(any("older than the minimum" in p for p in problems), problems)
        problems = self.problems_for("9" * 40)  # unknown to the repository
        self.assertTrue(any("cannot be verified" in p for p in problems), problems)

    def test_different_revisions_of_bridge_and_mcp_refused(self):
        self.problems_for(preflight.MIN_REVISION)
        self.host.images[self.values["MCP_IMAGE"]] = image(
            "whatsapp-mcp-server", **{"org.opencontainers.image.revision": self.full("HEAD")})
        problems = preflight.image_problems(self.host, self.ctx().cfg)
        self.assertTrue(any("same source state (org.opencontainers.image.revision)" in p for p in problems), problems)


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

    def test_ids_only_for_images_without_problems(self):
        problems, ids = preflight.check_images(self.host, self.ctx().cfg)
        self.assertEqual((problems, set(ids)), ([], {"BRIDGE_IMAGE", "MCP_IMAGE"}))
        self.set_image("MCP_IMAGE", **{"ch.klf.whatsapp-mcp.policy-version": "3"})
        problems, ids = preflight.check_images(self.host, self.ctx().cfg)
        self.assertTrue(problems)
        self.assertEqual(ids, {})  # nothing a caller could start by mistake

    def test_image_id_normalisation(self):
        hexid = "a" * 64
        for raw, expected in ((hexid, "sha256:" + hexid), ("sha256:" + hexid, "sha256:" + hexid), ("abc", None),
                              ("sha256:" + "A" * 64, None), ("sha256:" + hexid + "\n", None), ("", None), (None, None),
                              (5, None), ("sha512:" + hexid, None)):
            with self.subTest(raw=raw):
                self.assertEqual(preflight.normalize_image_id(raw), expected)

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
        return [c for c in self.host.calls if c[1:3] in (["volume", "create"], ["network", "create"],
                                                          ["unshare", "/usr/bin/python3"])
                and c[5:6] != [str(preflight.HERE / "token_check.py")]]  # the token check changes nothing

    def test_plan_changes_nothing(self):
        rc, out, _ = self.init(plan=True)
        self.assertEqual(rc, 0)
        self.assertIn("no changes made", out)
        self.assertIn("plan: create network wa-account-a-backend (internal, no DNS", out)
        self.assertEqual(self.changes(), [])
        self.assertEqual(self.host.networks, [])
        self.assertFalse((self.data / "uploads").exists())
        self.assertEqual(self.host.lstat(str(self.token)).st_uid, os.getuid())

    def test_backend_network_is_created_exactly_once(self):
        rc, out, err = self.init()
        self.assertEqual(rc, 0, err)
        creates = [c for c in self.host.calls if c[1:3] == ["network", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][3:], [
            "--driver", "bridge", "--internal", "--disable-dns", "--subnet", "172.31.250.0/28",
            "--gateway", "172.31.250.1", "--opt", "isolate=true",
            "--label", "ch.klf.whatsapp-mcp.account=account-a", "--label", "ch.klf.whatsapp-mcp.managed-by=init-account",
            "--label", "ch.klf.whatsapp-mcp.network=backend", "wa-account-a-backend"])
        self.assertEqual(self.host.networks, [self.own_network("backend")])
        rc, out, _ = self.init()
        self.assertEqual((rc, len([c for c in self.host.calls if c[1:3] == ["network", "create"]])), (0, 1))
        self.assertIn("already initialised", out)

    def test_network_created_with_other_properties_is_reported_not_removed(self):
        self.host.network_create_hook = lambda item: item.update(dns_enabled=True)
        rc, _, err = self.init()
        self.assertEqual(rc, 1)
        self.assertIn("does not have the expected properties", err)
        self.assertEqual(len(self.host.networks), 1)
        self.assertEqual(self.destructive_calls(), [])
        self.assertFalse([c for c in self.host.calls if c[1:3] == ["volume", "create"]])  # stopped at the first step

    def test_final_check_catches_a_network_changed_after_creation(self):
        original = self.host._runtime
        created = []

        def runtime(args):
            if args[:2] == ["network", "create"]:
                created.append(True)
            rc, out = original(args)
            if args[:2] == ["network", "inspect"] and created and len(created) > 1:
                return rc, json.dumps([dict(n, dns_enabled=True) for n in json.loads(out)])
            if args[:2] == ["network", "inspect"] and created:
                created.append(True)  # the creation check sees the right network, later inspects do not
            return rc, out

        self.host._runtime = runtime
        rc, _, err = self.init()
        self.assertIsInstance(rc, preflight.DeployError)
        self.assertIn("missing or does not match", err)

    def test_existing_backend_with_dns_blocks_init_before_any_change(self):
        self.host.networks = [self.own_network("backend", dns_enabled=True, labels={
            "com.docker.compose.project": "wa-account-a", "ch.klf.whatsapp-mcp.account": "account-a",
            "ch.klf.whatsapp-mcp.network": "backend"})]
        rc, _, err = self.init()
        self.assertIsInstance(rc, preflight.DeployError)
        self.assertIn("never adopted, changed or removed", err)
        self.assertEqual(self.changes(), [])

    def test_failed_network_create_is_not_retried_or_cleaned_up(self):
        self.host.fail = {"network create"}
        rc, _, err = self.init()
        self.assertEqual(rc, 1)
        self.assertIn("could not be created", err)
        self.assertEqual(self.destructive_calls(), [])

    def test_one_initialisation_at_a_time(self):
        held = preflight.AccountLock(self.ctx(), "_init", "busy")
        self.addCleanup(os.close, held.fd)
        rc, _, _ = self.init()
        self.assertIsInstance(rc, preflight.DeployError)
        self.assertIn("another account initialisation", str(rc))
        self.assertEqual(self.host.calls, [])

    def test_account_named_init_does_not_collide_with_the_init_lock(self):
        (self.config_dir / "accounts" / "account-a.conf").unlink()
        self.account = "init"
        self.values["ACCOUNT_ID"] = "init"
        self.write_config()
        rc, out, err = self.init(plan=True)
        self.assertEqual(rc, 0, err)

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
        self.assertIn("docker network create --driver bridge --internal --subnet 172.31.250.0/28 "
                      "--gateway 172.31.250.1", out)
        self.assertEqual(self.host.calls, [])


if __name__ == "__main__":
    unittest.main()
