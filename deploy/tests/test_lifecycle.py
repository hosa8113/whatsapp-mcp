"""start-bridge lifecycle (stage 07.5d): never stop, replace or recreate a bridge
container; start an existing one only when its configuration is verified."""

import contextlib
import copy
import fcntl
import io
import json
import os

import preflight
from tests.support import MAPPED_GID, MAPPED_UID
from tests.test_operations import PROJECT_FILTER, SESSION_FILTER, OperationTestCase

ACCOUNT_FILTER = "label=ch.klf.whatsapp-mcp.account=account-a"
CREATE = ["up", "--detach", "--no-build", "--pull", "never", "--no-deps", "--no-recreate", "bridge"]
START = ["start", "bridge"]
IMAGE_ENTRYPOINT = ["/usr/local/bin/whatsapp-client"]
IMAGE_ENV = ["PATH=/usr/local/bin:/usr/bin:/bin", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
             "WHATSAPP_SEND_MODE=none"]
IMAGE_CONFIG = {"Entrypoint": IMAGE_ENTRYPOINT, "Env": IMAGE_ENV}
# what Podman adds to every container
ENGINE_ENV = ["HOME=/", "HOSTNAME=b1", "container=podman"]


def bridge_item(cid="b1", state="exited", project="wa-account-a", account="account-a", service="bridge",
                role="bridge", oneoff="False"):
    labels = {"com.docker.compose.project": project, "com.docker.compose.service": service,
              "com.docker.compose.oneoff": oneoff, "ch.klf.whatsapp-mcp.account": account,
              "ch.klf.whatsapp-mcp.role": role}
    return {"Id": cid, "State": state, "Labels": {k: v for k, v in labels.items() if v is not None}}


class LifecycleTestCase(OperationTestCase):
    def setUp(self):
        super().setUp()
        self.provision()
        self.register_session()
        self.fake_socket()
        bridge_id = self.host.images[self.values["BRIDGE_IMAGE"]]["Id"]
        self.image_id = "sha256:" + bridge_id
        self.host.images[self.image_id] = dict(self.host.images[self.values["BRIDGE_IMAGE"]],
                                               Config=IMAGE_CONFIG)
        self.resolved = self.resolved_config()
        self.compose_calls = []
        self.host._compose = self.compose

    def compose(self, argv):
        if argv[1:] == ["version", "--short"]:
            return 0, "5.8.1\n"
        self.compose_calls.append(argv)
        if argv[-3:] == ["config", "--format", "json"]:
            return 0, json.dumps(self.resolved)
        return 0, "{}"

    def resolved_config(self):
        """The bridge service as Compose resolves it for account-a (compose-secret variant)."""
        v = self.values
        env = {"WHATSAPP_BRIDGE_HOST": v["BRIDGE_IP"], "WHATSAPP_BRIDGE_PORT": "8080",
               "WHATSAPP_BRIDGE_TOKEN_FILE": "/run/secrets/bridge_token", "WHATSAPP_STORE_DIR": "/data/session",
               "WHATSAPP_MESSAGES_DIR": "/data/messages", "WHATSAPP_MEDIA_DOWNLOAD_DIR": "/data/media/downloads",
               "WHATSAPP_MEDIA_UPLOAD_DIR": "/data/media/uploads", "WHATSAPP_SEND_MODE": "none",
               "WHATSAPP_SEND_ALLOWLIST": "", "WHATSAPP_CHAT_SYNC_MODE": "none", "WHATSAPP_CHAT_ALLOWLIST": "",
               "WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE": "false", "WHATSAPP_LOG_LEVEL": "INFO",
               "WHATSAPP_LOG_FORMAT": "json", "WHATSAPP_MAX_OPEN_FILES": "1024"}
        bridge = {
            "image": self.image_id, "user": "10001:10001", "read_only": True, "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"], "init": True, "privileged": False,
            "labels": {"ch.klf.whatsapp-mcp.account": "account-a", "ch.klf.whatsapp-mcp.role": "bridge"},
            "environment": env, "entrypoint": None, "command": None,
            "healthcheck": {"test": ["CMD", "/usr/local/bin/whatsapp-client", "healthcheck"]},
            "pids_limit": 128, "mem_limit": "402653184", "memswap_limit": "402653184", "cpus": 1,
            "restart": "unless-stopped", "logging": {"driver": "json-file"},
            "stop_grace_period": "30s", "stop_signal": "SIGTERM",
            "tmpfs": ["/tmp:rw,nodev,nosuid,noexec,size=16m,mode=1777", "/run:rw,nodev,nosuid,noexec,size=1m,mode=0755",
                      "/var/tmp:rw,nodev,nosuid,noexec,size=1m,mode=0755"],
            "sysctls": {"net.ipv6.conf.all.disable_ipv6": "1", "net.ipv6.conf.default.disable_ipv6": "1"},
            "volumes": [{"type": "volume", "source": "session", "target": "/data/session"},
                        {"type": "volume", "source": "messages", "target": "/data/messages"},
                        {"type": "volume", "source": "downloads", "target": "/data/media/downloads"},
                        {"type": "bind", "source": v["UPLOAD_DIR"], "target": "/data/media/uploads"}],
            "secrets": [{"source": "bridge_token", "target": "bridge_token"}],
            "networks": {"backend": {"ipv4_address": v["BRIDGE_IP"]}, "egress": {}}}
        return {"name": "wa-account-a", "services": {"bridge": bridge},
                "networks": {"backend": {"name": "wa-account-a-backend", "external": True},
                             "egress": {"name": "wa-account-a-egress"}},
                "volumes": {k: {"name": f"wa-account-a-{k}", "external": True} for k in preflight.VOLUME_KINDS},
                "secrets": {"bridge_token": {"file": v["TOKEN_FILE"], "name": "wa-account-a_bridge_token"}}}

    def matching_inspect(self, status="exited"):
        """Podman inspect of a stopped bridge container created from self.resolved."""
        v = self.values
        env = [f"{k}={val}" for k, val in self.resolved["services"]["bridge"]["environment"].items()]
        return {
            "Image": self.image_id[len("sha256:"):],
            "State": {"Status": status, "Running": status == "running", "StoppedByUser": True},
            "Config": {"User": "10001:10001", "Env": IMAGE_ENV[:2] + env + ENGINE_ENV, "Entrypoint": IMAGE_ENTRYPOINT[0],
                       "StopSignal": 15, "StopTimeout": 30,
                       "Cmd": None, "Healthcheck": {"Test": ["CMD", "/usr/local/bin/whatsapp-client", "healthcheck"]},
                       "Labels": {"ch.klf.whatsapp-mcp.account": "account-a", "ch.klf.whatsapp-mcp.role": "bridge",
                                  "com.docker.compose.project": "wa-account-a"}},
            "HostConfig": {"ReadonlyRootfs": True, "Privileged": False, "CapAdd": [],
                           "CapDrop": ["CAP_" + c for c in sorted(preflight._PODMAN_DEFAULT_CAPS)],
                           "SecurityOpt": ["no-new-privileges"], "Init": True, "PidsLimit": 128, "Memory": 402653184,
                           "MemorySwap": 402653184, "NanoCpus": 1000000000,
                           "RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0}, "PortBindings": {},
                           "PublishAllPorts": False, "NetworkMode": "bridge", "PidMode": "private",
                           "IpcMode": "shareable", "UTSMode": "private", "UsernsMode": "", "Devices": [],
                           "LogConfig": {"Type": "json-file"}, "Sysctls": None,
                           "Tmpfs": {"/tmp": "rw,nodev,nosuid,noexec,size=16m,mode=1777,rprivate,tmpcopyup",
                                     "/run": "rw,nodev,nosuid,noexec,size=1m,mode=0755,rprivate,tmpcopyup",
                                     "/var/tmp": "rw,nodev,nosuid,noexec,size=1m,mode=0755,rprivate,tmpcopyup"}},
            "Mounts": [{"Type": "volume", "Name": f"wa-account-a-{k}", "Destination": d, "RW": True}
                       for k, d in (("session", "/data/session"), ("messages", "/data/messages"),
                                    ("downloads", "/data/media/downloads"))]
            + [{"Type": "bind", "Source": v["UPLOAD_DIR"], "Destination": "/data/media/uploads", "RW": True},
               {"Type": "bind", "Source": v["TOKEN_FILE"], "Destination": "/run/secrets/bridge_token", "RW": False}],
            "NetworkSettings": {"Networks": {"wa-account-a-backend": {"IPAMConfig": None},
                                             "wa-account-a-egress": {"IPAMConfig": None}}}}

    def existing(self, state="exited", inspect=None, cid="b1"):
        item = bridge_item(cid, state)
        self.host.containers[PROJECT_FILTER] = [item]
        self.host.containers[ACCOUNT_FILTER] = [item]
        self.host.containers[SESSION_FILTER] = [item]
        self.host.inspect[cid] = inspect if inspect is not None else self.matching_inspect(state)

    def refused(self, pattern, stderr_pattern=None):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), \
                self.assertRaisesRegex(preflight.DeployError, pattern):
            preflight.run_compose(self.ctx(), "start-bridge")
        if stderr_pattern:
            self.assertRegex(err.getvalue(), stderr_pattern)
        self.assert_not_started()
        self.assertFalse([c for c in self.compose_calls if any(x in c for x in ("up", "start", "stop", "rm", "down"))])
        return err.getvalue()


class StartBridgeTests(LifecycleTestCase):
    def test_first_start_creates_without_recreation(self):
        self.run_op("start-bridge")
        argv, env, fds = self.exec_args()
        self.assert_tail(argv, CREATE)
        self.assertNotIn("--force-recreate", argv)
        self.assertEqual(len(fds), 1)
        self.assertEqual(env["WA_BRIDGE_IMAGE"], self.image_id)
        self.assertEqual(self.destructive_calls(), [])

    def test_running_bridge_is_never_touched(self):
        for health in ("healthy", "unhealthy", "starting"):
            with self.subTest(health=health):
                self.host.health = {"b1": health}
                self.existing("running")
                self.refused("already running")

    def test_stopped_unchanged_bridge_is_started_in_place(self):
        self.existing()
        self.run_op("start-bridge")
        argv, env, fds = self.exec_args()
        self.assert_tail(argv, START)
        self.assertNotIn("up", argv)
        self.assertEqual(len(fds), 1)  # the account lock stays held by Compose
        self.assertEqual(env["WA_BRIDGE_IMAGE"], self.image_id)
        self.assertEqual(self.destructive_calls(), [])
        configs = [c for c in self.compose_calls if c[-3:] == ["config", "--format", "json"]]
        self.assertEqual(len(configs), 1)

    def test_docker_forms_are_accepted(self):
        inspect = self.matching_inspect()
        inspect["Image"] = self.image_id
        inspect["Config"].update(Entrypoint=IMAGE_ENTRYPOINT, StopSignal="SIGTERM",
                                 Env=[e for e in inspect["Config"]["Env"] if not e.startswith(("HOME=", "container="))])
        inspect["HostConfig"].update(CapDrop=["ALL"], SecurityOpt=["no-new-privileges:true"],
                                     NetworkMode="wa-account-a-backend",
                                     Sysctls={"net.ipv6.conf.all.disable_ipv6": "1",
                                              "net.ipv6.conf.default.disable_ipv6": "1"})
        inspect["NetworkSettings"]["Networks"]["wa-account-a-backend"]["IPAMConfig"] = {
            "IPv4Address": self.values["BRIDGE_IP"]}
        self.existing(inspect=inspect)
        self.run_op("start-bridge")
        self.assert_tail(self.exec_args()[0], START)

    def test_changed_configuration_requires_an_explicit_update(self):
        token = self.values["TOKEN_FILE"]

        def env(key, value):
            return lambda i: i["Config"].__setitem__(
                "Env", [e for e in i["Config"]["Env"] if not e.startswith(key + "=")] + ([f"{key}={value}"] if value is not None else []))

        def host_config(**changes):
            return lambda i: i["HostConfig"].update(changes)

        def mounts(fn):
            return lambda i: i.__setitem__("Mounts", fn(i["Mounts"]))

        def networks(names):
            return lambda i: i["NetworkSettings"].__setitem__("Networks", {n: {"IPAMConfig": None} for n in names})

        other_image = "e" * 64
        cases = {
            "image": lambda i: i.__setitem__("Image", other_image),
            "image missing": lambda i: i.__setitem__("Image", None),
            "send mode": env("WHATSAPP_SEND_MODE", "all"),
            "send allowlist": env("WHATSAPP_SEND_ALLOWLIST", "10000000001"),
            "chat sync": env("WHATSAPP_CHAT_SYNC_MODE", "all"),
            "monitor write": env("WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE", "true"),
            "bind address": env("WHATSAPP_BRIDGE_HOST", "0.0.0.0"),
            "send mode missing": env("WHATSAPP_SEND_MODE", None),
            "extra WHATSAPP variable": env("WHATSAPP_BRIDGE_TOKEN", "x"),
            "extra variable": env("LD_PRELOAD", "/data/media/uploads/x.so"),
            "proxy variable": env("HTTPS_PROXY", "http://172.31.250.9:3128"),
            "image variable changed": env("SSL_CERT_FILE", "/data/media/uploads/ca.pem"),
            "image variable missing": env("PATH", None),
            "unexpected variable name": env("A-B", "1"),
            "env entry without value": lambda i: i["Config"]["Env"].append("NOVALUE"),
            "duplicate env entry": lambda i: i["Config"]["Env"].append("WHATSAPP_SEND_MODE=none"),
            "env not a list": lambda i: i["Config"].__setitem__("Env", "WHATSAPP_SEND_MODE=none"),
            "stop timeout": lambda i: i["Config"].__setitem__("StopTimeout", 10),
            "stop timeout missing": lambda i: i["Config"].pop("StopTimeout"),
            "stop signal": lambda i: i["Config"].__setitem__("StopSignal", 9),
            "user": lambda i: i["Config"].__setitem__("User", "0:0"),
            "entrypoint": lambda i: i["Config"].__setitem__("Entrypoint", "/bin/sh"),
            "command": lambda i: i["Config"].__setitem__("Cmd", ["-x"]),
            "account label": lambda i: i["Config"]["Labels"].__setitem__("ch.klf.whatsapp-mcp.account", "account-b"),
            "healthcheck": lambda i: i["Config"].__setitem__("Healthcheck", None),
            "read-only": host_config(ReadonlyRootfs=False),
            "privileged": host_config(Privileged=True),
            "cap add": host_config(CapAdd=["CAP_NET_ADMIN"]),
            "cap drop partial": host_config(CapDrop=["CAP_CHOWN"]),
            "no-new-privileges": host_config(SecurityOpt=[]),
            "init": host_config(Init=False),
            "pids": host_config(PidsLimit=0),
            "memory": host_config(Memory=0),
            "cpus": host_config(NanoCpus=2000000000),
            "restart policy": host_config(RestartPolicy={"Name": "no"}),
            "published port": host_config(PortBindings={"8080/tcp": [{"HostPort": "8080"}]}),
            "publish all": host_config(PublishAllPorts=True),
            "host network": host_config(NetworkMode="host"),
            "host pid": host_config(PidMode="host"),
            "userns": host_config(UsernsMode="host"),
            "device": host_config(Devices=[{"PathOnHost": "/dev/kvm"}]),
            "log driver": host_config(LogConfig={"Type": "none"}),
            "tmpfs exec": host_config(Tmpfs={"/tmp": "rw,size=16m", "/run": "rw", "/var/tmp": "rw"}),
            "sysctls reported": host_config(Sysctls={"net.ipv6.conf.all.disable_ipv6": "0"}),
            "session volume": mounts(lambda m: [dict(x, Name="wa-account-b-session") if x.get("Name") == "wa-account-a-session" else x for x in m]),
            "token rw": mounts(lambda m: [dict(x, RW=True) if x["Destination"] == "/run/secrets/bridge_token" else x for x in m]),
            "token missing": mounts(lambda m: [x for x in m if x["Destination"] != "/run/secrets/bridge_token"]),
            "token other source": mounts(lambda m: [dict(x, Source=token + "-other") if x["Destination"] == "/run/secrets/bridge_token" else x for x in m]),
            "extra mount": mounts(lambda m: m + [{"Type": "bind", "Source": "/", "Destination": "/host", "RW": False}]),
            "upload dir": mounts(lambda m: [dict(x, Source="/srv/other") if x["Destination"] == "/data/media/uploads" else x for x in m]),
            "extra network": networks(["wa-account-a-backend", "wa-account-a-egress", "podman"]),
            "missing egress": networks(["wa-account-a-backend"]),
            "backend address reported": lambda i: i["NetworkSettings"]["Networks"]["wa-account-a-backend"].__setitem__(
                "IPAMConfig", {"IPv4Address": "172.31.250.3"}),
            "config missing": lambda i: i.pop("Config"),
            "mounts not a list": lambda i: i.__setitem__("Mounts", None),
        }
        for why, change in cases.items():
            with self.subTest(case=why):
                self.host.execs.clear()
                inspect = self.matching_inspect()
                change(inspect)
                self.existing(inspect=inspect)
                err = self.refused("explicit update is required", "differs in: ")
                self.assertNotIn("10000000001", err)
                self.assertNotIn(other_image, err)

    def test_unclear_or_ambiguous_inventory_is_refused(self):
        cases = {
            "two bridges": ([bridge_item("b1"), bridge_item("b2")], "more than one"),
            "foreign account label in project": ([bridge_item(account="account-b")], "unclear account"),
            "account label in another project": ([bridge_item(project="wa-other")], "unclear account"),
            "mcp without account label": ([bridge_item(service="mcp", role="mcp", account=None)], "unclear account"),
            "role mcp on bridge service": ([bridge_item(role="mcp")], "contradictory"),
            "role bridge on other service": ([bridge_item(service="bridge-pair")], "contradictory"),
            "one-off bridge": ([bridge_item(oneoff="True")], "contradictory"),
        }
        for why, (items, pattern) in cases.items():
            with self.subTest(case=why):
                self.host.containers[PROJECT_FILTER] = [i for i in items if i["Labels"].get(
                    "com.docker.compose.project") == "wa-account-a"]
                self.host.containers[ACCOUNT_FILTER] = [i for i in items if i["Labels"].get(
                    "ch.klf.whatsapp-mcp.account") == "account-a"]
                self.host.containers[SESSION_FILTER] = []
                for i in items:
                    self.host.inspect[i["Id"]] = self.matching_inspect()
                self.refused(pattern)

    def test_failing_inventory_is_refused(self):
        self.host.fail.add("ps -a")
        self.refused("inventory failed")

    def test_inspect_failure_is_refused(self):
        self.existing(inspect="fail")
        self.refused("restarted automatically|cannot be inspected")
        self.host.inspect["b1"] = self.matching_inspect()
        self.host.images.pop(self.image_id)
        self.refused("cannot be inspected")

    def test_state_change_between_the_checks_is_refused(self):
        """The container starts (or vanishes) after the restart-policy check, before the comparison."""
        for second in ("fail", {"State": {"Status": "running", "Running": True}}):
            with self.subTest(second=second):
                self.existing()
                calls = []
                runtime = self.host._runtime

                def changing(args, second=second):
                    if args[0] == "inspect" and args[-1] == "b1":
                        calls.append(1)
                        if len(calls) > 2:  # 1: session users, 2: restart check, 3: comparison
                            self.host.inspect["b1"] = second
                    return runtime(args)

                self.host._runtime = changing
                try:
                    self.refused("cannot be inspected")
                finally:
                    self.host._runtime = runtime
                self.assertEqual(len(calls), 3)

    def test_incomparable_resolved_configuration_is_refused(self):
        for why, change in {"volume not declared": lambda r: r["volumes"].pop("session"),
                            "network not declared": lambda r: r["networks"].pop("egress"),
                            "secret not declared": lambda r: r["secrets"].pop("bridge_token"),
                            "no bridge service": lambda r: r["services"].pop("bridge")}.items():
            with self.subTest(case=why):
                self.resolved = self.resolved_config()
                self.existing()
                change(self.resolved)
                self.refused("explicit update is required", "cannot be compared")

    def test_compose_config_failure_is_refused(self):
        self.existing()
        self.host._compose = lambda argv: (0, "5.8.1\n") if argv[1:] == ["version", "--short"] else (1, "")
        self.refused("compose config failed")

    def test_states_other_than_stopped_are_refused(self):
        for state in ("created", "restarting", "paused", "stopping", "removing", "dead", "configured", "unknown",
                      "", "Weird state!"):
            with self.subTest(state=state):
                self.existing(state)
                self.refused("in state (?!Weird)[a-z]+;|in state unknown;" if state else "in state unknown;")

    def test_exited_bridge_that_may_restart_automatically_is_refused(self):
        for why, state in {"crashed, unless-stopped": {"StoppedByUser": False},
                           "StoppedByUser missing": {"StoppedByUser": None}}.items():
            with self.subTest(case=why):
                inspect = self.matching_inspect()
                inspect["State"].update(state)
                self.existing(inspect=inspect)
                self.refused("restarted automatically")
        inspect = self.matching_inspect()
        inspect["HostConfig"]["RestartPolicy"] = {"Name": "always"}
        self.existing(inspect=inspect)
        self.refused("restarted automatically")

    def test_running_according_to_inspect_is_refused(self):
        inspect = self.matching_inspect()
        inspect["State"].update(Status="running", Running=True)
        self.existing("exited", inspect)
        self.refused("restarted automatically")

    def test_foreign_session_user_is_refused_before_anything_else(self):
        self.existing()
        self.host.containers[SESSION_FILTER].append(bridge_item("p1", "running", service="bridge-pair",
                                                                role="bridge-pair", oneoff="True"))
        self.refused("in use by another container")

    def test_checks_run_under_the_account_lock(self):
        seen = []
        original = preflight.plan_bridge_start

        def plan(ctx, resolve):
            fd = os.open(ctx.paths.run_dir / "account-a.lock", os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen.append("free")
            except BlockingIOError:
                seen.append("held")
            finally:
                os.close(fd)
            return original(ctx, resolve)

        self.existing()
        preflight.plan_bridge_start = plan
        self.addCleanup(setattr, preflight, "plan_bridge_start", original)
        self.run_op("start-bridge")
        self.assertEqual(seen, ["held"])

    def test_lock_errors_refuse(self):
        run_dir = self.config_dir / "run"
        run_dir.mkdir(mode=0o700)
        os.chmod(run_dir, 0o755)
        self.existing()
        with self.assertRaisesRegex(preflight.DeployError, "group or others"):
            self.run_op("start-bridge")
        self.assert_not_started()

    def test_start_bridge_arguments_never_recreate(self):
        for key in ("start-bridge", "start-bridge-existing"):
            args = preflight.OPERATION_ARGS[key]
            self.assertNotIn("--force-recreate", args)
            self.assertNotIn("--always-recreate-deps", args)
        self.assertIn("--no-recreate", preflight.OPERATION_ARGS["start-bridge"])
        self.assertEqual(preflight.OPERATION_ARGS["start-bridge-existing"], START)
        self.assertNotIn("start-bridge-existing", preflight.OPERATIONS)


class StatusTests(LifecycleTestCase):
    def test_stopped_bridge_shows_no_current_health(self):
        for state in ("exited", "stopped", "created"):
            with self.subTest(state=state):
                self.existing(state)
                self.host.health = {"b1": "healthy"}
                _, out, _ = self.run_op("status")
                self.assertEqual(out.splitlines()[:-1], [f"bridge\t{state}\thealth=-\tlast-health=healthy"])
                self.assertRegex(out.splitlines()[-1], r"^registry\tactive\tinstance=[0-9a-f]{12}\tgeneration=")
                self.assertNotIn("health=healthy\t", out)
        self.assert_not_started()

    def test_running_bridge_shows_current_health(self):
        self.existing("running")
        self.host.health = {"b1": "unhealthy"}
        _, out, _ = self.run_op("status")
        self.assertEqual(out.splitlines()[:-1], ["bridge\trunning\thealth=unhealthy\tlast-health=-"])

    def test_status_needs_no_compose_config_and_no_lock(self):
        self.existing()
        held = preflight.AccountLock(self.ctx())
        self.addCleanup(held.release)
        self.run_op("status")
        self.assertEqual(self.compose_calls, [])


class ResolvedComparisonTests(LifecycleTestCase):
    def test_matching_inspect_has_no_problems(self):
        self.assertEqual(preflight.bridge_config_problems(self.matching_inspect(), copy.deepcopy(self.resolved),
                                                          self.image_id, IMAGE_CONFIG), [])

    def test_engine_variables_are_not_compared(self):
        inspect = self.matching_inspect()
        inspect["Config"]["Env"] = [e for e in inspect["Config"]["Env"] if not e.startswith("HOME=")] + [
            "HOSTNAME=other"]
        inspect["Config"]["Env"].remove("HOSTNAME=b1")
        self.assertEqual(preflight.bridge_config_problems(inspect, self.resolved, self.image_id, IMAGE_CONFIG), [])

    def test_configured_engine_variables_are_compared(self):
        """HOME, HOSTNAME and container are exempt only when neither image nor service sets them."""
        for where in ("image", "service"):
            for key in ("HOME", "HOSTNAME", "container"):
                with self.subTest(where=where, key=key):
                    resolved = copy.deepcopy(self.resolved)
                    image_config = dict(IMAGE_CONFIG, Env=list(IMAGE_ENV))
                    if where == "image":
                        image_config["Env"].append(f"{key}=/configured")
                    else:
                        resolved["services"]["bridge"]["environment"][key] = "/configured"
                    inspect = self.matching_inspect()
                    problems = preflight.bridge_config_problems(inspect, resolved, self.image_id, image_config)
                    self.assertEqual(problems, [f"the existing bridge container differs in: environment {key}"])
                    inspect["Config"]["Env"] = [e for e in inspect["Config"]["Env"]
                                                if not e.startswith(key + "=")] + [f"{key}=/configured"]
                    self.assertEqual(preflight.bridge_config_problems(inspect, resolved, self.image_id,
                                                                      image_config), [])
                    inspect["Config"]["Env"] = [e for e in inspect["Config"]["Env"] if not e.startswith(key + "=")]
                    self.assertEqual(preflight.bridge_config_problems(inspect, resolved, self.image_id, image_config),
                                     [f"the existing bridge container differs in: environment {key}"])

    def test_service_overrides_image_environment(self):
        inspect = self.matching_inspect()
        self.assertIn("WHATSAPP_SEND_MODE=none", inspect["Config"]["Env"])
        image_config = dict(IMAGE_CONFIG, Env=IMAGE_ENV[:2] + ["WHATSAPP_SEND_MODE=all"])
        self.assertEqual(preflight.bridge_config_problems(inspect, self.resolved, self.image_id, image_config), [])

    def test_unexpected_variable_names_are_not_printed(self):
        inspect = self.matching_inspect()
        inspect["Config"]["Env"].append("10000000001 secret=1")
        problems = preflight.bridge_config_problems(inspect, self.resolved, self.image_id, IMAGE_CONFIG)
        self.assertEqual(problems, ["the existing bridge container differs in: environment (unexpected variable name)"])

    def test_unreadable_environment_is_named(self):
        for env in (["WHATSAPP_SEND_MODE=none", "WHATSAPP_SEND_MODE=all"], ["NOVALUE"], "WHATSAPP_SEND_MODE=none"):
            with self.subTest(env=env):
                inspect = self.matching_inspect()
                inspect["Config"]["Env"] = env
                problems = preflight.bridge_config_problems(inspect, self.resolved, self.image_id, IMAGE_CONFIG)
                self.assertIn("the existing bridge container differs in: environment (unreadable)", problems)

    def test_missing_image_config_is_refused(self):
        self.existing()
        self.host.images[self.image_id] = dict(self.host.images[self.image_id], Config=None)
        self.refused("explicit update is required", "cannot be compared")

    def test_problems_name_fields_only(self):
        inspect = self.matching_inspect()
        inspect["Config"]["Env"] = [e for e in inspect["Config"]["Env"] if not e.startswith("WHATSAPP_SEND_ALLOWLIST=")] + [
            "WHATSAPP_SEND_ALLOWLIST=10000000001"]
        problems = preflight.bridge_config_problems(inspect, self.resolved, self.image_id, IMAGE_CONFIG)
        self.assertEqual(problems, ["the existing bridge container differs in: environment WHATSAPP_SEND_ALLOWLIST"])
