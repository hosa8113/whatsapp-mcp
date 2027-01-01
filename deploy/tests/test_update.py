"""Explicit update and manual software rollback (stage 07.7d): synthetic accounts only.

Real age and ssh-keygen with throwaway keys for the mandatory backup; the real
backup reader as a local process; the container engine, Compose and container
logs are synthetic (UpdateHost). No bridge is started, nothing connects.

Groups: A plan, B mandatory backup, C apply, D rollback, E failure states and
recovery, F log export.
"""

import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import preflight
from tests.support import image
from tests.test_backup import BackupCase, BackupHost
from tests.test_operations import PROJECT_FILTER, SESSION_FILTER

update = preflight._load_module("update")
registry = preflight._load_module("registry")
ACCOUNT_FILTER = "label=ch.klf.whatsapp-mcp.account=account-a"
VOLUME_FILTERS = [f"volume=wa-account-a-{k}" for k in preflight.VOLUME_KINDS]
NEW_BRIDGE, NEW_MCP = "localhost/whatsapp-bridge:222222222222", "localhost/whatsapp-mcp-server:222222222222"
CID = "ab" * 32

LOG_LINES = [
    {"time": "2027-01-01T10:00:00.000+01:00", "level": "INFO", "event": "bridge_starting", "component": "bridge",
     "log_level": "INFO", "log_json": True, "timezone": "Europe/Zurich"},
    {"time": "2027-01-01T10:00:01.000+01:00", "level": "INFO", "event": "session_generation_advanced",
     "component": "bridge", "generation": 3},
    {"time": "2027-01-01T10:00:02.000+01:00", "level": "WARN", "event": "whatsapp_logged_out", "component": "bridge",
     "reason": "10000000001@s.whatsapp.net", "chat": "120000000000000001@g.us", "content": "synthetic secret text"},
    {"time": "2027-01-01T10:00:03.000+01:00", "level": "INFO", "event": "rest_request", "request_id": "0a1b2c3d4e5f",
     "route": "send", "status": 200, "auth_failed": False, "duration_ms": 12, "method": "POST"},
]


class UpdateHost(BackupHost):
    def __init__(self, root, environ):
        super().__init__(root, environ)
        self.logs = b""
        self.logs_ok = True
        self.rm_rc = 0
        self.rm_hook = None
        self.bridge_rm = []

    def container_logs(self, argv, cfg, limit, timeout=120):
        self.calls.append(list(argv))
        return self.logs if self.logs_ok and len(self.logs) <= limit else None

    def _runtime(self, args):
        if args[:1] == ["rm"] and args[1] == CID:
            self.bridge_rm.append(args[1])
            if self.rm_hook:
                self.rm_hook()
            if self.rm_rc == 0:
                for key in list(self.containers):
                    self.containers[key] = [c for c in self.containers[key] if c["Id"] != CID]
            return self.rm_rc, ""
        return super()._runtime(args)


class UpdateCase(BackupCase):
    host_class = UpdateHost

    def setUp(self):
        super().setUp()
        self.fake_socket()
        self.old = {k: self.host.images[self.values[k]] for k in ("BRIDGE_IMAGE", "MCP_IMAGE")}
        for item in self.old.values():
            item["Config"] = {"User": "10001:10001"}
        self.host.images[NEW_BRIDGE] = dict(image("whatsapp-bridge"), Config={"User": "10001:10001"})
        self.host.images[NEW_MCP] = dict(image("whatsapp-mcp-server"), Config={"User": "10001:10001"})
        self.old_ids = {"bridge": "sha256:" + self.old["BRIDGE_IMAGE"]["Id"], "mcp": "sha256:" + self.old["MCP_IMAGE"]["Id"]}
        self.new_ids = {"bridge": "sha256:" + self.host.images[NEW_BRIDGE]["Id"],
                        "mcp": "sha256:" + self.host.images[NEW_MCP]["Id"]}
        self.host.logs = b"".join(json.dumps(x).encode() + b"\n" for x in LOG_LINES) + b"raw library text\n"
        self.iid = self.run_ok("session", "--register").split()[2]
        self.add_bridge()

    # helpers -------------------------------------------------------------
    def add_bridge(self, state="exited", **inspect):
        item = {"Id": CID, "State": state, "Labels": {
            "com.docker.compose.project": "wa-account-a", "com.docker.compose.service": "bridge",
            "com.docker.compose.oneoff": "False", "ch.klf.whatsapp-mcp.account": "account-a",
            "ch.klf.whatsapp-mcp.role": "bridge"}}
        for key in [PROJECT_FILTER, ACCOUNT_FILTER, *VOLUME_FILTERS]:
            self.host.containers[key] = [item]
        self.host.inspect[CID] = dict({
            "Id": CID, "Image": self.old_ids["bridge"][7:], "RestartCount": 0,
            "State": {"Status": state, "Running": state == "running", "StoppedByUser": True,
                      "StartedAt": "2027-01-01T09:00:00Z"}}, **inspect)

    def main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = preflight.main(list(args), self.host)
        self.out, self.err = out.getvalue(), err.getvalue()
        return code

    def run_ok(self, op, *flags):
        code = self.main(op, self.account, *flags)
        self.assertEqual(code, 0, self.out + self.err)
        return self.out

    def retarget(self, bridge=NEW_BRIDGE, mcp=NEW_MCP, **extra):
        self.values.update(BRIDGE_IMAGE=bridge, MCP_IMAGE=mcp, **extra)
        self.write_config()

    def deployment(self):
        return registry.load_deployment(preflight, self.ctx())

    def instance(self):
        return registry.load(preflight, self.ctx(), check_markers=False)["instances"][self.iid]

    def counter(self, value):
        path = self.mp["session"] / "session.generation"
        path.write_text(f"whatsapp-mcp-session-generation 1 {value}\n")
        path.chmod(0o600)

    def files_state(self):
        roots = [self.mp["session"], self.mp["messages"], self.mp["downloads"]]
        state = {}
        for r in roots:
            for p in sorted(r.iterdir()):
                state[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
        return state

    def ready(self):
        self.assertEqual(self.backup(), 0, self.err)
        self.retarget()

    def applied(self):
        self.ready()
        self.run_ok("update", "--apply")

    def starts(self):
        return [c for c in self.host.calls if any(x in c for x in ("start", "up", "run", "create", "pull", "build"))
                and os.path.basename(c[0]) != "python3"]


# --------------------------------------------------------------------------
# A: plan
# --------------------------------------------------------------------------

class PlanTests(UpdateCase):
    def test_plan_is_read_only_and_ready(self):
        self.ready()
        before, reg_before = self.files_state(), (self.config_dir / "registry" / "registry.json").read_bytes()
        calls = len(self.host.calls)
        self.assertEqual(self.main("update", self.account, "--plan"), 0, self.out + self.err)
        self.assertIn("result: ready", self.out)
        self.assertIn("mandatory backup", self.out)
        self.assertIn("NOT CHECKED", self.out)
        self.assertIn("UNKNOWN", self.out)
        self.assertEqual(self.files_state(), before)
        self.assertEqual((self.config_dir / "registry" / "registry.json").read_bytes(), reg_before)
        self.assertFalse((self.config_dir / "logs").exists())
        self.assertIsNone(self.deployment())
        new = self.host.calls[calls:]
        self.assertFalse([c for c in new if os.path.basename(c[0]) == "podman" and c[1] in ("rm", "create", "start",
                                                                                              "logs", "kill", "stop")])
        self.assertEqual(self.host.bridge_rm, [])

    def test_plan_refusals(self):
        self.assertEqual(self.backup(), 0, self.err)
        cases = {
            "nothing to update": ({}, "already uses the target images"),
            "image not local": ({"BRIDGE_IMAGE": "localhost/whatsapp-bridge:333333333333",
                                 "MCP_IMAGE": "localhost/whatsapp-mcp-server:333333333333"}, "not present locally"),
            "pin": ({"BRIDGE_IMAGE": NEW_BRIDGE, "MCP_IMAGE": NEW_MCP, "BRIDGE_IMAGE_ID": "sha256:" + "0" * 64},
                    "pinned image ID"),
        }
        for name, (values, pattern) in cases.items():
            with self.subTest(name):
                self.values.pop("BRIDGE_IMAGE_ID", None)
                self.values.update(values)
                self.write_config()
                self.assertEqual(self.main("update", self.account, "--plan"), 4)
                self.assertIn(pattern, self.out + self.err)
                self.assertIn("REFUSED", self.out)

    def test_image_checks(self):
        self.ready()
        for name, change, pattern in (
                ("dev", {"ch.klf.whatsapp-mcp.build-kind": "dev"}, "development image"),
                ("schema", {preflight.SCHEMA_LABEL: None}, "schema-compat label"),
                ("policy", {"ch.klf.whatsapp-mcp.policy-version": "1"}, "policy-version"),
                ("pair", {"ch.klf.whatsapp-mcp.context-sha256": "d" * 64}, "same source state")):
            with self.subTest(name):
                item = self.host.images[NEW_BRIDGE]
                saved = dict(item["Labels"])
                for k, v in change.items():
                    if v is None:
                        item["Labels"].pop(k)
                    else:
                        item["Labels"][k] = v
                self.assertEqual(self.main("update", self.account, "--plan"), 4)
                self.assertIn(pattern, self.out + self.err)
                item["Labels"] = saved
        self.host.git_rc = 1
        self.assertEqual(self.main("update", self.account, "--plan"), 4)
        self.assertIn("older than the minimum", self.out)
        self.host.git_rc = 0
        self.host.images[NEW_BRIDGE]["Config"] = {"User": "0:0"}
        self.assertEqual(self.main("update", self.account, "--plan"), 4)
        self.assertIn("does not run as 10001:10001", self.out)

    def test_running_bridge_or_users_refuse(self):
        self.ready()
        self.add_bridge("running")
        self.assertEqual(self.main("update", self.account, "--plan"), 4)
        self.assertIn("not stopped", self.out)
        self.add_bridge(HostConfig={"RestartPolicy": {"Name": "always"}})
        self.assertEqual(self.main("update", self.account, "--plan"), 4)
        self.assertIn("restarted automatically", self.out)

    def test_docker_and_instance_states_refuse(self):
        self.ready()
        doc = registry.load(preflight, self.ctx())
        for state in ("quarantined", "updating", "rollback_pending", "unknown", "registering"):
            with self.subTest(state):
                doc["instances"][self.iid]["state"] = state
                registry.save(preflight, self.ctx(), doc, doc["revision"])
                doc = registry.load(preflight, self.ctx())
                self.assertEqual(self.main("update", self.account, "--plan"), 4)
                self.assertIn(f"instance is {state}", self.out)
        self.retarget(RUNTIME="docker", DOCKER_ENDPOINT="unix:///nonexistent.sock")
        self.assertNotEqual(self.main("update", self.account, "--plan"), 0)

    def test_rollback_plan_without_previous_refuses(self):
        self.ready()
        self.assertEqual(self.main("rollback", self.account, "--plan"), 4)
        self.assertIn("no previous image pair", self.out)


# --------------------------------------------------------------------------
# B: mandatory backup
# --------------------------------------------------------------------------

class MandatoryBackupTests(UpdateCase):
    def plan_refused(self, pattern):
        self.assertEqual(self.main("update", self.account, "--plan"), 4, self.out)
        self.assertIn(pattern, self.out)
        self.assertEqual(self.main("update", self.account, "--apply"), 4)
        self.assertEqual(self.host.bridge_rm, [])
        self.assertEqual(self.instance()["state"], "active")

    def test_no_backup(self):
        self.retarget()
        self.plan_refused("no backup proof")

    def test_bridge_started_since_the_backup(self):
        self.ready()
        self.counter(1)  # a bridge start on the volume (even without this engine seeing a container)
        self.plan_refused("older than the last observed use")

    def test_container_changed_since_the_backup(self):
        self.ready()
        self.add_bridge(State={"Status": "exited", "Running": False, "StoppedByUser": True,
                               "StartedAt": "2027-01-01T11:00:00Z"})
        self.plan_refused("older than the last observed use")

    def test_unreadable_counter_is_unknown(self):
        self.ready()
        (self.mp["session"] / "session.generation").write_text("garbage\n")
        (self.mp["session"] / "session.generation").chmod(0o600)
        self.assertEqual(self.main("update", self.account, "--plan"), 4)
        self.assertIn("start counter in the session volume is unclear", self.out)

    def test_tampered_or_resigned_backup(self):
        self.ready()
        [name] = self.published()
        enc = self.backup_dir / self.account / name / "backup.tar.age"
        data = enc.read_bytes()
        enc.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        self.plan_refused("differs from its proof")
        enc.write_bytes(data)
        self.assertEqual(self.main("update", self.account, "--plan"), 0, self.out)
        # a valid signature by an untrusted key
        sig = self.backup_dir / self.account / name / "backup.tar.age.sig"
        good = sig.read_bytes()
        (self.keydir / "allowed_signers").write_text(
            f'whatsapp-mcp-backup namespaces="whatsapp-mcp-backup" ssh-ed25519 {self.keys.other_public}\n')
        self.plan_refused("does not verify")
        self.assertEqual(sig.read_bytes(), good)

    def test_backup_with_other_images(self):
        self.ready()
        self.add_bridge(Image="cd" * 32)
        self.plan_refused("another bridge image")

    def test_damaged_or_foreign_proof(self):
        self.ready()
        d = self.config_dir / "registry" / "backup-proofs" / self.account
        [p] = list(d.iterdir())
        proof = json.loads(p.read_text())
        self.assertNotIn(str(self.keys.public), p.read_text())
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
        for change in ({"instance_id": "f" * 32}, {"generation": proof["generation"] + 1}, {"format_version": 2}):
            with self.subTest(change):
                p.write_text(json.dumps(dict(proof, **change)))
                self.assertEqual(self.main("update", self.account, "--plan"), 4)
        p.write_text("{")
        self.plan_refused("damaged")
        p.write_text(json.dumps(proof))
        (d / ".leftover.tmp").write_text("x")
        self.plan_refused("unexpected file")

    def test_backup_checks_the_counter_and_never_archives_it(self):
        self.counter(5)
        self.assertEqual(self.backup(), 0, self.err)
        _, names = self.members(self.decrypt())
        self.assertFalse([n for n in names if "session.generation" in n or "session.instance" in n])
        [p] = list((self.config_dir / "registry" / "backup-proofs" / self.account).iterdir())
        self.assertEqual(json.loads(p.read_text())["session_generation"], 5)
        (self.mp["session"] / "session.generation").chmod(0o644)  # unsafe counter: no backup
        self.assertNotEqual(self.backup(), 0)
        self.assertEqual(len(self.published()), 1)

    def test_reader_checks_the_counter_file_itself(self):
        self.counter(5)
        (self.mp["session"] / "session.generation").chmod(0o644)
        # the wrapper's own check passes here: only the reader in the container refuses
        with mock.patch.object(registry, "read_generations", return_value=[5]):
            self.assertNotEqual(self.backup(), 0)
        self.assertIn("not a private regular file", self.err)
        self.assertEqual(self.published(), [])

    def test_unregistered_backup_has_no_proof(self):
        other = self.add_account("account-b", "b" * 64 + "\n", index=3, initialised=True, provisioned=True)
        self.assertTrue(other.exists())
        self.assertFalse((self.config_dir / "registry" / "backup-proofs" / "account-b").exists())

    def test_proof_is_not_written_when_the_generation_moved(self):
        real = registry.record_backup_proof

        def moved(pf, ctx, proof):
            real(pf, ctx, dict(proof, generation=proof["generation"] + 1))
        with mock.patch.object(registry, "record_backup_proof", side_effect=moved):
            self.assertEqual(self.backup(), 3)
        self.assertIn("never counts as mandatory backup", self.err)
        self.assertEqual(len(self.published()), 1)
        self.retarget()
        self.plan_refused("no backup proof")


# --------------------------------------------------------------------------
# C: apply
# --------------------------------------------------------------------------

class ApplyTests(UpdateCase):
    def test_apply_replaces_only_the_old_container(self):
        self.ready()
        before = self.files_state()
        generation = self.instance()["generation"]
        calls = len(self.host.calls)
        self.assertEqual(self.main("update", self.account, "--apply"), 0, self.out + self.err)
        self.assertEqual(self.host.bridge_rm, [CID])
        self.assertEqual(self.files_state(), before)  # no database, media or marker touched
        dep = self.deployment()
        self.assertEqual((dep["state"], dep["current"], dep["previous"]), ("idle", self.new_ids, self.old_ids))
        e = self.instance()
        self.assertEqual(e["state"], "active")
        self.assertGreaterEqual(e["generation"], generation)
        self.assertFalse([c for c in self.host.calls[calls:] if os.path.basename(c[0]) == "podman"
                          and c[1] in ("start", "create", "run", "pull", "kill", "stop", "rmi", "volume")
                          and c[1:3] != ["volume", "ls"] and c[1:3] != ["volume", "inspect"]])
        self.assertIn("nothing was started", self.err)
        self.assertIn("applied", self.out)

    def test_start_bridge_uses_only_the_recorded_pair(self):
        self.applied()
        self.host.containers = {}
        self.host._compose = lambda argv: (0, "5.8.1\n") if argv[1:] == ["version", "--short"] else (0, "{}")
        preflight.run_compose(self.ctx(), "start-bridge")
        self.assertEqual(self.host.execs[-1][1]["WA_BRIDGE_IMAGE"], self.new_ids["bridge"])
        # the account file alone never updates: another verified pair is refused
        self.retarget(bridge=self.values["BRIDGE_IMAGE"].replace("222222222222", "111111111111"),
                      mcp=self.values["MCP_IMAGE"].replace("222222222222", "111111111111"))
        with self.assertRaisesRegex(preflight.DeployError, "not the image pair of the last update"):
            preflight.run_compose(self.ctx(), "start-bridge")
        self.host.containers = {}
        self.host.tty = True
        with self.assertRaisesRegex(preflight.DeployError, "not the image pair of the last update"):
            preflight.run_compose(self.ctx(), "pair")
        running = {"Id": "c1", "State": "running", "Labels": {"com.docker.compose.project": "wa-account-a",
                                                               "com.docker.compose.service": "bridge"}}
        self.host.containers[PROJECT_FILTER] = [running]
        self.host.health = {"c1": "healthy"}
        self.host.inspect["c1"] = {"Image": self.old_ids["bridge"][7:]}  # the configured (unrecorded) image
        with self.assertRaisesRegex(preflight.DeployError, "not the image pair of the last update"):
            preflight.run_compose(self.ctx(), "run-mcp")
        self.assertEqual(self.host.execs[-1][1]["WA_BRIDGE_IMAGE"], self.new_ids["bridge"])  # only the first start

    def test_apply_without_a_container(self):
        self.host.containers = {}
        self.host.inspect.pop(CID)
        self.ready()
        self.run_ok("update", "--apply")
        self.assertEqual(self.host.bridge_rm, [])
        self.assertFalse((self.config_dir / "logs").exists())
        self.assertEqual(self.deployment()["current"], self.new_ids)

    def test_apply_rechecks_under_the_lock(self):
        self.ready()
        real = update.assess

        def changed(pf, ctx, kind, resolve):
            a = real(pf, ctx, kind, resolve)
            self.counter(7)  # a start between the checks and the state change
            return a
        with mock.patch.object(update, "assess", side_effect=changed):
            self.assertEqual(self.main("update", self.account, "--apply"), 4)
        self.assertIn("changed meanwhile", self.err)
        self.assertEqual(self.host.bridge_rm, [])
        self.assertEqual(self.instance()["state"], "active")
        self.assertIsNone(self.deployment())

    def test_removal_reverifies_the_container(self):
        self.ready()
        real = update.remove_old

        def started(pf, ctx, container_id):
            self.add_bridge("running")  # started directly with the engine after the checks
            return real(pf, ctx, container_id)
        with mock.patch.object(update, "remove_old", side_effect=started):
            self.assertEqual(self.main("update", self.account, "--apply"), 5)
        self.assertIn("no longer the verified, stopped one", self.err)
        self.assertEqual(self.host.bridge_rm, [])
        self.assertEqual(self.instance()["state"], "updating")

    def test_apply_needs_the_account_lock(self):
        self.ready()
        with preflight.AccountLock(self.ctx()):
            self.assertEqual(self.main("update", self.account, "--apply"), 1)
        self.assertIn("another lifecycle operation", self.err)
        self.assertEqual(self.host.bridge_rm, [])

    def test_no_forbidden_forms(self):
        for args in (["update", self.account, "--force"], ["update", self.account, "--skip-backup"],
                     ["update", self.account, "--apply", "--ignore-generation"], ["rollback", self.account, "--resolve",
                                                                                   "0" * 32],
                     ["update", self.account]):
            with self.subTest(args):
                self.assertEqual(self.main(*args), 2)


# --------------------------------------------------------------------------
# D: rollback
# --------------------------------------------------------------------------

class RollbackTests(UpdateCase):
    def test_rollback_to_the_recorded_previous_pair(self):
        self.applied()
        before = self.files_state()
        self.assertEqual(self.main("rollback", self.account, "--plan"), 4)
        self.assertIn("does not name the recorded previous image pair", self.out)
        self.retarget(bridge="localhost/whatsapp-bridge:111111111111", mcp="localhost/whatsapp-mcp-server:111111111111")
        generation = self.instance()["generation"]
        self.assertEqual(self.main("rollback", self.account, "--plan"), 0, self.out)
        self.run_ok("rollback", "--apply")  # no backup needed: images only
        dep = self.deployment()
        self.assertEqual((dep["current"], dep["previous"]), (self.old_ids, self.new_ids))
        self.assertEqual(self.files_state(), before)  # never a database or media restore
        self.assertGreaterEqual(self.instance()["generation"], generation)  # never reset
        self.assertEqual(self.instance()["state"], "active")

    def test_rollback_refuses_other_schema_or_unfinished_states(self):
        self.applied()
        self.retarget(bridge="localhost/whatsapp-bridge:111111111111", mcp="localhost/whatsapp-mcp-server:111111111111")
        self.old["BRIDGE_IMAGE"]["Labels"][preflight.SCHEMA_LABEL] = "1:whatsmeow-15-8:messages-" + "0" * 64
        self.assertEqual(self.main("rollback", self.account, "--plan"), 4)
        self.assertIn("schema-compat label", self.out)

    def test_rollback_never_lifts_a_quarantine(self):
        self.applied()
        doc = registry.load(preflight, self.ctx())
        doc["instances"][self.iid]["state"] = "quarantined"
        registry.save(preflight, self.ctx(), doc, doc["revision"])
        self.retarget(bridge="localhost/whatsapp-bridge:111111111111", mcp="localhost/whatsapp-mcp-server:111111111111")
        self.assertEqual(self.main("rollback", self.account, "--apply"), 4)
        self.assertEqual(self.instance()["state"], "quarantined")


# --------------------------------------------------------------------------
# E: failure states and recovery
# --------------------------------------------------------------------------

class FailureTests(UpdateCase):
    def interrupted(self):
        self.ready()
        self.host.rm_rc = 1
        self.assertEqual(self.main("update", self.account, "--apply"), 5)
        self.assertIn("stays updating", self.err)
        dep = self.deployment()
        self.assertEqual(dep["state"], "updating")
        self.assertEqual(self.instance()["state"], "updating")
        return dep["operation"]["id"]

    def test_unfinished_update_blocks_every_start(self):
        op = self.interrupted()
        ctx = self.ctx()
        for operation in ("start-bridge", "pair", "run-mcp"):
            with self.subTest(operation), self.assertRaisesRegex(preflight.DeployError, "nothing was started"):
                registry.guard(preflight, ctx, operation)
        self.assertEqual(self.main("update", self.account, "--apply"), 4)
        self.assertEqual(self.main("backup", self.account), 4)
        self.assertEqual(self.main("session", self.account, "--status"), 0)
        self.assertIn(op, self.out)

    def test_resolve_withdraws_when_the_old_container_is_unchanged(self):
        op = self.interrupted()
        self.host.rm_rc = 0
        self.run_ok("update", "--resolve", op)
        self.assertIn("withdrawn", self.out)
        self.assertEqual(self.instance()["state"], "active")
        self.assertIsNone(self.deployment()["current"])
        self.assertEqual(self.host.bridge_rm, [CID])  # resolve itself removed nothing

    def test_resolve_finishes_when_the_old_container_is_gone(self):
        op = self.interrupted()
        self.host.containers = {}
        self.run_ok("update", "--resolve", op)
        self.assertEqual(self.deployment()["current"], self.new_ids)

    def test_resolve_refuses_unclear_containers(self):
        op = self.interrupted()
        self.add_bridge(Image="cd" * 32)
        self.assertEqual(self.main("update", self.account, "--resolve", op), 4)
        self.assertEqual(self.instance()["state"], "updating")
        self.assertEqual(self.main("update", self.account, "--resolve", "0" * 32), 4)
        self.assertEqual(self.main("update", self.account, "--resolve", "xyz"), 2)

    def test_crash_between_the_records_blocks(self):
        self.ready()
        real = registry.save

        def crash(pf, ctx, doc, revision):
            if any(e["state"] == "updating" for e in doc["instances"].values()):
                raise KeyboardInterrupt  # killed after the deployment record was written
            return real(pf, ctx, doc, revision)
        with mock.patch.object(registry, "save", side_effect=crash), self.assertRaises(KeyboardInterrupt):
            self.main("update", self.account, "--apply")
        self.assertEqual(self.deployment()["state"], "updating")
        self.assertEqual(self.instance()["state"], "active")
        with self.assertRaisesRegex(preflight.DeployError, "not finished"):
            registry.guard(preflight, self.ctx(), "start-bridge")
        self.assertEqual(self.host.bridge_rm, [])

    def test_crash_window_can_be_withdrawn(self):
        self.test_crash_between_the_records_blocks()
        op = self.deployment()["operation"]["id"]
        self.run_ok("update", "--resolve", op)
        self.assertIn("withdrawn", self.out)
        self.assertEqual((self.deployment()["state"], self.instance()["state"]), ("idle", "active"))
        registry.guard(preflight, self.ctx(), "start-bridge")
        self.assertEqual(self.host.bridge_rm, [])

    def test_crash_window_with_a_removed_container_stays_blocked(self):
        self.test_crash_between_the_records_blocks()
        op = self.deployment()["operation"]["id"]
        self.host.containers = {}  # removed by someone else: not by this operation
        self.assertEqual(self.main("update", self.account, "--resolve", op), 4)
        self.assertEqual(self.deployment()["state"], "updating")

    def test_damaged_deployment_record_refuses(self):
        self.applied()
        path = self.config_dir / "registry" / "deployments" / f"{self.account}.json"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        path.write_text("{}")
        with self.assertRaisesRegex(preflight.DeployError, "deployment record is invalid"):
            registry.guard(preflight, self.ctx(), "start-bridge")
        self.assertEqual(path.read_text(), "{}")


# --------------------------------------------------------------------------
# F: log export
# --------------------------------------------------------------------------

class LogExportTests(UpdateCase):
    def test_export_keeps_only_listed_fields(self):
        self.applied()
        d = self.config_dir / "logs" / self.account
        [f] = list(d.iterdir())
        self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
        lines = [json.loads(x) for x in f.read_text().splitlines()]
        header, entries = lines[0], lines[1:]
        self.assertEqual((header["format"], header["kept"], header["dropped_lines"]), ("whatsapp-mcp-log-export", 4, 1))
        self.assertEqual(header["dropped_fields"], 3)  # reason with '@', chat, content
        text = f.read_text()
        for secret in ("10000000001", "120000000000000001", "synthetic secret", "raw library text"):
            self.assertNotIn(secret, text)
        self.assertEqual(entries[1]["generation"], 3)
        self.assertEqual(entries[3]["route"], "send")
        self.assertEqual(entries[0]["log_level"], "INFO")
        self.assertEqual(entries[3]["method"], "POST")
        self.assertEqual(self.deployment()["previous"], self.old_ids)

    def test_failed_export_refuses_the_replacement(self):
        self.ready()
        self.host.logs_ok = False
        self.assertEqual(self.main("update", self.account, "--apply"), 1)
        self.assertEqual(self.host.bridge_rm, [])
        self.assertIsNone(self.deployment())
        self.assertEqual(self.instance()["state"], "active")

    def test_oversized_export_refuses(self):
        self.ready()
        self.host.logs = (json.dumps(LOG_LINES[1]).encode() + b"\n") * 200000
        with mock.patch.object(update, "MAX_LOG_OUTPUT", 1 << 16):
            self.assertEqual(self.main("update", self.account, "--apply"), 1)
        self.assertIn("exceeds its limit", self.err)
        self.assertEqual(self.host.bridge_rm, [])

    def test_never_overwrites_and_limits_the_count(self):
        self.ready()
        d = self.config_dir / "logs" / self.account
        d.mkdir(parents=True, mode=0o700)
        os.chmod(self.config_dir / "logs", 0o700)
        with mock.patch.object(update, "MAX_LOG_EXPORTS", 2):
            for i in range(2):
                (d / f"old-{i}.jsonl").write_text("keep")
            self.assertEqual(self.main("update", self.account, "--apply"), 4)
        self.assertEqual(sorted(p.read_text() for p in d.iterdir()), ["keep", "keep"])
        self.assertEqual(self.host.bridge_rm, [])

    def test_sanitise_rules(self):
        kept, counts = update.sanitise(
            b'{"time":"2027-01-01T10:00:00Z","level":"INFO","event":"x","detail":"a/b: c","count":true}\n'
            b'{"time":"bad","level":"INFO","event":"x"}\n'
            b'{"time":"2027-01-01T10:00:00Z","level":"TRACE","event":"x"}\n'
            b'{"time":"2027-01-01T10:00:00Z","level":"INFO","event":"Bad Event"}\n'
            b'[1,2]\n\xff\n')
        self.assertEqual(kept, [{"time": "2027-01-01T10:00:00Z", "level": "INFO", "event": "x", "detail": "a/b: c"}])
        self.assertEqual(counts, {"lines": 6, "dropped_lines": 5, "dropped_fields": 1})

    def test_positive_list_covers_every_bridge_log_key(self):
        """Binding: a new log key in the bridge must be classified here (or it is dropped)."""
        import re
        listed = (update.NAME_FIELDS | update.TEXT_FIELDS | update.INT_FIELDS | update.BOOL_FIELDS
                  | update.ID_FIELDS | set(update.ENUM_FIELDS) | {"time", "level", "event"})
        keys = set()
        for path in (preflight.REPO / "whatsapp-bridge").glob("*.go"):
            if path.name.endswith("_test.go"):
                continue
            src = path.read_text()
            for m in re.finditer(r'appLog\.(Info|Warn|Error|Debug|Log)\(((?:[^()]|\([^()]*\))*)\)', src):
                args = m.group(2)
                if m.group(1) == "Log":  # Log(ctx, level, event, key, value, ...)
                    args = re.sub(r'^[^,]*,[^,]*,\s*"[a-z_]+"', "", args)
                keys.update(re.findall(r',\s*"([a-z_]+)"\s*,', args + ","))
        keys.add("component")
        self.assertGreater(len(keys), 30)
        self.assertEqual(keys - listed, set())


# --------------------------------------------------------------------------
# the bridge's start counter as the registry helper reads it (S1)
# --------------------------------------------------------------------------

class GenerationHelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wa-gen-test-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / "session"
        self.dir.mkdir(mode=0o700)
        self.ids = (os.getuid(), os.getgid())

    def read(self):
        return registry.read_generation_dir(str(self.dir), *self.ids)

    def put(self, data, mode=0o600):
        p = self.dir / "session.generation"
        p.write_bytes(data)
        p.chmod(mode)
        return p

    def test_values(self):
        self.assertEqual(self.read(), "none")
        self.put(b"whatsapp-mcp-session-generation 1 0\n")
        self.assertEqual(self.read(), "0")
        self.put(b"whatsapp-mcp-session-generation 1 4611686018427387903\n")
        self.assertEqual(self.read(), str(2 ** 62 - 1))

    def test_invalid_is_never_repaired(self):
        for data in (b"whatsapp-mcp-session-generation 1 4611686018427387904\n",
                     b"whatsapp-mcp-session-generation 1 01\n", b"whatsapp-mcp-session-generation 2 1\n",
                     b"whatsapp-mcp-session-generation 1 1", b"whatsapp-mcp-session-generation 1 1\n\n", b""):
            with self.subTest(data):
                p = self.put(data)
                self.assertEqual(self.read(), "invalid")
                self.assertEqual(p.read_bytes(), data)
        self.put(b"whatsapp-mcp-session-generation 1 1\n", 0o640)
        self.assertEqual(self.read(), "invalid")

    def test_links_and_leftovers(self):
        p = self.put(b"whatsapp-mcp-session-generation 1 1\n")
        os.link(p, self.dir / "other")
        self.assertEqual(self.read(), "invalid")
        os.unlink(self.dir / "other")
        (self.dir / ".session.generation-1234.tmp").write_bytes(b"x")
        self.assertEqual(self.read(), "invalid")
        os.unlink(self.dir / ".session.generation-1234.tmp")
        os.unlink(p)
        target = self.dir / "target"
        target.write_bytes(b"whatsapp-mcp-session-generation 1 1\n")
        target.chmod(0o600)
        os.symlink("target", p)
        self.assertEqual(self.read(), "invalid")
        self.dir.chmod(0o750)
        self.assertEqual(self.read(), "invalid")

    def test_counter_alone_is_no_session_data(self):
        (self.dir / "session.lock").write_bytes(b"")
        self.assertEqual(registry.read_marker_dir(str(self.dir), *self.ids), "absent lock-only")
        self.put(b"whatsapp-mcp-session-generation 1 1\n")
        self.assertEqual(registry.read_marker_dir(str(self.dir), *self.ids), "absent lock-only")
        (self.dir / "whatsapp.db").write_bytes(b"")
        self.assertEqual(registry.read_marker_dir(str(self.dir), *self.ids), "absent data")
