"""Stage 07.6a.1: every account of a configuration directory needs its own effective token (F2)."""

import contextlib
import hashlib
import importlib.util
import io
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import preflight
import token_check
from tests.support import MAPPED_GID, MAPPED_UID, TOKEN, DeployTestCase

UID = os.getuid()
OWNERS = (UID, UID)
HELPER = str(preflight.HERE / "token_check.py")


def fingerprints(token):
    """Forms of the token and of common fingerprints that must never appear in any output."""
    forms = {token, token.upper()}
    for data in (token, token + "\n"):
        for algo in ("sha256", "sha1", "md5", "sha512"):
            digest = hashlib.new(algo, data.encode()).hexdigest()
            forms |= {digest, digest[:16], digest[:12]}
    return forms


class TokenFileReaderTests(unittest.TestCase):
    """token_check.read_token / compare on real files in a private directory."""

    def setUp(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        import tempfile
        self.dir = Path(tempfile.mkdtemp(prefix="wa-token-test-"))
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.dir)], check=False)
        self.addCleanup(subprocess.run, ["chmod", "-R", "u+rwx", str(self.dir)], check=False)

    def file(self, name, data, mode=0o600):
        p = self.dir / name
        p.write_bytes(data.encode("ascii") if isinstance(data, str) else data)
        p.chmod(mode)
        return str(p)

    def compare(self, *paths, owners=OWNERS):
        return token_check.compare([str(p) for p in paths], owners)

    def test_different_tokens(self):
        a, b = self.file("a", secrets.token_hex(32) + "\n"), self.file("b", secrets.token_hex(32) + "\n")
        self.assertEqual(self.compare(a, b), (["ok", "ok"], []))

    def test_identical_tokens_in_different_files(self):
        t = secrets.token_hex(32)
        self.assertEqual(self.compare(self.file("a", t + "\n"), self.file("b", t + "\n")), (["ok", "ok"], [(0, 1)]))

    def test_with_and_without_the_allowed_newline(self):
        t = secrets.token_hex(32)
        self.assertEqual(self.compare(self.file("a", t + "\n"), self.file("b", t)), (["ok", "ok"], [(0, 1)]))

    def test_case_is_significant(self):
        t = secrets.token_hex(32)
        self.assertEqual(self.compare(self.file("a", t), self.file("b", t.upper())), (["ok", "ok"], []))

    def test_no_other_normalisation(self):
        t = secrets.token_hex(32)
        statuses, pairs = self.compare(self.file("a", t), self.file("b", t + "\n\n"), self.file("c", t + "\r\n"),
                                       self.file("d", " " + t), self.file("e", t + " \n"))
        self.assertEqual((statuses, pairs), (["ok", "invalid", "invalid", "invalid", "invalid"], []))

    def test_three_and_more_accounts(self):
        t, u = secrets.token_hex(32), secrets.token_hex(32)
        paths = [self.file("a", t), self.file("b", secrets.token_hex(32)), self.file("c", t + "\n"),
                 self.file("d", u), self.file("e", u + "\n"), self.file("f", t)]
        self.assertEqual(self.compare(*paths)[1], [(0, 2), (0, 5), (2, 5), (3, 4)])

    def test_invalid_tokens_are_never_compared_as_valid(self):
        for bad in ("short", "a" * 64, "changeme" + secrets.token_hex(16), "ä" + secrets.token_hex(32), ""):
            with self.subTest(bad=bad):
                data = bad.encode("utf-8")
                self.assertEqual(self.compare(self.file("x", data), self.file("y", data)),
                                 (["invalid", "invalid"], []))

    def test_matches_the_bridge_and_mcp_normalisation(self):
        """Same answer as config.py of the MCP server (read_token_file + validate_token)."""
        path = preflight.REPO / "whatsapp-mcp-server" / "config.py"
        spec = importlib.util.spec_from_file_location("wa_mcp_config_for_test", path)
        config = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(config)
        t = secrets.token_hex(32)
        cases = [t, t + "\n", t + "\n\n", t + "\r\n", t.upper(), " " + t, t + "=", t + "==\n", "short\n",
                 "example" + t, "ab" * 32, t + "\x00", (t + "ä").encode("utf-8"), b"\xff" + t.encode()]
        for data in cases:
            with self.subTest(data=repr(data)[:20]):
                p = self.file("x", data)
                try:
                    expected = config.validate_token(config.read_token_file(p), config.ENV_BRIDGE_TOKEN_FILE)
                except config.ConfigError:
                    expected = None
                status, token = token_check.read_token(p, OWNERS)
                self.assertEqual(token.decode() if token is not None else None, expected)
                self.assertEqual(status, "ok" if expected is not None else "invalid")

    def test_unsafe_files(self):
        t = secrets.token_hex(32) + "\n"
        good = self.file("good", t)
        os.symlink(good, self.dir / "link")
        os.link(self.file("hard", t), self.dir / "hard2")
        os.mkfifo(self.dir / "fifo", 0o600)
        (self.dir / "sub").mkdir(mode=0o700)
        self.file("sub/token", t)
        os.symlink(self.dir / "sub", self.dir / "linkdir")
        cases = {
            "link": "symlink", "hard": "links", "hard2": "links", "fifo": "not_regular", "nothing": "missing",
            "absent/token": "missing", "linkdir/token": "path", "good/token": "path", "sub": "not_regular",
        }
        for name, status in cases.items():
            with self.subTest(name=name):
                self.assertEqual(token_check.read_token(str(self.dir / name), OWNERS), (status, None))
        self.assertEqual(token_check.read_token(self.file("big", "a" * 1025), OWNERS), ("size", None))
        self.assertEqual(token_check.read_token(self.file("group", t, 0o640), OWNERS), ("mode", None))
        self.assertEqual(token_check.read_token(self.file("other", t, 0o604), OWNERS), ("mode", None))
        self.assertEqual(token_check.read_token(good, (UID + 1, UID + 2)), ("owner", None))
        self.assertEqual(token_check.read_token(good, OWNERS)[0], "ok")
        for bad in ("relative/token", str(self.dir) + "/./good", str(self.dir) + "//good", "/"):
            self.assertEqual(token_check.read_token(bad, OWNERS), ("path", None))

    @unittest.skipIf(os.getuid() == 0, "root reads every file")
    def test_unreadable_file(self):
        p = self.file("locked", secrets.token_hex(32), 0o000)
        self.assertEqual(token_check.read_token(p, OWNERS), ("unreadable", None))

    def test_replaced_between_check_and_open(self):
        a, b = self.file("a", secrets.token_hex(32)), self.file("b", secrets.token_hex(32))
        real_stat = os.stat
        with mock.patch.object(token_check.os, "stat", lambda name, **kw: real_stat(b, follow_symlinks=False)):
            self.assertEqual(token_check.read_token(a, OWNERS), ("replaced", None))

    def test_verdict_format_and_strict_parser(self):
        self.assertEqual(token_check.format_verdict(["ok", "missing", "ok"], [(0, 2)]), "S ok\nS missing\nS ok\nD 0 2\nend\n")
        self.assertEqual(token_check.parse_verdict("S ok\nS missing\nS ok\nD 0 2\nend\n", 3),
                         (["ok", "missing", "ok"], [(0, 2)]))
        digest = hashlib.sha256(b"x").hexdigest()
        for bad in ("", "S ok\nS ok\n", "S ok\nS ok\nend", "S ok\nend\n", "S ok\nS ok\nS ok\nend\n",
                    "S ok\nS nope\nend\n", "S ok\nS ok\nD 1 0\nend\n", "S ok\nS ok\nD 0 0\nend\n",
                    "S ok\nS missing\nD 0 1\nend\n", "S ok\nS ok\nD 0 2\nend\n", "S ok\nS ok\nD 0 1\nD 0 1\nend\n",
                    f"S ok\nS ok\nD 0 1 {digest}\nend\n", f"S ok\nS ok\n{digest}\nend\n", "S ok\nS ok\nend\nx\n",
                    "S ok\nS ok\nD 00 1\nend\n"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    token_check.parse_verdict(bad, 2)

    def test_helper_prints_only_the_verdict(self):
        t = secrets.token_hex(32)
        a, b, c = self.file("a", t + "\n"), self.file("b", t), self.file("c", secrets.token_hex(32))
        r = subprocess.run([sys.executable, "-I", "-B", HELPER, "helper", str(UID), str(UID), "--", a, b, c],
                           capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}, timeout=30)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "S ok\nS ok\nS ok\nD 0 1\nend\n", ""))
        for bad in ([], ["helper"], ["helper", "0", "10001", a], ["helper", "x", "1", "--", a],
                    ["helper", "0", "1", "--"], ["other"]):
            r = subprocess.run([sys.executable, "-I", "-B", HELPER, *bad], capture_output=True, text=True,
                               env={"PATH": "/usr/bin:/bin"}, timeout=30)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual((r.stdout, r.stderr), ("", ""))


class UniquenessOperationTests(DeployTestCase):
    """The check in validate, start-bridge, pair, run-mcp and init (synthetic host)."""

    def setUp(self):
        super().setUp()
        self.provision()
        self.register_session()
        self.fake_socket()
        self.addCleanup(setattr, preflight, "TOKEN_LOCK_WAIT", preflight.TOKEN_LOCK_WAIT)
        preflight.TOKEN_LOCK_WAIT = 0.3

    def unprovision(self):
        """Back to the state before init-account (as left by DeployTestCase.setUp)."""
        shutil.rmtree(self.root / "volumes")
        (self.data / "uploads").rmdir()
        self.host.volumes, self.host.owner, self.host.networks = {}, {}, []

    def run_op(self, operation):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = preflight.main(["compose", self.account, operation], self.host)
        return rc, out.getvalue(), err.getvalue()

    def init(self, plan=False):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = preflight.main(["init", self.account] + (["--plan"] if plan else []), self.host)
        return rc, out.getvalue(), err.getvalue()

    def assert_clean(self, *texts):
        """No token and no fingerprint of any account in the outputs or helper answers."""
        tokens = [TOKEN] + [p.read_text().rstrip("\n") for p in (self.root / "data").glob("*/secrets/bridge_token")
                            if p.is_file() and not p.is_symlink() and os.access(p, os.R_OK)]
        helper = [x for run in self.host.token_runs for x in (run[2], run[3])]
        for text in [*texts, *helper]:
            for token in tokens:
                for form in fingerprints(token):
                    self.assertNotIn(form, text)
        for run in self.host.token_runs:
            self.assertEqual(run[3], "")  # the helper writes nothing to stderr

    def test_different_tokens_pass(self):
        self.add_account("account-b", secrets.token_hex(32) + "\n", initialised=True, provisioned=True)
        self.add_account("account-c", secrets.token_hex(32), index=2)
        rc, out, err = self.run_op("validate")
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(self.host.token_runs), 1)
        argv = self.host.token_runs[0][0]
        self.assertEqual(argv[:9], ["unshare", "/usr/bin/python3", "-I", "-B", HELPER, "helper", "0", "10001", "--"])
        self.assertEqual(argv[9:], [str(self.token), str(self.root / "data/account-b/secrets/bridge_token"),
                                    str(self.root / "data/account-c/secrets/bridge_token")])
        self.assertTrue(self.host.token_runs[0][4], "token lock not held during the comparison")
        self.assertFalse(self.host.token_lock_held())

    def test_single_account_needs_no_comparison(self):
        rc, _, err = self.run_op("validate")
        self.assertEqual((rc, self.host.token_runs), (0, []), err)

    def test_identical_token_in_another_file_is_refused(self):
        self.add_account("account-b", TOKEN + "\n", initialised=True, provisioned=True)
        for operation in ("validate", "start-bridge", "run-mcp", "pair"):
            with self.subTest(operation=operation):
                rc, out, err = self.run_op(operation)
                self.assertEqual(rc, 1)
                self.assertIn("TOKEN_FILE contains the same token as the token file of account account-b", err)
                self.assertEqual(self.host.execs, [])
                self.assert_clean(out, err)

    def test_identical_effective_token_without_newline_is_refused(self):
        self.add_account("account-b", TOKEN, initialised=True)
        rc, out, err = self.run_op("validate")
        self.assertEqual(rc, 1)
        self.assertIn("same token as the token file of account account-b", err)
        self.assert_clean(out, err)

    def test_other_case_is_another_token(self):
        self.add_account("account-b", TOKEN.upper(), initialised=True)
        rc, _, err = self.run_op("validate")
        self.assertEqual(rc, 0, err)

    def test_duplicate_between_two_other_accounts_is_refused(self):
        t = secrets.token_hex(32)
        self.add_account("account-b", t, initialised=True)
        self.add_account("account-c", t + "\n", index=2)
        self.add_account("account-d", secrets.token_hex(32), index=3)
        rc, out, err = self.run_op("validate")
        self.assertEqual(rc, 1)
        self.assertIn("accounts account-b and account-c use the same token", err)
        self.assertNotIn("account-d", err)
        self.assert_clean(out, err)

    def test_duplicate_with_a_stopped_or_unpaired_account(self):
        self.add_account("account-b", TOKEN, initialised=True, provisioned=True)
        self.host.containers[f"label=com.docker.compose.project=wa-account-b"] = [
            {"Id": "b1", "State": "exited", "Labels": {"com.docker.compose.project": "wa-account-b",
                                                         "com.docker.compose.service": "bridge"}}]
        rc, _, err = self.run_op("start-bridge")  # stopped account-b
        self.assertEqual(rc, 1)
        self.assertIn("account-b", err)
        self.host.containers = {}
        rc, _, err = self.run_op("start-bridge")  # never paired, no container
        self.assertEqual(rc, 1)
        self.assertIn("account-b", err)
        self.assertEqual(self.host.execs, [])

    def test_account_that_was_never_initialised_has_no_token_yet(self):
        self.add_account("account-b", None)
        rc, _, err = self.run_op("validate")
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(self.host.token_runs), 1)

    def test_missing_token_of_an_initialised_account_is_refused(self):
        for how in ("volume", "network", "upload"):
            with self.subTest(how=how):
                self.host.token_runs.clear()
                name = f"account-{how}"
                self.add_account(name, None, index=4 + len(how), initialised=how == "volume")
                if how == "network":
                    self.host.networks.append(dict(self.own_network("backend"), name=f"wa-{name}-backend", subnets=[
                        {"subnet": f"172.31.{208 + 2 * len(how)}.0/28", "gateway": f"172.31.{208 + 2 * len(how)}.1"}],
                        labels={"ch.klf.whatsapp-mcp.account": name, "ch.klf.whatsapp-mcp.network": "backend",
                                "ch.klf.whatsapp-mcp.managed-by": "init-account"}))
                if how == "upload":
                    (self.root / "data" / name / "uploads").mkdir(mode=0o700)
                rc, _, err = self.run_op("validate")
                self.assertEqual(rc, 1)
                self.assertIn(f"the token file of account {name} does not exist although the account is "
                              "initialised", err)
                (self.config_dir / "accounts" / f"{name}.conf").unlink()

    def test_unverifiable_token_files_are_refused(self):
        other = self.add_account("account-b", secrets.token_hex(32), initialised=True)
        t = secrets.token_hex(32)
        target = self.root / "elsewhere"
        target.write_text(t)
        target.chmod(0o600)

        def symlink():
            other.unlink()
            other.symlink_to(target)

        def hardlink():
            other.unlink()
            os.link(target, other)

        def fifo():
            other.unlink()
            os.mkfifo(other, 0o600)

        cases = {
            "invalid": (lambda: other.write_text("changeme-changeme-changeme-changeme"), "does not contain a valid token"),
            "symlink": (symlink, "is a symlink"),
            "hardlink": (hardlink, "has additional hard links"),
            "fifo": (fifo, "is not a regular file"),
            "mode": (lambda: other.chmod(0o640), "is accessible to group or others"),
            "big": (lambda: other.write_text("a" * 2000), "is larger than 1024 bytes"),
        }
        if os.getuid() != 0:
            cases["unreadable"] = (lambda: other.chmod(0o000), "cannot be read")
        for name, (change, reason) in cases.items():
            with self.subTest(case=name):
                if other.is_symlink() or other.exists() or os.path.lexists(other):
                    other.unlink()
                other.write_text(secrets.token_hex(32))
                other.chmod(0o600)
                change()
                rc, out, err = self.run_op("validate")
                self.assertEqual(rc, 1)
                self.assertIn(f"the token file of account account-b {reason}; token uniqueness cannot be verified", err)
                self.assert_clean(out, err)
        other.unlink()

    def test_wrong_owner_is_refused(self):
        self.add_account("account-b", secrets.token_hex(32), initialised=True)
        self.host.token_owners = (UID + 7, UID + 8)
        rc, _, err = self.run_op("validate")
        self.assertEqual(rc, 1)
        self.assertIn("not owned by the operator or by container UID 10001", err)

    def test_helper_failures_deny(self):
        self.add_account("account-b", secrets.token_hex(32), initialised=True)
        digest = hashlib.sha256(TOKEN.encode()).hexdigest()
        for result, reason in (((1, ""), "could not be run"), ((0, ""), "unexpected answer"),
                               ((0, "S ok\nend\n"), "unexpected answer"), ((0, f"S ok\nS ok\n{digest}\nend\n"),
                                                                            "unexpected answer"),
                               ((125, "S ok\nS ok\nend\n"), "could not be run")):
            with self.subTest(result=result):
                self.host.token_result = result
                rc, out, err = self.run_op("start-bridge")
                self.assertEqual(rc, 1)
                self.assertIn(reason, err)
                self.assertNotIn(digest, err)
                self.assertEqual(self.host.execs, [])

    def test_uid_mapping_failure_denies_before_the_comparison(self):
        self.add_account("account-b", secrets.token_hex(32), initialised=True)
        self.host.uid_map = "0 1000 1\n"
        rc, _, err = self.run_op("validate")
        self.assertEqual(rc, 1)
        self.assertIn("not mapped", err)
        self.assertEqual(self.host.token_runs, [])

    def test_inventory_failure_during_the_check_denies(self):
        self.add_account("account-b", None)
        original = self.host._runtime
        self.host._runtime = lambda args: (1, "") if args[:2] == ["volume", "ls"] else original(args)
        rc, _, err = self.run_op("validate")
        self.assertEqual(rc, 1)
        self.assertIn("volume inventory failed", err)

    def test_mixed_runtimes_deny(self):
        self.add_account("account-b", secrets.token_hex(32))
        path = self.config_dir / "accounts" / "account-b.conf"
        path.write_text(path.read_text().replace("RUNTIME=podman", "RUNTIME=docker")
                        + "DOCKER_ENDPOINT=unix:///run/docker.sock\n")
        rc, _, err = self.run_op("validate")
        self.assertEqual(rc, 1)
        self.assertIn("another RUNTIME", err)

    def test_stop_bridge_and_status_stay_available(self):
        self.add_account("account-b", TOKEN, initialised=True, provisioned=True)
        self.host.containers["label=com.docker.compose.project=wa-account-a"] = [
            {"Id": "c1", "State": "running", "Labels": {"com.docker.compose.project": "wa-account-a",
                                                          "com.docker.compose.service": "bridge"}}]
        self.host.health["c1"] = "healthy"
        rc, out, err = self.run_op("status")
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("bridge\trunning\thealth=healthy", out)
        rc, _, err = self.run_op("stop-bridge")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.host.execs[-1][0][-2:], ["stop", "bridge"])
        self.assertEqual(self.host.token_runs, [])

    def test_lock_busy_denies_and_releases_everything(self):
        self.add_account("account-b", secrets.token_hex(32), initialised=True)
        held = preflight.AccountLock(self.ctx(), "_tokens", "busy")
        try:
            t0 = time.monotonic()
            rc, _, err = self.run_op("start-bridge")
            self.assertGreaterEqual(time.monotonic() - t0, 0.3)
            self.assertEqual(rc, 1)
            self.assertIn("token check of another operation is still running", err)
            self.assertEqual((self.host.token_runs, self.host.execs), ([], []))
        finally:
            held.release()
        for name in ("account-a", "_tokens"):  # nothing left locked
            preflight.AccountLock(self.ctx(), name, "still locked").release()

    def test_short_lock_of_another_operation_is_waited_for(self):
        self.add_account("account-b", secrets.token_hex(32), initialised=True)
        preflight.TOKEN_LOCK_WAIT = 5
        held = preflight.AccountLock(self.ctx(), "_tokens", "busy")
        timer = threading.Timer(0.3, held.release)
        timer.start()
        self.addCleanup(timer.cancel)
        rc, _, err = self.run_op("validate")
        self.assertEqual(rc, 0, err)

    def test_token_lock_is_released_before_compose_runs(self):
        self.add_account("account-b", secrets.token_hex(32), initialised=True)
        rc, _, err = self.run_op("start-bridge")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.host.exec_token_lock, [False])
        self.assertTrue(self.host.token_runs[0][4])
        _, _, fds = self.host.execs[0]
        self.assertEqual(len(fds), 1)  # only the account lock is handed to Compose

    def test_accounts_are_not_serialised_by_each_other(self):
        """The account lock of another account does not block; the token lock is short."""
        self.add_account("account-b", secrets.token_hex(32), initialised=True)
        paths = self.paths()
        other = preflight.Context(self.host, paths, preflight.load_account(self.host, paths, "account-b"))
        held = preflight.AccountLock(other)  # e.g. account-b in a long pair session
        self.addCleanup(held.release)
        rc, _, err = self.run_op("start-bridge")
        self.assertEqual(rc, 0, err)
        self.assertFalse(self.host.token_lock_held())

    def test_init_plan_and_init_refuse_a_duplicate_before_any_change(self):
        self.unprovision()
        self.add_account("account-b", TOKEN + "\n")  # configured, not yet initialised: still compared
        for plan in (True, False):
            with self.subTest(plan=plan):
                rc, out, err = self.init(plan)
                self.assertEqual(rc, 1)
                self.assertIn("same token as the token file of account account-b", err)
                self.assertNotIn("do:", out)
                self.assertEqual([c for c in self.host.calls if c[1:3] in (["volume", "create"], ["network", "create"])], [])
                self.assertEqual(self.host.lstat(str(self.token)).st_uid, UID)  # owner never changed
                self.assert_clean(out, err)

    def test_init_rechecks_right_before_the_token_owner_is_changed(self):
        self.unprovision()
        other = self.add_account("account-b", secrets.token_hex(32), index=2)
        original = preflight.set_owner_in_namespace
        changes = []

        def set_owner(host, cfg, path, kind, mode):
            if kind == "dir" and not changes:
                other.write_text(TOKEN)  # an external write between plan and provisioning
            changes.append(kind)
            return original(host, cfg, path, kind, mode)
        with mock.patch.object(preflight, "set_owner_in_namespace", set_owner):
            rc, out, err = self.init()
        self.assertEqual(rc, 1)
        self.assertIn("set TOKEN_FILE to container UID/GID 10001, mode 0400: TOKEN_FILE contains the same token", err)
        self.assertNotIn("file", changes)
        self.assertEqual(self.host.lstat(str(self.token)).st_uid, UID)
        self.assertTrue(all(run[4] for run in self.host.token_runs))
        self.assert_clean(out, err)

    def test_init_provisions_under_the_token_lock_and_verifies(self):
        self.unprovision()
        self.add_account("account-b", secrets.token_hex(32), initialised=True, provisioned=True)
        held_at_chown = []
        original = preflight.set_owner_in_namespace

        def set_owner(host, cfg, path, kind, mode):
            if kind == "file":
                held_at_chown.append(self.host.token_lock_held())
            return original(host, cfg, path, kind, mode)
        with mock.patch.object(preflight, "set_owner_in_namespace", set_owner):
            rc, out, err = self.init()
        self.assertEqual(rc, 0, err)
        self.assertEqual(held_at_chown, [True])
        self.assertEqual(len(self.host.token_runs), 3)  # plan, right before the owner change, final check
        st = self.host.lstat(str(self.token))
        self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o777), (MAPPED_UID, MAPPED_GID, 0o400))
        self.assertFalse(self.host.token_lock_held())

    def test_init_with_the_token_lock_held_elsewhere_ends_cleanly(self):
        """Lock order _init, account, _tokens: a busy token lock ends init with an error
        after the wait, never in a deadlock, and every lock is released."""
        self.add_account("account-b", secrets.token_hex(32), initialised=True)
        held = preflight.AccountLock(self.ctx(), "_tokens", "busy")
        try:
            rc, _, err = self.init(plan=True)
            self.assertEqual(rc, 1)
            self.assertIn("token check of another operation", err)
        finally:
            held.release()
        for name in ("_init", "account-a", "_tokens"):
            preflight.AccountLock(self.ctx(), name, "still locked").release()

    def test_parallel_initialisations_with_the_same_token(self):
        """Two inits at the same time: one is refused by the init lock, the other by the token check;
        no token file is provisioned."""
        self.unprovision()
        other = self.add_account("account-b", TOKEN, index=2)
        gate = threading.Event()
        self.host.token_hook = lambda: gate.wait(2)
        results, lines = {}, []

        def run(account):
            results[account] = preflight.main(["init", account], self.host)
        threads = [threading.Thread(target=run, args=(a,)) for a in ("account-a", "account-b")]
        with mock.patch.object(preflight, "eprint", lambda *parts: lines.append(" ".join(map(str, parts)))), \
                contextlib.redirect_stdout(io.StringIO()):
            for t in threads:
                t.start()
            time.sleep(0.3)
            gate.set()
            for t in threads:
                t.join(10)
        self.assertEqual(sorted(results.values()), [1, 1])
        texts = " ".join(lines)
        self.assertIn("another account initialisation is running", texts)
        self.assertIn("same token", texts)
        for path in (self.token, other):
            self.assertEqual(self.host.lstat(str(path)).st_uid, UID)

    def test_docker_compares_readable_files_in_process(self):
        self.values.update(RUNTIME="docker", DOCKER_ENDPOINT="unix:///run/docker.sock")
        self.write_config()
        other = self.add_account("account-b", TOKEN)  # copies RUNTIME and DOCKER_ENDPOINT
        ctx = self.ctx()
        others = preflight.load_other_accounts(self.host, ctx.paths, "account-a")
        problems = preflight.token_uniqueness_problems(ctx, others, [])
        self.assertEqual(len(problems), 1)
        self.assertIn("same token as the token file of account account-b", problems[0])
        other.write_text(secrets.token_hex(32))
        self.assertEqual(preflight.token_uniqueness_problems(ctx, others, []), [])
        if os.getuid() != 0:
            other.chmod(0o000)
            problems = preflight.token_uniqueness_problems(ctx, others, [])
            self.assertIn("with RUNTIME=docker token uniqueness can only be verified", problems[0])
        self.assertEqual(self.host.token_runs, [])  # no helper, no user namespace
        for p in problems:
            for form in fingerprints(TOKEN):
                self.assertNotIn(form, p)


if __name__ == "__main__":
    unittest.main()
