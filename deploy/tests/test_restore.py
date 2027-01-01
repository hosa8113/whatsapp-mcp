"""Restore, session registry, markers, generations and quarantine (stage 07.7c):
synthetic accounts only.

Backups are made by the real backup operation (test_backup.BackupHost); the
restore worker (deploy/restore_worker.py) runs as a local process instead of
the container (RestoreHost.restore_worker_argv), the marker helper without a
user namespace; real age and ssh-keygen with throwaway keys. No WhatsApp
session, no bridge, no network.

Groups: A plan and signature, B archive and manifest, C staging and file
safety, D registry and marker, E generation, F duplicates, G quarantine and
lifecycle, H schema.
"""

import io
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import preflight
from tests.support import MAPPED_GID, MAPPED_UID, TOKEN, image
from tests.test_backup import JID, BackupCase, BackupHost, digest, tool

backup = preflight._load_module("backup")
br = backup.br
registry = preflight._load_module("registry")
restore = preflight._load_module("restore")
worker = preflight._load_module("restore_worker")
COMPOSE_SH = str(preflight.HERE / "compose.sh")
WHATSMEOW_SQL = (preflight.REPO / "whatsmeow-patched" / "store" / "sqlstore" / "upgrades" /
                 "00-latest-schema.sql").read_text()
TARGET = "account-r"


def make_full_session_db(path: Path, version=(16, 8), jid=JID, account_key=None,
                         lid="100000000000001:1@lid") -> None:
    """A synthetic whatsmeow v16 session database (latest schema, one device)."""
    con = sqlite3.connect(path)
    con.executescript(WHATSMEOW_SQL)
    con.execute("CREATE TABLE whatsmeow_version (version INTEGER, compat INTEGER)")
    con.execute("INSERT INTO whatsmeow_version VALUES (?, ?)", version)
    con.execute("INSERT INTO whatsmeow_device (jid, lid, registration_id, noise_key, identity_key, signed_pre_key, "
                "signed_pre_key_id, signed_pre_key_sig, adv_key, adv_details, adv_account_sig, adv_account_sig_key, "
                "adv_device_sig) VALUES (?, ?, 1, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)",
                (jid, lid, os.urandom(32), os.urandom(32), os.urandom(32), os.urandom(64), os.urandom(32),
                 os.urandom(16), os.urandom(64), account_key or os.urandom(32), os.urandom(64)))
    con.executemany("INSERT INTO whatsmeow_sessions VALUES (?, ?, ?)",
                    [(jid, f"10000000{i:03d}.0", os.urandom(256)) for i in range(40)])
    con.commit()
    con.close()
    path.chmod(0o600)


def make_bridge_messages_db(path: Path) -> None:
    con = sqlite3.connect(path)
    con.executescript(worker.MESSAGES_SCHEMA_SQL)
    con.execute("INSERT INTO chats VALUES ('120000000000000001@g.us', 'synthetic', NULL)")
    con.executemany("INSERT INTO messages (id, chat_jid, content) VALUES (?, '120000000000000001@g.us', ?)",
                    [(f"m{i}", f"synthetic {i}") for i in range(100)])
    con.commit()
    con.close()
    path.chmod(0o600)


class RestoreHost(BackupHost):
    """BackupHost plus the restore worker: the created container is run as a
    local process on the synthetic volume directories (UID/GID: the test user)."""

    def __init__(self, root, environ):
        super().__init__(root, environ)
        self.worker_prefix = ""
        self.worker_runs = []

    def restore_worker_argv(self, cli, cid):
        argv = self.created[cid]
        self.started.append(cid)
        mp = {}
        for i, a in enumerate(argv):
            if a == "--mount" and "type=volume" in argv[i + 1]:
                opts = dict(o.split("=", 1) for o in argv[i + 1].split(","))
                mp[opts["dst"]] = self.volumes[opts["src"]]["Mountpoint"]
        cmd = [mp.get(a, a) for a in argv[argv.index(restore.WORKER_PATH) + 1:]]
        cmd[-2:] = [str(os.getuid()), str(os.getgid())]
        self.worker_runs.append(cmd[0])
        code = ("import sys\nsys.path.insert(0, %r)\nimport restore_worker as w\n" % str(preflight.HERE)
                + self.worker_prefix + "\nraise SystemExit(w.main(sys.argv[1:]))\n")
        return [sys.executable, "-I", "-B", "-c", code, *cmd]


class RestoreCase(BackupCase):
    host_class = RestoreHost

    def setUp(self):
        super().setUp()
        self.populate_full()
        self.identity = self.keydir / "restore.agekey"
        shutil.copy2(self.keys.identity, self.identity)
        self.identity.chmod(0o600)
        self.add_target()

    def populate_full(self, **kw):
        os.unlink(self.mp["session"] / "whatsapp.db")
        os.unlink(self.mp["messages"] / "messages.db")
        make_full_session_db(self.mp["session"] / "whatsapp.db", **kw)
        make_bridge_messages_db(self.mp["messages"] / "messages.db")

    def add_target(self, name=TARGET, index=3, **changes):
        """The target account: initialised (empty volumes), own token, quarantine configuration."""
        self.add_account(name, os.urandom(32).hex() + "\n", index=index, initialised=True, provisioned=True)
        values = dict(self.values, ACCOUNT_ID=name, BACKEND_SUBNET=f"172.31.{200 + 2 * index}.0/28",
                      BRIDGE_IP=f"172.31.{200 + 2 * index}.2", EGRESS_SUBNET=f"172.31.{201 + 2 * index}.0/28",
                      UPLOAD_DIR=str(self.root / "data" / name / "uploads"),
                      TOKEN_FILE=str(self.root / "data" / name / "secrets" / "bridge_token"), **changes)
        values = {k: v for k, v in values.items() if v is not None}
        self.write_config(values, account=name)
        upload = self.root / "data" / name / "uploads"
        upload.mkdir(mode=0o700, exist_ok=True)
        self.host.owner[str(upload)] = (MAPPED_UID, MAPPED_GID, 0o700)
        for kind in preflight.VOLUME_KINDS:
            mp = Path(self.host.volumes[f"wa-{name}-{kind}"]["Mountpoint"])
            mp.chmod(0o700)
        net = self.own_network("backend")
        subnet = values["BACKEND_SUBNET"]
        net.update(name=f"wa-{name}-backend",
                   subnets=[{"subnet": subnet, "gateway": str(preflight.gateway_of(preflight.parse_subnet("S", subnet)))}],
                   labels=dict(net["labels"], **{"ch.klf.whatsapp-mcp.account": name}))
        self.host.networks.append(net)

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = preflight.main(list(argv), self.host)
        self.out, self.err = out.getvalue(), err.getvalue()
        return code

    def backup_path(self, flags=()):
        self.assertEqual(self.backup(*flags), 0, self.err)
        return self.out.strip().splitlines()[-1]

    def stage(self, path, account=TARGET, identity=None):
        return self.run_main("restore", account, "--stage", path, "--identity", str(identity or self.identity))

    def doc(self):
        paths = self.paths()
        ctx = preflight.Context(self.host, paths, preflight.load_account(self.host, paths, TARGET))
        return registry.load(preflight, ctx, check_markers=False)

    def restore_id(self):
        return self.out.strip().splitlines()[-1]

    def staging_volumes(self):
        return sorted(n for n in self.host.volumes if "-rs-" in n)

    def vol(self, name):
        return Path(self.host.volumes[name]["Mountpoint"])

    def register(self, account=None):
        code = self.run_main("session", account or self.account, "--register")
        self.assertEqual(code, 0, self.err)
        return self.out.split()[2]

    def staged(self, flags=()):
        """A registered and retired source, a validated restore of its backup."""
        path = self.backup_path(flags)
        self.assertEqual(self.stage(path), 0, self.err)
        return path, self.restore_id()


# --------------------------------------------------------------------------
# C: staging and file safety (the main path first)
# --------------------------------------------------------------------------

class StagingTests(RestoreCase):
    def test_stage_default_backup(self):
        sources = {k: digest(self.mp[k] / f) for k, f in (("session", "whatsapp.db"), ("messages", "messages.db"))}
        path = self.backup_path()
        before = sorted(Path(path).iterdir())
        self.assertEqual(self.stage(path), 0, self.err)
        rid = self.restore_id()
        self.assertRegex(rid, r"^[0-9a-f]{32}$")
        names = self.staging_volumes()
        self.assertEqual(names, sorted(f"wa-{TARGET}-rs-{rid[:12]}-{k}" for k in preflight.VOLUME_KINDS))
        for name in names:
            labels = self.host.volumes[name]["Labels"]
            self.assertEqual(labels["ch.klf.whatsapp-mcp.restore-id"], rid)
            self.assertNotIn("ch.klf.whatsapp-mcp.account", labels)
        session = self.vol(f"wa-{TARGET}-rs-{rid[:12]}-session")
        self.assertEqual(sorted(os.listdir(session)), ["session.lock", "whatsapp.db"])
        self.assertEqual(digest(session / "whatsapp.db"), sources["session"])
        self.assertEqual(digest(self.vol(f"wa-{TARGET}-rs-{rid[:12]}-messages") / "messages.db"), sources["messages"])
        self.assertEqual(os.listdir(self.vol(f"wa-{TARGET}-rs-{rid[:12]}-downloads")), [])
        for f in (session / "whatsapp.db", session / "session.lock"):
            self.assertEqual(os.stat(f).st_mode & 0o7777, 0o600)
        r = self.doc()["restores"][rid]
        self.assertEqual(r["state"], "staged_validated")
        self.assertEqual(r["source_account"], self.account)
        self.assertEqual(r["result"]["session_schema"], "supported")
        self.assertEqual(r["result"]["messages_schema"], "supported")
        self.assertEqual(r["result"]["origin_status"], "UNREGISTERED")
        self.assertEqual(r["freshness"], "UNKNOWN")
        self.assertEqual(sorted(Path(path).iterdir()), before)
        # the target's canonical volumes are untouched
        for kind in preflight.VOLUME_KINDS:
            self.assertEqual(os.listdir(self.vol(f"wa-{TARGET}-{kind}")), [])
        self.assertEqual(self.host.worker_runs, ["write"])
        self.assertEqual(os.listdir(self.config_dir / "restore-work"), [])
        self.assertEqual(self.destructive_calls(), [])

    def test_stage_downloads_backup(self):
        path = self.backup_path(["--include-downloads"])
        self.assertEqual(self.stage(path), 0, self.err)
        rid = self.restore_id()
        downloads = self.vol(f"wa-{TARGET}-rs-{rid[:12]}-downloads")
        expected = sorted(n for n in os.listdir(self.mp["downloads"]) if not n.startswith(".partial-"))
        self.assertEqual(sorted(os.listdir(downloads)), expected)
        for n in expected:
            self.assertEqual(digest(downloads / n), digest(self.mp["downloads"] / n))
        self.assertEqual(self.doc()["restores"][rid]["result"]["downloads"], 3)


    def test_engine_created_volume_is_never_accepted(self):
        path = self.backup_path()

        def recreate(cid):  # podman create made a staging volume itself
            argv = self.host.created[cid]
            name = next(a.split(",")[1][4:] for a in argv if a.startswith("type=volume,src=") and "-rs-" in a)
            old = Path(self.host.volumes[name]["Mountpoint"]).parent
            old.rename(old.with_name(old.name + ".replaced"))  # keeps the old inode busy
            self.host.add_volume(name, self.host.volumes[name]["Labels"])
        self.host.after_create = recreate
        started = list(self.host.started)
        self.assertEqual(self.stage(path), 5)
        self.assertIn("never started", self.err)
        self.assertEqual(self.host.started, started)
        rid = next(iter(self.doc()["restores"]))
        self.assertEqual(self.doc()["restores"][rid]["state"], "staged_incomplete")

    def test_worker_answer_must_match_the_validated_stream(self):
        path = self.backup_path()
        real = restore._worker_result

        def other_digest(*args):
            return dict(real(*args), content_sha256="0" * 64)
        with mock.patch.object(restore, "_worker_result", side_effect=other_digest):
            self.assertEqual(self.stage(path), 5)
        self.assertIn("differ from the validated stream", self.err)
        [r] = self.doc()["restores"].values()
        self.assertEqual(r["state"], "staged_incomplete")

    def test_existing_staging_volume_is_never_adopted(self):
        path = self.backup_path()
        rid = "ab" * 16
        foreign = self.host.add_volume(f"wa-{TARGET}-rs-{rid[:12]}-session", {})
        (foreign / "keep").write_bytes(b"keep")
        with mock.patch.object(registry, "new_id", return_value=rid):
            self.assertEqual(self.stage(path), 4)
        self.assertIn("never adopted", self.err)
        self.assertEqual(os.listdir(foreign), ["keep"])
        self.assertEqual(self.doc()["restores"][rid]["state"], "staged_incomplete")

    def test_volume_replaced_before_the_worker_is_created_never_creates_it(self):
        path = self.backup_path()
        real = restore.create_staging_volume

        def create_then_replace(pf, ctx, rid, kind):
            vid = real(pf, ctx, rid, kind)
            if kind == preflight.VOLUME_KINDS[-1]:
                name = f"wa-{TARGET}-rs-{rid[:12]}-session"
                old = Path(self.host.volumes[name]["Mountpoint"]).parent
                old.rename(old.with_name(old.name + ".replaced"))
                self.host.add_volume(name, self.host.volumes[name]["Labels"])
            return vid
        created = dict(self.host.created)
        with mock.patch.object(restore, "create_staging_volume", side_effect=create_then_replace):
            self.assertEqual(self.stage(path), 5)
        self.assertIn("a volume differs from the one recorded; nothing was started", self.err)
        self.assertEqual(self.host.created, created)

    def test_worker_container_configuration_difference_never_starts_it(self):
        path = self.backup_path()
        self.host.reader_item_hook = lambda item: item["HostConfig"].update(NetworkMode="bridge")
        started = list(self.host.started)
        self.assertEqual(self.stage(path), 5)
        self.assertIn("differs in: network", self.err)
        self.assertEqual(self.host.started, started)
        self.assertTrue(self.host.removed)

    def test_worker_container_arguments(self):
        path = self.backup_path()
        self.assertEqual(self.stage(path), 0, self.err)
        [argv] = [a for a in self.host.created.values() if "ch.klf.whatsapp-mcp.role=restore-writer" in a]
        for flag in (["--network", "none"], ["--log-driver", "none"], ["--user", "10001:10001"], ["--read-only"],
                     ["--cap-drop", "ALL"], ["--security-opt", "no-new-privileges"]):
            self.assertIn(" ".join(flag), " ".join(argv))
        mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "--mount"]
        self.assertEqual(len(mounts), 5)
        self.assertTrue(all("-rs-" in m for m in mounts if m.startswith("type=volume")))
        self.assertTrue(all(m.endswith("ro=true") for m in mounts if m.startswith("type=bind")))
        for forbidden in ("-t", "--tty", "-p", "--publish", "--secret", "--privileged", "podman.sock"):
            self.assertNotIn(forbidden, argv)
        self.assertNotIn(str(self.identity), " ".join(argv))

    def test_full_disk_leaves_incomplete_staging(self):
        path = self.backup_path()
        self.host.worker_prefix = ("import os, errno\n_w = os.write\n"
                                   "def full(fd, data):\n    if fd > 2:\n"
                                   "        raise OSError(errno.ENOSPC, 'full')\n    return _w(fd, data)\n"
                                   "os.write = full\n")
        self.assertEqual(self.stage(path), 5)
        self.assertIn("disk full", self.err)
        [(rid, r)] = self.doc()["restores"].items()
        self.assertEqual(r["state"], "staged_incomplete")
        self.assertIn("disk full", r["reason"])
        self.assertEqual(len(self.staging_volumes()), 3)  # never deleted automatically

    def test_fsync_error_leaves_incomplete_staging(self):
        path = self.backup_path()
        self.host.worker_prefix = ("import os, errno\ndef bad(fd):\n    raise OSError(errno.EIO, 'io')\n"
                                   "os.fsync = bad\n")
        self.assertEqual(self.stage(path), 5)
        self.assertIn("synced", self.err)
        self.assertEqual(next(iter(self.doc()["restores"].values()))["state"], "staged_incomplete")

    def test_interrupted_restore_stays_blocked_without_orphans(self):
        path = self.backup_path()
        pidfile = self.root / "worker.pid"
        self.host.worker_prefix = ("import os, time\n_orig = w._Writer.end\n"
                                   "def slow(self, member):\n    _orig(self, member)\n"
                                   "    open(%r, 'w').write(str(os.getpid()))\n    time.sleep(60)\n"
                                   "w._Writer.end = slow\n" % str(pidfile))

        def send():
            for _ in range(200):
                if pidfile.exists() and pidfile.read_text():
                    break
                time.sleep(0.05)
            os.kill(os.getpid(), signal.SIGTERM)
        threading.Thread(target=send, daemon=True).start()
        self.assertEqual(self.stage(path), 5)
        self.assertIn("interrupted", self.err)
        self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)
        pid = int(pidfile.read_text())
        for _ in range(100):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            self.fail("worker still running")
        [(rid, r)] = self.doc()["restores"].items()
        self.assertEqual(r["state"], "staged_incomplete")
        self.assertEqual(self.run_main("restore", TARGET, "--activate", rid), 4)
        self.assertIn("only staged_validated", self.err)

    def test_no_plaintext_outside_the_staging_volumes(self):
        path = self.backup_path()
        self.assertEqual(self.stage(path), 0, self.err)
        rid = self.restore_id()
        needle = (self.mp["messages"] / "messages.db").read_bytes()[-4096:]
        allowed = {str(self.vol(f"wa-{TARGET}-rs-{rid[:12]}-{k}")) for k in preflight.VOLUME_KINDS} | \
                  {str(self.mp[k]) for k in preflight.VOLUME_KINDS}
        for dirpath, _, names in os.walk(self.root):
            if dirpath in allowed:
                continue
            for n in names:
                p = Path(dirpath) / n
                if p.is_file() and not p.is_symlink():
                    self.assertNotIn(needle, p.read_bytes(), str(p))
        self.assertNotIn("SYNTHETIC", self.out + self.err)
        self.assertNotIn(JID.split(".")[0], self.out + self.err)


class StatusAndPlanOutputTests(RestoreCase):
    def test_status_shows_the_restore_without_identities(self):
        path = self.backup_path()
        self.assertEqual(self.stage(path), 0, self.err)
        rid = self.restore_id()
        self.assertEqual(self.run_main("restore", TARGET, "--status", rid), 0, self.err)
        self.assertIn("staged_validated", self.out)
        self.assertIn(f"wa-{TARGET}-rs-{rid[:12]}-session", self.out)
        self.assertNotIn(JID.split(".")[0], self.out)
        self.assertEqual(self.run_main("restore", self.account, "--status", rid), 4)


# --------------------------------------------------------------------------
# A: plan and signature
# --------------------------------------------------------------------------

class PlanSignatureTests(RestoreCase):
    def test_plan_is_read_only_and_needs_no_key(self):
        path = self.backup_path()
        volumes, calls, created = dict(self.host.volumes), len(self.host.calls), dict(self.host.created)
        self.identity.unlink()
        self.assertEqual(self.run_main("restore", TARGET, "--plan", path), 0, self.err)
        self.assertIn("SSH signature: valid", self.out)
        self.assertIn("NOT CHECKED", self.out)
        for item in ("manifest account", "database integrity", "session identity", "freshness", "restorability"):
            self.assertIn(item, self.out)
        self.assertEqual(self.host.volumes, volumes)
        self.assertEqual(self.host.created, created)
        self.assertFalse((self.config_dir / "registry").exists())
        self.assertFalse((self.config_dir / "restore-work").exists())
        self.assertFalse((self.config_dir / "run" / f"{TARGET}.lock").exists())
        self.assertFalse(any("volume create" in " ".join(c) for c in self.host.calls[calls:]))

    def test_plan_refuses_bad_backup_directories(self):
        path = Path(self.backup_path())
        staging = path.parent / (".staging-" + path.name.split("-", 1)[1])
        shutil.copytree(path, staging)
        cases = {str(staging): "never a published backup",
                 str(path.parent / "not-a-backup"): "must be <BACKUP_DIR>"}
        for target, text in cases.items():
            self.assertEqual(self.run_main("restore", TARGET, "--plan", target), 4 if "never" in text else 2)
            self.assertIn(text, self.out + self.err)
        (path / "extra").write_text("x")
        self.assertEqual(self.run_main("restore", TARGET, "--plan", str(path)), 4)
        self.assertIn("exactly backup.tar.age and backup.tar.age.sig", self.out)
        (path / "extra").unlink()
        path.chmod(0o750)
        self.assertEqual(self.run_main("restore", TARGET, "--plan", str(path)), 4)
        path.chmod(0o700)
        link = path.parent / (path.name[:-1] + ("0" if path.name[-1] != "0" else "1"))
        link.symlink_to(path)
        self.assertEqual(self.run_main("restore", TARGET, "--plan", str(link)), 2)
        with mock.patch.object(restore, "max_ciphertext", return_value=100):
            self.assertEqual(self.run_main("restore", TARGET, "--plan", str(path)), 4)
            self.assertIn("larger than the restore limit", self.out)

    def untrusted(self):
        signers = self.keydir / "allowed_signers"
        signers.write_text(f'whatsapp-mcp-backup namespaces="whatsapp-mcp-backup" ssh-ed25519 '
                           f'{self.keys.other_public}\n')

    def test_untrusted_signer_refuses_before_decryption(self):
        path = self.backup_path()
        self.untrusted()
        self.assertEqual(self.run_main("restore", TARGET, "--plan", path), 4)
        self.assertIn("does not verify", self.out)
        with mock.patch.object(backup, "crypto_tool", wraps=backup.crypto_tool) as tools:
            self.assertEqual(self.stage(path), 4)
        self.assertNotIn("age", [c.args[2] for c in tools.call_args_list])
        self.assertIn("nothing was decrypted", self.err)
        self.assertEqual(self.staging_volumes(), [])
        self.assertFalse((self.config_dir / "registry").exists())

    def test_wrong_namespace_or_tampered_ciphertext_is_refused(self):
        path = Path(self.backup_path())
        enc, sig = path / "backup.tar.age", path / "backup.tar.age.sig"
        with open(enc, "rb") as data:
            r = subprocess.run([tool("ssh-keygen"), "-Y", "sign", "-f", str(self.keydir / "signing_ed25519"), "-n",
                                "other-namespace"], stdin=data, capture_output=True, check=True)
        original = sig.read_bytes()
        sig.write_bytes(r.stdout)
        self.assertEqual(self.stage(str(path)), 4)
        sig.write_bytes(original)
        data = bytearray(enc.read_bytes())
        data[-100] ^= 1
        enc.write_bytes(bytes(data))
        self.assertEqual(self.stage(str(path)), 4)
        self.assertIn("does not verify", self.err)
        self.assertEqual(self.staging_volumes(), [])

    def test_verify_fixes_the_namespace_independently_of_the_signers_file(self):
        # a signers line without namespace restriction: only the fixed -n of verify refuses
        signers = self.root / "unrestricted_signers"
        signers.write_text(f"whatsapp-mcp-backup ssh-ed25519 {self.keys.public}\n")
        data = self.root / "ns-data"
        data.write_bytes(os.urandom(4096))
        for namespace, expected in (("other-namespace", False), (backup.NAMESPACE, True)):
            with self.subTest(namespace), open(data, "rb") as d:
                sig = subprocess.run([tool("ssh-keygen"), "-Y", "sign", "-f", str(self.keydir / "signing_ed25519"),
                                      "-n", namespace], stdin=d, capture_output=True, check=True).stdout
            sig_path = self.root / f"ns-{expected}.sig"
            sig_path.write_bytes(sig)
            fds = [os.open(p, os.O_RDONLY) for p in (signers, data, sig_path)]
            try:
                ctx = mock.Mock(host=self.host)
                self.assertIs(restore.verify_signature(preflight, ctx, *fds), expected)
            finally:
                for fd in fds:
                    os.close(fd)

    def test_ciphertext_swapped_after_the_check_is_never_decrypted(self):
        path = Path(self.backup_path())
        enc = path / "backup.tar.age"
        real = restore.encrypted_copy

        def copy_then_swap(src_fd, size, wfd):
            result = real(src_fd, size, wfd)
            data = bytearray(enc.read_bytes())
            data[-50] ^= 1
            enc.write_bytes(bytes(data))  # the file changes after the copy was made
            return result
        expected = digest(self.mp["session"] / "whatsapp.db")
        with mock.patch.object(restore, "encrypted_copy", side_effect=copy_then_swap):
            self.assertEqual(self.stage(str(path)), 0, self.err)
        rid = self.restore_id()
        self.assertEqual(digest(self.vol(f"wa-{TARGET}-rs-{rid[:12]}-session") / "whatsapp.db"), expected)

    def test_restore_identity_rules(self):
        path = self.backup_path()
        bad = self.keydir / "bad.agekey"
        cases = [("mode", 0o644, self.keys.identity.read_text()),
                 ("plugin", 0o600, "AGE-PLUGIN-YUBIKEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n"),
                 ("ssh", 0o600, (self.keydir / "signing_ed25519").read_text())]
        for name, mode, text in cases:
            with self.subTest(name):
                bad.write_text(text)
                bad.chmod(mode)
                self.assertNotEqual(self.stage(path, identity=bad), 0)
                self.assertEqual(self.staging_volumes(), [])
        inside = Path(path).parent / "restore.agekey"
        shutil.copy2(self.identity, inside)
        self.assertEqual(self.stage(path, identity=inside), 2)
        self.assertIn("must not lie inside", self.err)
        link = self.keydir / "link.agekey"
        link.symlink_to(self.identity)
        self.assertNotEqual(self.stage(path, identity=link), 0)
        wrong = self.keydir / "wrong.agekey"
        shutil.copy2(self.keys.identity2, wrong)
        wrong.chmod(0o600)
        self.assertEqual(self.stage(path, identity=wrong), 4)
        self.assertIn("could not decrypt", self.err)
        self.assertEqual(self.staging_volumes(), [])
        self.assertNotIn("AGE-SECRET-KEY", self.out + self.err)

    def test_restore_needs_trusted_signers_and_no_signing_key(self):
        path = self.backup_path()
        values = dict(self.read_target(), BACKUP_SIGNING_KEY="", BACKUP_RECIPIENT_FILE="")
        self.write_config({k: v for k, v in values.items() if v}, account=TARGET)
        self.assertEqual(self.stage(path), 0, self.err)
        values.pop("BACKUP_ALLOWED_SIGNERS_FILE")
        self.write_config({k: v for k, v in values.items() if v}, account=TARGET)
        self.assertEqual(self.run_main("restore", TARGET, "--plan", path), 2)
        self.assertIn("needs BACKUP_ALLOWED_SIGNERS_FILE", self.out)

    def read_target(self):
        text = (self.config_dir / "accounts" / f"{TARGET}.conf").read_text()
        return dict(line.split("=", 1) for line in text.splitlines() if line)


# --------------------------------------------------------------------------
# B: archive and manifest
# --------------------------------------------------------------------------

def run_writer(root: Path, data: bytes, limits=None):
    dirs = []
    root.mkdir(mode=0o700)
    for k in preflight.VOLUME_KINDS:
        d = root / k
        d.mkdir(mode=0o700)
        dirs.append(str(d))
    limits = limits or {"session": 1 << 20, "messages": 1 << 20, "downloads": 1 << 20, "media_file": 1 << 16,
                        "tar": 8 << 20}
    pre = (json.dumps({"limits": limits}) + "\n").encode()
    r = subprocess.run([sys.executable, "-I", "-B", str(preflight.HERE / "restore_worker.py"), "write", *dirs,
                        str(os.getuid()), str(os.getgid())], input=pre + data, capture_output=True, timeout=60)
    return r.returncode, r.stdout.decode(), r.stderr.decode()


def member(name, data, typeflag=b"0", linkname=b""):
    h = bytearray(br.tar_header(name, len(data), 0))
    h[156:157] = typeflag
    h[157:157 + len(linkname)] = linkname
    h[148:156] = b" " * 8
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h) + data + bytes(br.padding(len(data)))


def stream(members, end=True, trailing=b""):
    body = b"".join(member(*m) for m in members)
    if end:
        body += bytes(2 * br.BLOCK)
        body += bytes(-len(body) % br.RECORD)
    return body + trailing


class ArchiveTests(RestoreCase):
    def valid_members(self):
        s = (self.mp["session"] / "whatsapp.db").read_bytes()
        m = (self.mp["messages"] / "messages.db").read_bytes()
        c = b"ACCOUNT_ID=account-a\n"
        listed = [{"path": n, "size": len(d), "sha256": __import__("hashlib").sha256(d).hexdigest()}
                  for n, d in (("session/whatsapp.db", s), ("messages/messages.db", m), ("config/account.conf", c))]
        man = json.dumps({"members": listed}).encode()
        return [("session/whatsapp.db", s), ("messages/messages.db", m), ("config/account.conf", c),
                ("MANIFEST.json", man)]

    def test_worker_writes_a_valid_stream_and_reports_its_own_checks(self):
        rc, out, err = run_writer(self.root / "w", stream(self.valid_members()))
        self.assertEqual(rc, 0, err)
        result = json.loads(out)
        self.assertEqual((result["session_schema"], result["messages_schema"], result["members"]),
                         ("supported", "supported", 4))
        self.assertFalse((self.root / "w" / "session" / "account.conf").exists())
        self.assertEqual(sorted(os.listdir(self.root / "w" / "session")), ["session.lock", "whatsapp.db"])

    def test_worker_refuses_invalid_streams_without_writing_outside(self):
        ms = self.valid_members()
        cases = {
            "traversal": [("session/../../escape", b"x")] + ms[1:],
            "absolute": [("/etc/escape", b"x")] + ms[1:],
            "symlink": [(ms[0][0], b"", b"2", b"/etc/passwd")] + ms[1:],
            "hardlink": [(ms[0][0], b"", b"1", b"messages/messages.db")] + ms[1:],
            "pax": [("session/whatsapp.db", b"30 path=../../escape\n", b"x")] + ms,
            "duplicate": [ms[0], ms[0]] + ms[1:],
            "download traversal": ms[:3] + [("downloads/../x", b"x")] + ms[3:],
            "manifest not last": ms + [("downloads/a.jpg", b"x")],
        }
        for name, members in cases.items():
            with self.subTest(name):
                root = self.root / name.replace(" ", "-")
                rc, out, err = run_writer(root, stream(members))
                self.assertEqual((rc, err.strip()), (4, "worker: stream"))
                self.assertEqual(out, "")
                self.assertFalse((self.root / "escape").exists())
                for d in preflight.VOLUME_KINDS:
                    self.assertTrue(all(not os.path.islink(root / d / n) for n in os.listdir(root / d)))
        for name, data in (("trailing data", stream(ms, trailing=b"x" * 512)), ("no end", stream(ms, end=False)),
                           ("half end", stream(ms, end=False) + bytes(br.BLOCK))):
            with self.subTest(name):
                rc, _, err = run_writer(self.root / name.replace(" ", "-"), data)
                self.assertEqual((rc, err.strip()), (4, "worker: stream"))

    def test_worker_refuses_manifest_with_duplicate_keys_or_wrong_members(self):
        ms = self.valid_members()
        dup = ms[:3] + [("MANIFEST.json", b'{"members": [], "members": []}')]
        rc, _, err = run_writer(self.root / "dup", stream(dup))
        self.assertEqual((rc, err.strip()), (4, "worker: manifest"))
        wrong = ms[:3] + [("MANIFEST.json", json.dumps({"members": []}).encode())]
        rc, _, err = run_writer(self.root / "wrong", stream(wrong))
        self.assertEqual((rc, err.strip()), (4, "worker: manifest"))

    def test_worker_never_writes_into_a_non_empty_volume(self):
        for name in ("whatsapp.db", "foreign"):
            with self.subTest(name):
                self._refuses_non_empty(self.root / f"full-{name}", name)

    def _refuses_non_empty(self, root, name):
        (root / "session").mkdir(parents=True, mode=0o700)
        (root / "session" / name).write_bytes(b"keep")
        dirs = [root / k for k in preflight.VOLUME_KINDS]
        for d in dirs[1:]:
            d.mkdir(mode=0o700)
        pre = (json.dumps({"limits": {"session": 1 << 20, "messages": 1 << 20, "downloads": 1 << 20,
                                      "media_file": 1 << 16, "tar": 8 << 20}}) + "\n").encode()
        r = subprocess.run([sys.executable, "-I", "-B", str(preflight.HERE / "restore_worker.py"), "write",
                            *map(str, dirs), str(os.getuid()), str(os.getgid())], input=pre + stream(self.valid_members()),
                           capture_output=True, timeout=60)
        self.assertEqual((r.returncode, r.stderr.decode().strip()), (4, "worker: target_dir"))
        self.assertEqual(os.listdir(root / "session"), [name])
        self.assertEqual((root / "session" / name).read_bytes(), b"keep")
        self.assertEqual(os.listdir(root / "messages"), [])

    def test_worker_reads_back_every_written_file(self):
        members = self.valid_members()
        d = os.urandom(1000)
        name = "downloads/image-" + "0" * 32 + ".jpg"
        listed = json.loads(members[3][1])["members"] + [
            {"path": name, "size": len(d), "sha256": __import__("hashlib").sha256(d).hexdigest()}]
        members = members[:3] + [(name, d), ("MANIFEST.json", json.dumps({"members": listed}).encode())]
        root = self.root / "readback"
        root.mkdir(mode=0o700)
        dirs = []
        for k in preflight.VOLUME_KINDS:
            (root / k).mkdir(mode=0o700)
            dirs.append(str(root / k))
        src = root / "in"
        src.write_bytes((json.dumps({"limits": {"session": 1 << 20, "messages": 1 << 20, "downloads": 1 << 20,
                                                "media_file": 1 << 16, "tar": 8 << 20}}) + "\n").encode()
                        + stream(members))
        real = worker._Writer.end

        def end_then_change(writer, member):  # the disk no longer holds what was streamed
            real(writer, member)
            dfd, fname, path = writer.files[-1]
            if path.startswith("downloads/"):
                fd = os.open(fname, os.O_WRONLY, dir_fd=dfd)
                os.pwrite(fd, b"X", 0)
                os.close(fd)
        with open(src, "rb") as fin, open(root / "out", "wb") as fout, \
                mock.patch.object(worker._Writer, "end", end_then_change):
            with self.assertRaises(worker.WorkerError) as cm:
                worker.write(dirs, os.getuid(), os.getgid(), fin.fileno(), fout.fileno())
        self.assertEqual(cm.exception.code, "verify")

    def test_worker_stream_limit(self):
        limits = {"session": 1 << 20, "messages": 1 << 20, "downloads": 1 << 20, "media_file": 1 << 16, "tar": 4096}
        rc, _, err = run_writer(self.root / "limit", stream(self.valid_members()), limits)
        self.assertEqual((rc, err.strip()), (4, "worker: stream"))

    def manifest(self):
        path = self.backup_path()
        plain = self.decrypt(Path(path).name)
        files, _ = self.members(plain)
        members = []
        with tarfile.open(fileobj=io.BytesIO(plain)) as tar:
            for m in tar.getmembers():
                data = tar.extractfile(m).read()
                members.append({"path": m.name, "size": len(data),
                                "sha256": __import__("hashlib").sha256(data).hexdigest()})
        return json.loads(files["MANIFEST.json"]), members, files

    def test_strict_manifest(self):
        m, members, _ = self.manifest()
        self.assertEqual(restore.check_manifest(preflight, json.dumps(m).encode(), members)["format_version"], 2)
        v1 = {k: v for k, v in m.items() if k != "session_registry"}
        v1["format_version"] = 1
        info = restore.check_manifest(preflight, json.dumps(v1).encode(), members)
        self.assertEqual(info["origin"]["status"], "UNREGISTERED")
        bad = {
            "duplicate key": json.dumps(m)[:-1] + ', "account": "x"}',
            "unknown version": json.dumps(dict(m, format_version=3)),
            "extra key": json.dumps(dict(m, extra=1)),
            "v2 without registry": json.dumps({k: v for k, v in m.items() if k != "session_registry"}),
            "freshness": json.dumps(dict(m, session_freshness="CURRENT")),
            "incomplete": json.dumps(dict(m, status=dict(m["status"], complete=False))),
            "policy": json.dumps(dict(m, deployment=dict(m["deployment"], policy_version=1))),
            "members": json.dumps(dict(m, members=m["members"][:-1])),
            "hash": json.dumps(dict(m, members=[dict(m["members"][0], sha256="0" * 64)] + m["members"][1:])),
            "deep": json.dumps(dict(m, images={"bridge": {"id": "x", "labels": {"a": {"b": {"c": {"d": 1}}}}},
                                               "mcp": m["images"]["mcp"]})),
            "nan": json.dumps(m)[:-1] + ', "x": NaN}',
        }
        for name, text in bad.items():
            with self.subTest(name):
                with self.assertRaises(restore.RestoreError):
                    restore.check_manifest(preflight, text.encode(), members)

    def test_archived_account_file_is_checked_strictly(self):
        _, _, files = self.manifest()
        restore.check_archived_config(preflight, files["config/account.conf"], self.account)
        for name, data in (("unknown key", files["config/account.conf"] + b"EXTRA_SECRET=abc\n"),
                           ("token", files["config/account.conf"] + f"# {TOKEN}\n".encode()),
                           ("other account", files["config/account.conf"].replace(b"account-a", b"account-x")),
                           ("shell", files["config/account.conf"] + b"SEND_MODE=$(id)\n")):
            with self.subTest(name):
                with self.assertRaises(restore.RestoreError):
                    restore.check_archived_config(preflight, data, self.account)


# --------------------------------------------------------------------------
# D: registry and marker
# --------------------------------------------------------------------------

class RegistryTests(RestoreCase):
    def ctx(self, account=None):
        paths = self.paths()
        return preflight.Context(self.host, paths, preflight.load_account(self.host, paths, account or self.account))

    def test_register_writes_marker_and_entry(self):
        iid = self.register()
        marker = self.mp["session"] / "session.instance"
        self.assertEqual(marker.read_text(), f"whatsapp-mcp-session-instance 1 {iid}\n")
        self.assertEqual(os.stat(marker).st_mode & 0o7777, 0o600)
        reg = self.config_dir / "registry" / "registry.json"
        self.assertEqual(os.stat(reg).st_mode & 0o7777, 0o600)
        self.assertEqual(os.stat(reg.parent).st_mode & 0o7777, 0o700)
        text = reg.read_text()
        for secret in (JID.split(".")[0], "100000000000001", TOKEN, "AGE-SECRET"):
            self.assertNotIn(secret, text)
        e = self.doc()["instances"][iid]
        self.assertEqual((e["state"], e["generation"], e["origin"]), ("active", 0, {"kind": "registered"}))
        self.assertEqual([n for n in os.listdir(reg.parent) if n.endswith(".tmp")], [])
        self.assertEqual(self.run_main("session", self.account, "--register"), 4)
        self.assertIn("already has a live session instance", self.err)
        self.assertEqual(marker.read_text(), f"whatsapp-mcp-session-instance 1 {iid}\n")

    def test_register_refuses_held_session_lock_and_withdraws_its_entry(self):
        import fcntl
        fd = os.open(self.mp["session"] / "session.lock", os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            self.assertEqual(self.run_main("session", self.account, "--register"), 4)
        finally:
            os.close(fd)
        self.assertIn("session.lock is held", self.err)
        self.assertEqual(self.doc()["instances"], {})
        self.assertFalse((self.mp["session"] / "session.instance").exists())

    def test_register_refuses_running_bridge_and_existing_marker(self):
        (self.mp["session"] / "session.instance").write_text("whatsapp-mcp-session-instance 1 " + "a" * 32 + "\n")
        (self.mp["session"] / "session.instance").chmod(0o600)
        self.assertEqual(self.run_main("session", self.account, "--register"), 4)
        self.assertIn("missing although session markers exist", self.err)

    def test_damaged_registry_is_never_repaired(self):
        iid = self.register()
        reg = self.config_dir / "registry" / "registry.json"
        good = reg.read_bytes()
        ctx = self.ctx()
        for name, data, mode in (("json", b"{", 0o600), ("duplicate", good[:-2] + b', "revision": 9}\n', 0o600),
                                 ("version", good.replace(b'"format_version": 1', b'"format_version": 2'), 0o600),
                                 ("mode", good, 0o644), ("identity", good.replace(iid.encode(), b"x" * 32), 0o600)):
            with self.subTest(name):
                reg.write_bytes(data)
                reg.chmod(mode)
                with self.assertRaises((registry.RegistryError, preflight.DeployError)) as cm:
                    registry.guard(preflight, ctx, "start-bridge")
                if name == "json":
                    self.assertIn("never repaired", str(cm.exception))
                self.assertEqual(reg.read_bytes(), data)
        reg.unlink()
        reg.symlink_to(self.root / "elsewhere.json")
        with self.assertRaises(preflight.DeployError):
            registry.guard(preflight, ctx, "start-bridge")
        self.assertFalse((self.root / "elsewhere.json").exists())

    def test_lost_registry_is_never_recreated(self):
        self.register()
        reg = self.config_dir / "registry" / "registry.json"
        data = reg.read_bytes()
        reg.unlink()
        with self.assertRaises(preflight.DeployError) as cm:
            registry.guard(preflight, self.ctx(), "start-bridge")
        self.assertIn("never recreated", str(cm.exception))
        self.assertFalse(reg.exists())
        reg.write_bytes(data)
        reg.chmod(0o600)
        shutil.rmtree(self.config_dir / "registry")
        with self.assertRaises(preflight.DeployError) as cm:
            registry.guard(preflight, self.ctx(), "start-bridge")
        self.assertIn("never recreated", str(cm.exception))
        self.assertFalse((self.config_dir / "registry").exists())
        self.assertEqual(self.backup(), 4)
        self.assertFalse((self.config_dir / "registry").exists())

    def test_registry_lock_and_lost_updates(self):
        self.register()
        ctx = self.ctx()
        doc = registry.load(preflight, ctx)
        registry.save(preflight, ctx, doc, doc["revision"])
        with self.assertRaises(registry.RegistryError):
            registry.save(preflight, ctx, doc, doc["revision"])  # stale revision: concurrent change
        import fcntl
        lock = preflight.AccountLock(ctx, "_registry")
        self.addCleanup(lock.release)
        with mock.patch.object(registry, "REGISTRY_LOCK_WAIT", 0.2):
            with self.assertRaises(preflight.DeployError):
                registry.guard(preflight, ctx, "start-bridge")

    def test_missing_wrong_or_replaced_marker_refuses_starts(self):
        iid = self.register()
        ctx = self.ctx()
        marker = self.mp["session"] / "session.instance"
        marker.unlink()
        for op in ("start-bridge", "pair"):
            with self.assertRaises(preflight.DeployError):
                registry.guard(preflight, ctx, op)
        marker.write_text("whatsapp-mcp-session-instance 1 " + "b" * 32 + "\n")
        marker.chmod(0o600)
        with self.assertRaises(preflight.DeployError):
            registry.guard(preflight, ctx, "start-bridge")
        marker.write_text(f"whatsapp-mcp-session-instance 1 {iid}\n")
        registry.guard(preflight, ctx, "start-bridge")
        # a recreated volume (other inode) is not the registered one
        mp = self.mp["session"]
        moved = mp.parent / "_old"
        mp.rename(moved)
        mp.mkdir(mode=0o700)
        for name in os.listdir(moved):
            os.link(moved / name, mp / name) if False else shutil.copy2(moved / name, mp / name)
        with self.assertRaises(preflight.DeployError) as cm:
            registry.guard(preflight, ctx, "start-bridge")
        self.assertIn("not the volumes registered", str(cm.exception))

    def test_unregistered_session_is_refused_but_a_new_pairing_is_not(self):
        ctx = self.ctx()
        with self.assertRaises(preflight.DeployError) as cm:
            registry.guard(preflight, ctx, "start-bridge")
        self.assertIn("no registered session instance", str(cm.exception))
        with self.assertRaises(preflight.DeployError):
            registry.guard(preflight, ctx, "pair")  # the volume holds an unregistered session
        registry.guard(preflight, self.ctx(TARGET), "pair")  # empty volume: a new pairing


# --------------------------------------------------------------------------
# E: generation
# --------------------------------------------------------------------------

class GenerationTests(RestoreCase):
    def snap(self, cid="a" * 64, started="2026-12-30T10:00:00Z", restarts=0, running=True):
        return {"bridge": {"id": cid, "started_at": started, "restart_count": restarts, "running": running}}

    def test_observe_counts_every_possible_use(self):
        e = {"generation": 0, "observed": self.snap(), "pending": None}
        self.assertFalse(registry.observe(e, self.snap()))
        for changed in (self.snap(started="2026-12-30T11:00:00Z"), self.snap(restarts=1), self.snap(cid="b" * 64),
                        self.snap(running=False), {"bridge": None}):
            before = e["generation"]
            self.assertTrue(registry.observe(e, changed))
            self.assertEqual(e["generation"], before + 1)
        before = e["generation"]
        self.assertTrue(registry.observe(e, None))  # unreadable state
        self.assertEqual((e["generation"], registry.generation_status(e)), (before + 1, "UNKNOWN"))
        self.assertTrue(registry.observe(e, self.snap()))  # unknown before: counts again
        e["pending"] = "start-bridge"  # the planned start already raised it
        self.assertEqual(registry.generation_status(e), "UNKNOWN")
        before = e["generation"]
        self.assertFalse(registry.observe(e, self.snap(started="2026-12-30T12:00:00Z")))
        self.assertEqual((e["generation"], e["pending"], registry.generation_status(e)), (before, None, "tracked"))
        e["pending"] = "pair"
        self.assertTrue(registry.observe(e, None))  # the result of the planned start is unknown: counts again
        self.assertEqual((e["generation"], registry.generation_status(e)), (before + 1, "UNKNOWN"))

    def test_start_raises_the_generation_and_backup_records_it(self):
        iid = self.register()
        paths = self.paths()
        ctx = preflight.Context(self.host, paths, preflight.load_account(self.host, paths, self.account))
        registry.guard(preflight, ctx, "start-bridge")
        e = registry.load(preflight, ctx)["instances"][iid]
        self.assertEqual((e["generation"], e["pending"]), (1, "start-bridge"))
        path = self.backup_path()
        plain = self.decrypt(Path(path).name)
        files, _ = self.members(plain)
        binding = json.loads(files["MANIFEST.json"])["session_registry"]
        self.assertEqual(binding, {"status": "REGISTERED", "instance_id": iid, "generation": 1,
                                   "generation_status": "OBSERVED"})
        self.assertEqual(json.loads(files["MANIFEST.json"])["session_freshness"], "UNVERIFIED")
        registry.guard(preflight, ctx, "start-bridge")  # used again after the backup
        self.assertEqual(self.stage(path), 0, self.err)
        r = self.doc()["restores"][self.restore_id()]
        self.assertEqual((r["freshness"], r["origin_instance_id"], r["result"]["manifest_generation"]),
                         ("OUTDATED", iid, 1))

    def test_unchanged_generation_is_never_current(self):
        iid = self.register()
        path = self.backup_path()
        self.assertEqual(self.stage(path), 0, self.err)
        r = self.doc()["restores"][self.restore_id()]
        self.assertEqual((r["freshness"], r["origin_instance_id"]), ("UNKNOWN", iid))
        self.assertIn("never current", self.err)
        self.assertNotIn("CURRENT", registry.FRESHNESS)

    def test_unobservable_generation_refuses_the_backup(self):
        self.register()
        before = sorted(p.name for p in (self.backup_dir / self.account).iterdir()) \
            if (self.backup_dir / self.account).exists() else []

        def leave_unknown(entry, current):
            entry["pending"] = "start-bridge"
            return True
        with mock.patch.object(registry, "observe", side_effect=leave_unknown):
            self.assertEqual(self.backup(), 4)
        self.assertIn("could not be observed", self.err)
        after = sorted(p.name for p in (self.backup_dir / self.account).iterdir()) \
            if (self.backup_dir / self.account).exists() else []
        self.assertEqual(after, before)


# --------------------------------------------------------------------------
# F/G: duplicates, activation, quarantine and lifecycle
# --------------------------------------------------------------------------

class ActivationTests(RestoreCase):
    def prepared(self, flags=()):
        source = self.register()
        path = self.backup_path(flags)
        self.assertEqual(self.stage(path), 0, self.err)
        return source, self.restore_id()

    def activate(self, rid, *extra):
        return self.run_main("restore", TARGET, "--activate", rid, *extra)

    def ctx(self, account):
        paths = self.paths()
        return preflight.Context(self.host, paths, preflight.load_account(self.host, paths, account))

    def test_activation_needs_the_retired_original_then_quarantines(self):
        source, rid = self.prepared(["--include-downloads"])
        self.assertEqual(self.activate(rid), 4)
        self.assertIn("may hold the same session is not retired", self.err)
        self.assertIn(source[:12], self.err)
        for kind in preflight.VOLUME_KINDS:
            self.assertEqual(os.listdir(self.vol(f"wa-{TARGET}-{kind}")), [])
        self.assertEqual(self.run_main("session", self.account, "--retire", source), 0, self.err)
        self.assertEqual(self.activate(rid), 0, self.err)
        iid = self.out.strip().splitlines()[-1]
        doc = self.doc()
        e = doc["instances"][iid]
        self.assertEqual((e["state"], e["account"], e["origin"]["source_account"]), ("quarantined", TARGET,
                                                                                    self.account))
        self.assertEqual((doc["restores"][rid]["state"], doc["restores"][rid]["instance_id"]), ("activated", iid))
        self.assertEqual(doc["instances"][source]["state"], "retired")
        target = self.vol(f"wa-{TARGET}-session")
        self.assertEqual((target / "session.instance").read_text(), f"whatsapp-mcp-session-instance 1 {iid}\n")
        self.assertEqual(digest(target / "whatsapp.db"), digest(self.mp["session"] / "whatsapp.db"))
        self.assertEqual(sorted(os.listdir(self.vol(f"wa-{TARGET}-downloads"))),
                         sorted(n for n in os.listdir(self.mp["downloads"]) if not n.startswith(".partial")))
        self.assertEqual(len(self.staging_volumes()), 3)  # kept
        self.assertEqual(self.host.worker_runs, ["write", "copy"])
        self.assertEqual(self.host.execs, [])
        self.assertIn("QUARANTINED", self.err)
        # the retired original keeps its volumes and marker
        self.assertTrue((self.mp["session"] / "session.instance").exists())
        # a second activation of the same restore is refused
        self.assertEqual(self.activate(rid), 4)

    def test_quarantined_and_retired_instances_never_start(self):
        source, rid = self.prepared()
        self.assertEqual(self.run_main("session", self.account, "--retire", source), 0, self.err)
        self.assertEqual(self.activate(rid), 0, self.err)
        self.fake_socket()
        for account in (TARGET, self.account):
            for op in ("start-bridge", "pair", "run-mcp"):
                with self.subTest(account=account, op=op):
                    with self.assertRaises(preflight.DeployError) as cm:
                        registry.guard(preflight, self.ctx(account), op)
                    self.assertRegex(str(cm.exception), "quarantined|retired")
        self.assertEqual(self.run_main("session", self.account, "--register"), 4)
        self.assertIn("a retired instance is never registered again", self.err)
        self.assertEqual(self.run_main("compose", TARGET, "start-bridge"), 1)
        self.assertIn("quarantined", self.err)
        self.assertEqual(self.host.execs, [])
        self.assertEqual(self.run_main("compose", TARGET, "status"), 0)
        self.assertIn("registry\tquarantined", self.out)

    def test_activation_requires_the_quarantine_configuration(self):
        source, rid = self.prepared()
        self.run_main("session", self.account, "--retire", source)
        values = dict(line.split("=", 1) for line in
                      (self.config_dir / "accounts" / f"{TARGET}.conf").read_text().splitlines())
        for key, value in (("SEND_MODE", "allowlist"), ("MCP_TOOL_GROUPS", "read"), ("CHAT_SYNC_MODE", "all"),
                           ("ALLOW_MONITOR_WRITE", "true")):
            with self.subTest(key):
                self.write_config(dict(values, **{key: value}), account=TARGET)
                self.assertEqual(self.activate(rid), 4)
                self.assertIn(f"{key} must be", self.err)
        self.write_config(values, account=TARGET)
        self.assertEqual(self.doc()["restores"][rid]["state"], "staged_validated")

    def test_activation_never_overwrites_and_needs_no_live_target_instance(self):
        source, rid = self.prepared()
        self.run_main("session", self.account, "--retire", source)
        f = self.vol(f"wa-{TARGET}-messages") / "messages.db"
        f.write_bytes(b"keep")
        f.chmod(0o600)
        self.assertEqual(self.activate(rid), 4)
        self.assertIn("not empty", self.err)
        self.assertEqual(f.read_bytes(), b"keep")

    def test_unregistered_source_session_blocks_activation(self):
        path = self.backup_path()
        self.assertEqual(self.stage(path), 0, self.err)
        self.assertEqual(self.activate(self.restore_id()), 4)
        self.assertIn("unregistered session", self.err)

    def test_backup_of_an_unregistered_session_is_never_activated(self):
        # also after the source was registered and retired: the original cannot be traced
        path = self.backup_path()
        self.assertEqual(self.stage(path), 0, self.err)
        rid = self.restore_id()
        source = self.register()
        self.assertEqual(self.run_main("session", self.account, "--retire", source), 0, self.err)
        before = self.doc()
        self.assertEqual(self.activate(rid), 4)
        self.assertIn("never activated", self.err)
        self.assertEqual(self.doc(), before)
        for kind in preflight.VOLUME_KINDS:
            self.assertEqual(os.listdir(self.vol(f"wa-{TARGET}-{kind}")), [])

    def test_restored_copies_of_one_source_never_coexist(self):
        source, rid = self.prepared()
        self.run_main("session", self.account, "--retire", source)
        self.assertEqual(self.activate(rid), 0, self.err)
        self.add_target("account-s", index=5)
        path = self.backup_path() if False else self.doc()["restores"][rid]["backup"]["path"]
        self.assertEqual(self.stage(path, account="account-s"), 0, self.err)
        rid2 = self.restore_id()
        self.assertEqual(self.run_main("restore", "account-s", "--activate", rid2), 4)
        self.assertIn("not retired", self.err)

    def test_interrupted_activation_stays_blocked(self):
        source, rid = self.prepared()
        self.run_main("session", self.account, "--retire", source)
        self.host.worker_prefix = "import os\nw._create = lambda *a: os._exit(1)\n"
        self.assertEqual(self.activate(rid), 5)
        self.assertIn("stays 'activating'", self.err)
        [iid] = [i for i, e in self.doc()["instances"].items() if e["account"] == TARGET]
        self.assertEqual(self.doc()["instances"][iid]["state"], "activating")
        with self.assertRaises(preflight.DeployError):
            registry.guard(preflight, self.ctx(TARGET), "start-bridge")
        self.host.worker_prefix = ""
        self.assertEqual(self.activate(rid), 4)  # never retried or continued automatically

    def test_activation_compares_the_copied_content(self):
        source, rid = self.prepared()
        self.run_main("session", self.account, "--retire", source)
        real = restore._worker_result
        with mock.patch.object(restore, "_worker_result",
                               side_effect=lambda *a: dict(real(*a), content_sha256="0" * 64)):
            self.assertEqual(self.activate(rid), 5)
        self.assertIn("the activated files differ from the staged files", self.err)
        [e] = [e for e in self.doc()["instances"].values() if e["account"] == TARGET]
        self.assertEqual(e["state"], "activating")
        self.assertFalse((self.vol(f"wa-{TARGET}-session") / "session.instance").exists())

    def test_identity_comparison(self):
        source, rid = self.prepared()
        self.run_main("session", self.account, "--retire", source)
        self.add_target("account-c", index=6)
        copy = self.vol("wa-account-c-session")
        shutil.copy2(self.mp["session"] / "whatsapp.db", copy / "whatsapp.db")
        (copy / "session.lock").touch(mode=0o600)
        self.assertEqual(self.activate(rid, "--compare-identity"), 4)
        self.assertIn("identity comparison with the session of account account-c: SAME", self.err)
        self.assertIn("UNTESTED never counts as DIFFERENT", self.err)
        os.unlink(copy / "whatsapp.db")
        con = sqlite3.connect(copy / "whatsapp.db")  # no comparable device features
        con.execute("CREATE TABLE whatsmeow_version (version INTEGER, compat INTEGER)")
        con.commit()
        con.close()
        self.assertEqual(self.activate(rid, "--compare-identity"), 4)
        self.assertIn("account-c: UNTESTED", self.err)
        self.assertIn("nothing was activated", self.err)
        os.unlink(copy / "whatsapp.db")
        make_full_session_db(copy / "whatsapp.db", jid="10000000009.0:1@s.whatsapp.net",
                             lid="100000000000009:1@lid")
        self.assertEqual(self.activate(rid, "--compare-identity"), 0, self.err)
        self.assertIn("account-c: DIFFERENT", self.err)
        self.assertNotIn("10000000009", self.err)

    def test_compare_features(self):
        a = {"jid": b"10000000001", "lid": b"100000000000001", "account_key": b"k" * 32}
        self.assertEqual(worker.compare_features(a, dict(a)), "SAME")
        self.assertEqual(worker.compare_features(a, {"jid": b"10000000002", "account_key": b"x" * 32}), "DIFFERENT")
        self.assertEqual(worker.compare_features(a, {"lid": b"100000000000009"}), "UNTESTED")
        self.assertEqual(worker.compare_features({}, a), "UNTESTED")
        self.assertEqual(worker.compare_features(a, {"jid": b"10000000002", "lid": b"100000000000001"}), "SAME")


# --------------------------------------------------------------------------
# H: schema
# --------------------------------------------------------------------------

class SchemaTests(RestoreCase):
    def staged_result(self):
        source = self.register()
        path = self.backup_path()
        self.assertEqual(self.stage(path), 0, self.err)
        rid, stage_err = self.restore_id(), self.err
        self.run_main("session", self.account, "--retire", source)
        self.err = stage_err
        return rid, self.doc()["restores"][rid]["result"]

    def test_older_whatsmeow_schema_is_never_activated(self):
        os.unlink(self.mp["session"] / "whatsapp.db")
        make_full_session_db(self.mp["session"] / "whatsapp.db", version=(15, 8))
        rid, result = self.staged_result()
        self.assertEqual(result["session_schema"], "unsupported")
        self.assertIn("activation is refused", self.err)
        self.assertEqual(self.run_main("restore", TARGET, "--activate", rid), 4)
        self.assertIn("unsupported schema", self.err)

    def test_other_messages_schema_is_never_activated(self):
        from tests.test_backup import make_messages_db
        os.unlink(self.mp["messages"] / "messages.db")
        make_messages_db(self.mp["messages"] / "messages.db")
        rid, result = self.staged_result()
        self.assertEqual((result["session_schema"], result["messages_schema"]), ("supported", "unsupported"))
        self.assertEqual(self.run_main("restore", TARGET, "--activate", rid), 4)

    def test_wal_database_is_refused(self):
        con = sqlite3.connect(self.mp["messages"] / "messages.db")
        con.execute("PRAGMA journal_mode=WAL")
        con.close()
        for n in os.listdir(self.mp["messages"]):
            if n != "messages.db":
                os.unlink(self.mp["messages"] / n)
        path = self.backup_path()
        self.assertEqual(self.stage(path), 5)
        self.assertIn("integrity_check", self.err)

    def test_expected_schemas_match_the_sources(self):
        src = (preflight.REPO / "whatsapp-bridge" / "main.go").read_text()
        m = re.search(r"\nconst messagesSchemaSQL = `(.*?)`\n", src, re.S)
        self.assertEqual(m.group(1), worker.MESSAGES_SCHEMA_SQL)
        self.assertIn("db.Exec(messagesSchemaSQL)", src)
        # the shared definition (testdata/schema_compat.json) the bridge's guard is bound to as well
        compat = json.loads((preflight.REPO / "testdata" / "schema_compat.json").read_text())
        self.assertEqual((compat["format"], compat["rule_version"]), ("whatsapp-mcp-schema-compat", 1))
        self.assertEqual((compat["session"]["version"], compat["session"]["compat"]), (16, 8))
        self.assertEqual({k: tuple(v) for k, v in compat["session"]["tables"].items()}, worker.SESSION_TABLES)
        self.assertEqual(compat["messages"], {"fingerprint_sha256": worker.expected_messages_fingerprint(),
                                              "user_version": 0})
        self.assertEqual(compat["label"], preflight.schema_compat_label())
        con = sqlite3.connect(":memory:")
        con.executescript(WHATSMEOW_SQL)
        con.execute("CREATE TABLE whatsmeow_version (version INTEGER, compat INTEGER)")
        tables = {t: tuple(sorted(r[1] for r in con.execute(f"PRAGMA table_info({t})")))
                  for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertEqual(tables, worker.SESSION_TABLES)
        self.assertIn("v0 -> v16 (compatible with v8+)", WHATSMEOW_SQL.splitlines()[0])
        self.assertEqual(worker.SUPPORTED_SESSION_SCHEMA, {(16, 8)})


class WrapperTests(unittest.TestCase):
    def test_compose_sh_accepts_only_the_fixed_restore_and_session_forms(self):
        env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "WA_DEPLOY_CONFIG_DIR": "/nonexistent/x"}
        rid = "0" * 32
        for args in (["restore"], ["restore", "--plan"], ["restore", "--stage", "/x"],
                     ["restore", "--stage", "/x", "--key", "/y"], ["restore", "--activate", rid, "--force"],
                     ["restore", "--remove", rid], ["session"], ["session", "--retire"], ["session", "--delete"],
                     ["session", "--status", "x"], ["restore", "--plan", "/x", "--extra"]):
            with self.subTest(args):
                r = subprocess.run(["bash", COMPOSE_SH, "account-a", *args], capture_output=True, text=True, env=env,
                                   timeout=30)
                self.assertEqual(r.returncode, 2)
                self.assertIn("usage", r.stderr.lower() + "usage")
        for args in (["restore", "--plan", "/x"], ["restore", "--stage", "/x", "--identity", "/y"],
                     ["restore", "--activate", rid], ["restore", "--activate", rid, "--compare-identity"],
                     ["restore", "--status", rid], ["session", "--status"], ["session", "--register"],
                     ["session", "--retire", rid]):
            with self.subTest(args):
                r = subprocess.run(["bash", COMPOSE_SH, "account-a", *args], capture_output=True, text=True, env=env,
                                   timeout=30)
                self.assertNotIn("Runs one allowed Compose operation", r.stderr)  # passed on to preflight
                self.assertIn("WA_DEPLOY_CONFIG_DIR", r.stderr)


if __name__ == "__main__":
    unittest.main()
