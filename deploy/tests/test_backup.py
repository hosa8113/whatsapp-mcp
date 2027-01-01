"""Encrypted offline backup (compose.sh <account> backup): synthetic accounts only.

Real age and ssh-keygen with throwaway keys generated per test class; the real
reader (deploy/backup_reader.py) runs as a local process instead of the
container (BackupHost.backup_reader_argv); the container engine is the
synthetic FakeHost. No WhatsApp session, no bridge, no network.

Groups: A configuration and paths, B offline state and locks, C databases
and archive, D cryptography, E pipeline and publication, F privacy and
isolation.
"""

import errno
import fcntl
import hashlib
import io
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import preflight
from tests.support import DeployTestCase, FakeHost, TOKEN

backup = preflight._load_module("backup")
br = backup.br
READER = str(preflight.HERE / "backup_reader.py")
COMPOSE_SH = str(preflight.HERE / "compose.sh")
JID = "10000000001.0:1@s.whatsapp.net"
CHAT = "120000000000000001@g.us"


def tool(name):
    path = shutil.which(name, path="/usr/local/bin:/usr/bin:/bin")
    if not path:
        raise unittest.SkipTest(f"{name} not installed")
    return path


class Keys:
    """Throwaway age and Ed25519 keys in a private directory."""

    def __init__(self, root: Path):
        self.root = root
        root.mkdir(mode=0o700)
        self.identity = root / "restore.agekey"
        subprocess.run([tool("age-keygen"), "-o", str(self.identity)], check=True, capture_output=True)
        self.recipient = subprocess.run([tool("age-keygen"), "-y", str(self.identity)], check=True,
                                        capture_output=True, text=True).stdout.strip()
        self.identity2 = root / "restore2.agekey"
        subprocess.run([tool("age-keygen"), "-o", str(self.identity2)], check=True, capture_output=True)
        self.recipient2 = subprocess.run([tool("age-keygen"), "-y", str(self.identity2)], check=True,
                                         capture_output=True, text=True).stdout.strip()
        self.signing = root / "signing_ed25519"
        subprocess.run([tool("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(self.signing)],
                       check=True)
        self.public = (root / "signing_ed25519.pub").read_text().split()[1]
        self.other = root / "other_ed25519"
        subprocess.run([tool("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(self.other)],
                       check=True)
        self.other_public = (root / "other_ed25519.pub").read_text().split()[1]
        self.encrypted = root / "encrypted_ed25519"
        subprocess.run([tool("ssh-keygen"), "-q", "-t", "ed25519", "-N", "synthetic-pass", "-C", "", "-f",
                        str(self.encrypted)], check=True)
        self.rsa = root / "rsa_key"
        subprocess.run([tool("ssh-keygen"), "-q", "-t", "rsa", "-b", "2048", "-N", "", "-C", "", "-f",
                        str(self.rsa)], check=True)


class BackupHost(FakeHost):
    """FakeHost plus the reader container: create/inspect/rm/kill are synthetic,
    start runs the real reader locally on the synthetic volume directories."""

    def __init__(self, root, environ):
        super().__init__(root, environ)
        self.created = {}           # cid -> create argv
        self.removed = []
        self.killed = []
        self.started = []
        self.reader_prefix = ""     # Python code run in the reader before main (fault injection)
        self.reader_item_hook = None
        self.after_create = None
        self.leftover = False

    def _runtime(self, args):
        if args[:1] == ["create"]:
            cid = os.urandom(32).hex()
            self.created[cid] = ["/fake/bin/podman", *args]
            if self.after_create:
                self.after_create(cid)
            return 0, cid + "\n"
        if args[:1] == ["inspect"] and args[-1] in self.created:
            item = self.reader_item(args[-1])
            if self.reader_item_hook:
                self.reader_item_hook(item)
            return 0, json.dumps([item])
        if args[:1] == ["rm"]:
            self.removed.append(args[1])
            return 0, ""
        if args[:1] == ["kill"]:
            self.killed.append(args[-1])
            return 0, ""
        if args[:1] == ["ps"] and args[args.index("--filter") + 1].startswith("id="):
            cid = args[args.index("--filter") + 1][3:]
            return 0, json.dumps([{"Id": cid, "State": "exited", "Labels": {}}] if self.leftover else [])
        if args[:2] == ["image", "inspect"]:
            for item in self.images.values():
                if args[2] in (item["Id"], "sha256:" + item["Id"]):
                    return 0, json.dumps([item])
        return super()._runtime(args)

    def reader_item(self, cid):
        argv = self.created[cid]
        image_index = next(i for i, a in enumerate(argv) if a.startswith("sha256:"))
        mounts = []
        for i, a in enumerate(argv):
            if a == "--mount":
                opts = dict(o.split("=", 1) for o in argv[i + 1].split(","))
                mount = {"Type": opts["type"], "Destination": opts["dst"], "RW": opts.get("ro") != "true"}
                mount["Name" if opts["type"] == "volume" else "Source"] = opts["src"]
                if opts["type"] == "volume":
                    mount["Source"] = self.volumes[opts["src"]]["Mountpoint"] if opts["src"] in self.volumes else ""
                mounts.append(mount)
        return {
            "Id": cid, "Image": argv[image_index][len("sha256:"):],
            "Config": {"CreateCommand": argv, "User": "10001:10001", "Tty": False, "OpenStdin": True,
                       "Entrypoint": "/usr/local/bin/python3", "Cmd": argv[image_index + 1:],
                       "Env": ["container=podman"]},
            "HostConfig": {"ReadonlyRootfs": True, "NetworkMode": "none", "Privileged": False,
                           "LogConfig": {"Type": "none"}, "CapAdd": [],
                           "CapDrop": ["CAP_" + c for c in sorted(preflight._PODMAN_DEFAULT_CAPS)],
                           "SecurityOpt": ["no-new-privileges"], "PortBindings": {}, "Devices": [], "Tmpfs": {},
                           "AutoRemove": True, "RestartPolicy": {"Name": "", "MaximumRetryCount": 0},
                           "PidsLimit": 32},
            "State": {"Status": "created", "Running": False},
            "Mounts": mounts,
        }

    def backup_reader_argv(self, cli, cid):
        argv = self.created[cid]
        self.started.append(cid)
        mp = {}
        for i, a in enumerate(argv):
            if a == "--mount" and "type=volume" in argv[i + 1]:
                opts = dict(o.split("=", 1) for o in argv[i + 1].split(","))
                mp[opts["dst"]] = self.volumes[opts["src"]]["Mountpoint"]
        code = ("import sys\nsys.path.insert(0, %r)\nimport backup_reader as r\n" % str(preflight.HERE)
                + self.reader_prefix + "\nraise SystemExit(r.main(sys.argv[1:]))\n")
        return [sys.executable, "-I", "-B", "-c", code, "stream", mp["/data/session"], mp["/data/messages"],
                mp.get("/data/media/downloads", "-"), str(os.getuid()), str(os.getgid())]


def make_session_db(path: Path, devices: int = 1) -> None:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE whatsmeow_version (version INTEGER, compat INTEGER)")
    con.execute("INSERT INTO whatsmeow_version VALUES (16, 8)")
    con.execute("CREATE TABLE whatsmeow_device (jid TEXT PRIMARY KEY, registration_id BIGINT, noise_key BLOB)")
    for i in range(devices):
        con.execute("INSERT INTO whatsmeow_device VALUES (?, ?, ?)", (f"1000000000{i + 1}.0:1@s.whatsapp.net", i,
                                                                      os.urandom(32)))
    con.execute("CREATE TABLE whatsmeow_sessions (their_id TEXT, session BLOB)")
    con.executemany("INSERT INTO whatsmeow_sessions VALUES (?, ?)", [(JID, os.urandom(512)) for _ in range(50)])
    con.commit()
    con.close()
    path.chmod(0o600)


def make_messages_db(path: Path) -> None:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT)")
    con.execute("CREATE TABLE messages (id TEXT, chat_jid TEXT, content TEXT)")
    con.execute("INSERT INTO chats VALUES (?, ?)", (CHAT, "synthetic group"))
    con.executemany("INSERT INTO messages VALUES (?, ?, ?)",
                    [(f"m{i}", CHAT, "synthetic message %d" % i) for i in range(200)])
    con.commit()
    con.close()
    path.chmod(0o600)


def digest(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class BackupCase(DeployTestCase):
    host_class = BackupHost

    @classmethod
    def setUpClass(cls):
        cls.keys_root = Path(tempfile.mkdtemp(prefix="wa-backup-keys-"))
        cls.keys = Keys(cls.keys_root / "k")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.keys_root, ignore_errors=True)

    def setUp(self):
        super().setUp()
        self.host = self.host_class(self.root, self.environ)
        self.keydir = self.root / "keys"
        self.keydir.mkdir(mode=0o700)
        for name in ("signing_ed25519",):
            shutil.copy2(self.keys.signing, self.keydir / name)
            (self.keydir / name).chmod(0o600)
        (self.keydir / "recipients.txt").write_text(f"# synthetic\n{self.keys.recipient}\n")
        (self.keydir / "allowed_signers").write_text(
            f'whatsapp-mcp-backup namespaces="whatsapp-mcp-backup" ssh-ed25519 {self.keys.public}\n')
        for name in ("recipients.txt", "allowed_signers"):
            (self.keydir / name).chmod(0o644)
        self.backup_dir = self.root / "backups"
        self.values.update(BACKUP_DIR=str(self.backup_dir),
                           BACKUP_RECIPIENT_FILE=str(self.keydir / "recipients.txt"),
                           BACKUP_SIGNING_KEY=str(self.keydir / "signing_ed25519"),
                           BACKUP_ALLOWED_SIGNERS_FILE=str(self.keydir / "allowed_signers"))
        self.write_config()
        self.provision()
        self.populate()

    def populate(self, account=None):
        account = account or self.account
        self.mp = {kind: Path(self.host.volumes[f"wa-{account}-{kind}"]["Mountpoint"]) for kind in
                   preflight.VOLUME_KINDS}
        for d in self.mp.values():
            d.chmod(0o700)
        lock = self.mp["session"] / "session.lock"
        lock.touch()
        lock.chmod(0o600)
        make_session_db(self.mp["session"] / "whatsapp.db")
        make_messages_db(self.mp["messages"] / "messages.db")
        for i in range(3):
            f = self.mp["downloads"] / f"image-{i:032x}.jpg"
            f.write_bytes(os.urandom(1000 + i))
            f.chmod(0o600)
        partial = self.mp["downloads"] / ".partial-0123456789abcdef01234567"
        partial.write_bytes(b"x")
        partial.chmod(0o600)

    def sources(self):
        files = [self.mp["session"] / "whatsapp.db", self.mp["messages"] / "messages.db",
                 *sorted(self.mp["downloads"].iterdir())]
        return {str(f): (digest(f), os.stat(f).st_mtime_ns, os.stat(f).st_ino) for f in files}

    def backup(self, *flags):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = preflight.main(["backup", self.account, *flags], self.host)
        self.out, self.err = out.getvalue(), err.getvalue()
        return code

    def published(self):
        acc = self.backup_dir / self.account
        return sorted(p.name for p in acc.iterdir() if not p.name.startswith(".")) if acc.exists() else []

    def staging(self):
        acc = self.backup_dir / self.account
        return sorted(p.name for p in acc.iterdir() if p.name.startswith(".")) if acc.exists() else []

    def decrypt(self, name=None, identity=None):
        name = name or self.published()[-1]
        enc = self.backup_dir / self.account / name / "backup.tar.age"
        r = subprocess.run([tool("age"), "--decrypt", "-i", str(identity or self.keys.identity), str(enc)],
                           capture_output=True, check=True)
        return r.stdout

    def members(self, plain):
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as tar:
            return {m.name: tar.extractfile(m).read() for m in tar.getmembers()}, [m.name for m in tar.getmembers()]


# --------------------------------------------------------------------------
# A: configuration and paths
# --------------------------------------------------------------------------

class ConfigTests(BackupCase):
    def test_plan_is_read_only(self):
        self.assertEqual(self.backup("--plan"), 0, self.err)
        self.assertIn("NOT CHECKED", self.out)
        self.assertIn("session_freshness=UNVERIFIED", self.out)
        self.assertFalse(self.backup_dir.exists())
        self.assertEqual(self.host.created, {})
        self.assertFalse((self.config_dir / "run" / f"{self.account}.lock").exists())
        self.assertNotIn(self.keys.recipient, self.out + self.err)
        self.assertNotIn(self.keys.public, self.out + self.err)

    def test_plan_with_downloads(self):
        self.assertEqual(self.backup("--plan", "--include-downloads"), 0, self.err)
        self.assertIn("downloads (completed files)", self.out)
        self.assertEqual(self.host.created, {})

    def test_missing_backup_configuration_refuses_only_the_backup(self):
        for key in ("BACKUP_RECIPIENT_FILE", "BACKUP_SIGNING_KEY", "BACKUP_ALLOWED_SIGNERS_FILE"):
            values = dict(self.values)
            del values[key]
            self.write_config(values)
            self.assertEqual(self.backup(), 2, key)
            self.assertIn(f"{key} is missing", self.err)
            self.assertEqual(self.host.created, {})
        cfg = preflight.load_account(self.host, self.paths(), self.account)  # bridge operations still parse
        self.assertEqual(cfg["BACKUP_DIR"], str(self.backup_dir))

    def test_default_backup_dir_is_resolved_without_shell_expansion(self):
        values = dict(self.values)
        del values["BACKUP_DIR"]
        self.write_config(values)
        (self.home / ".local" / "state").mkdir(parents=True, mode=0o700)
        self.assertEqual(self.backup("--plan"), 0, self.err)
        self.assertIn(str(self.home / ".local" / "state" / "whatsapp-mcp-backups"), self.out)

    def test_invalid_limit_values_are_rejected_by_the_parser(self):
        for key, value in (("BACKUP_MAX_TAR_MIB", "0"), ("BACKUP_MAX_TAR_MIB", "40000"),
                           ("BACKUP_TIMEOUT_SECONDS", "10"), ("BACKUP_MAX_SESSION_MIB", "-1"),
                           ("BACKUP_DIR", "relative/path"), ("BACKUP_DIR", "~/backups")):
            self.write_config(dict(self.values, **{key: value}))
            self.assertEqual(self.backup("--plan"), 1, (key, value))

    def test_backup_dir_must_be_private_and_not_a_symlink(self):
        self.backup_dir.mkdir()
        self.backup_dir.chmod(0o750)
        self.assertEqual(self.backup(), 2)
        self.assertEqual(list(self.backup_dir.iterdir()), [])
        self.backup_dir.rmdir()
        target = self.root / "elsewhere"
        target.mkdir(mode=0o700)
        self.backup_dir.symlink_to(target)
        self.assertEqual(self.backup(), 2)
        self.assertEqual(list(target.iterdir()), [])

    def test_backup_dir_must_not_overlap_protected_directories(self):
        for path in (str(self.data / "uploads" / "b"), str(self.config_dir / "b"), str(preflight.REPO / "b"),
                     str(self.data / "secrets"), str(self.home), "/tmp", str(self.home / ".ssh" / "b"),
                     str(self.home / ".local" / "share" / "containers" / "b")):
            self.write_config(dict(self.values, BACKUP_DIR=path))
            self.assertEqual(self.backup("--plan"), 2, path)

    def test_key_files_must_be_regular_private_and_outside_the_backup_dir(self):
        key = self.keydir / "signing_ed25519"
        key.chmod(0o640)
        self.assertEqual(self.backup(), 2)
        key.chmod(0o600)
        os.link(key, self.keydir / "second_link")
        self.assertEqual(self.backup(), 2)
        os.unlink(self.keydir / "second_link")
        (self.keydir / "recipients.txt").chmod(0o666)
        self.assertEqual(self.backup(), 2)
        (self.keydir / "recipients.txt").chmod(0o644)
        link = self.keydir / "allowed_link"
        link.symlink_to(self.keydir / "allowed_signers")
        self.write_config(dict(self.values, BACKUP_ALLOWED_SIGNERS_FILE=str(link)))
        self.assertEqual(self.backup(), 2)
        self.backup_dir.mkdir(mode=0o700)
        inside = self.backup_dir / "recipients.txt"
        shutil.copy2(self.keydir / "recipients.txt", inside)
        self.write_config(dict(self.values, BACKUP_RECIPIENT_FILE=str(inside)))
        self.assertEqual(self.backup(), 2)
        self.assertEqual(self.host.created, {})

    def test_only_age_x25519_recipients(self):
        rec = self.keydir / "recipients.txt"
        for text, code in ((f"{self.keys.recipient}\n{self.keys.recipient}\n", 2), ("# nothing\n", 2),
                           ("age1yubikey1qwertyqwertyqwertyqwertyqwertyqwertyqwertyqwertyqwertyqw\n", 2),
                           (f"ssh-ed25519 {self.keys.public}\n", 2),
                           (self.keys.identity.read_text(), 4)):
            rec.write_text(text)
            self.assertEqual(self.backup(), code, text[:30])
            self.assertNotIn("AGE-SECRET-KEY", self.err)
        self.assertEqual(self.host.created, {})

    def test_allowed_signers_and_signing_key_rules(self):
        signers = self.keydir / "allowed_signers"
        for line in (f'other namespaces="whatsapp-mcp-backup" ssh-ed25519 {self.keys.public}',
                     f'whatsapp-mcp-backup namespaces="file" ssh-ed25519 {self.keys.public}',
                     f'whatsapp-mcp-backup cert-authority ssh-ed25519 {self.keys.public}',
                     f'whatsapp-mcp-backup ssh-ed25519 {self.keys.public}'):
            signers.write_text(line + "\n")
            self.assertEqual(self.backup(), 2, line[:40])
        signers.write_text(f'whatsapp-mcp-backup namespaces="whatsapp-mcp-backup" ssh-ed25519 '
                           f'{self.keys.other_public}\n')
        self.assertEqual(self.backup(), 2)
        self.assertIn("not in BACKUP_ALLOWED_SIGNERS_FILE", self.err)
        signers.write_text(f'whatsapp-mcp-backup namespaces="whatsapp-mcp-backup" ssh-ed25519 {self.keys.public}\n')
        for source in (self.keys.encrypted, self.keys.rsa):
            shutil.copy2(source, self.keydir / "signing_ed25519")
            self.assertEqual(self.backup(), 2, source.name)
            self.assertIn("unencrypted OpenSSH Ed25519", self.err)
        self.assertEqual(self.host.created, {})

    def test_network_filesystem_is_refused(self):
        info = f"36 1 0:30 / / rw - cifs //192.0.2.1/share rw\n"
        with mock.patch.object(BackupHost, "mountinfo", return_value=info):
            self.assertEqual(self.backup("--plan"), 2)
        self.assertIn("local filesystem", self.out)

    def test_mountinfo_parsing(self):
        text = ("1 0 8:1 / / rw - ext4 /dev/sda rw\n2 1 0:5 / /mnt/z rw - cifs //h/s rw\n"
                "3 1 0:6 / /mnt/with\\040space rw shared:1 - xfs /dev/sdb rw\n")
        self.assertEqual(backup.parse_mountinfo_fs(text, "/home/x"), "ext4")
        self.assertEqual(backup.parse_mountinfo_fs(text, "/mnt/z/backup"), "cifs")
        self.assertEqual(backup.parse_mountinfo_fs(text, "/mnt/zz"), "ext4")
        self.assertEqual(backup.parse_mountinfo_fs(text, "/mnt/with space/b"), "xfs")

    def test_docker_runtime_is_not_supported_yet(self):
        self.write_config(dict(self.values, RUNTIME="docker", DOCKER_ENDPOINT="unix:///run/docker.sock"))
        self.assertEqual(self.backup(), 2)
        self.assertIn("07.8", self.err)

    def test_usage(self):
        for args in (["backup"], ["backup", self.account, "--plan", "--plan"], ["backup", self.account, "--force"],
                     ["backup", "Bad_Account"], ["backup", self.account, "--plan", "--include-downloads", "x"]):
            with mock.patch("sys.stderr", io.StringIO()):
                self.assertEqual(preflight.main(args, self.host), 2, args)


# --------------------------------------------------------------------------
# B: offline state and locks
# --------------------------------------------------------------------------

class OfflineTests(BackupCase):
    def container(self, kind, state="running", **inspect):
        cid = os.urandom(32).hex()
        self.host.containers[f"volume=wa-{self.account}-{kind}"] = [{"Id": cid, "State": state, "Labels": {
            "com.docker.compose.project": f"wa-{self.account}", "com.docker.compose.service": "mcp"}}]
        if inspect:
            self.host.inspect[cid] = inspect
        return cid

    def test_running_bridge_or_mcp_refuses_before_anything_is_created(self):
        for kind in preflight.VOLUME_KINDS:
            self.host.containers = {}
            self.container(kind)
            self.assertEqual(self.backup(), 4, kind)
            self.assertIn("is in use by a container", self.err)
            self.assertEqual(self.host.created, {})
            self.assertEqual(self.published() + self.staging(), [])

    def test_restartable_stopped_container_counts_as_holding(self):
        self.container("session", "exited", State={"Status": "exited", "Running": False, "StoppedByUser": False})
        self.assertEqual(self.backup(), 4)

    def test_explicitly_stopped_bridge_allows_the_backup(self):
        self.container("session", "exited", State={"Status": "exited", "Running": False, "StoppedByUser": True})
        self.assertEqual(self.backup(), 0, self.err)

    def test_unclear_container_assignment_refuses(self):
        self.host.containers[f"label=ch.klf.whatsapp-mcp.account={self.account}"] = [
            {"Id": "f" * 64, "State": "exited", "Labels": {"ch.klf.whatsapp-mcp.account": self.account}}]
        self.assertEqual(self.backup(), 4)
        self.assertEqual(self.host.created, {})

    def test_account_lock_held_refuses(self):
        held = preflight.AccountLock(self.ctx())
        self.addCleanup(held.release)
        self.assertEqual(self.backup(), 4)
        self.assertIn("another lifecycle operation", self.err)
        self.assertEqual(self.host.created, {})

    def test_session_lock_held_refuses_without_staging(self):
        fd = os.open(self.mp["session"] / "session.lock", os.O_RDONLY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        self.assertEqual(self.backup(), 4)
        self.assertIn("session is in use", self.err)
        self.assertEqual(self.published() + self.staging(), [])
        self.assertEqual(len(self.host.started), 1)

    def test_journal_wal_shm_refuse(self):
        for name in ("whatsapp.db-journal", "whatsapp.db-wal", "whatsapp.db-shm"):
            f = self.mp["session"] / name
            f.write_bytes(b"")
            self.assertEqual(self.backup(), 4, name)
            self.assertIn("journal", self.err)
            f.unlink()
        f = self.mp["messages"] / "messages.db-journal"
        f.write_bytes(b"")
        self.assertEqual(self.backup(), 4)
        self.assertEqual(self.published() + self.staging(), [])

    def test_missing_or_unsafe_session_lock_refuses(self):
        lock = self.mp["session"] / "session.lock"
        lock.chmod(0o644)
        self.assertEqual(self.backup(), 4)
        lock.unlink()
        self.assertEqual(self.backup(), 4)
        self.assertIn("no session.lock", self.err)

    def test_reader_holds_the_session_lock_for_the_whole_stream(self):
        """While the reader streams, a bridge could not take the session lock."""
        flag = self.root / "probe"
        self.host.reader_prefix = (
            "import fcntl, os\n_orig = r._stream_bytes\n"
            "def probe(*a, **k):\n"
            "    fd = os.open(%r, os.O_RDONLY)\n"
            "    try:\n        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); res = 'free'\n"
            "    except BlockingIOError:\n        res = 'held'\n"
            "    open(%r, 'w').write(res)\n    return _orig(*a, **k)\n"
            "r._stream_bytes = probe\n" % (str(self.mp["session"] / "session.lock"), str(flag)))
        self.assertEqual(self.backup(), 0, self.err)
        self.assertEqual(flag.read_text(), "held")


# --------------------------------------------------------------------------
# C: databases and archive
# --------------------------------------------------------------------------

class ArchiveTests(BackupCase):
    def test_default_backup_contents_hashes_and_unchanged_sources(self):
        before = self.sources()
        self.assertEqual(self.backup(), 0, self.err)
        self.assertEqual(self.sources(), before)
        [name] = self.published()
        self.assertRegex(name, r"^\d{8}T\d{6}Z-[0-9a-f-]{36}$")
        self.assertEqual(self.out.strip(), str(self.backup_dir / self.account / name))
        files, order = self.members(self.decrypt())
        self.assertEqual(order, ["session/whatsapp.db", "messages/messages.db", "config/account.conf",
                                 "MANIFEST.json"])
        self.assertEqual(files["session/whatsapp.db"], (self.mp["session"] / "whatsapp.db").read_bytes())
        self.assertEqual(files["messages/messages.db"], (self.mp["messages"] / "messages.db").read_bytes())
        self.assertEqual(files["config/account.conf"],
                         (self.config_dir / "accounts" / f"{self.account}.conf").read_bytes())
        manifest = json.loads(files["MANIFEST.json"])
        self.assertEqual(manifest["session_freshness"], "UNVERIFIED")
        self.assertEqual(manifest["format_version"], 2)
        self.assertEqual(manifest["session_registry"], {"status": "UNREGISTERED", "instance_id": None,
                                                        "generation": None, "generation_status": "NONE"})
        self.assertEqual(manifest["account"], self.account)
        self.assertEqual(manifest["session"], {"integrity": "ok", "whatsmeow_version": 16, "whatsmeow_compat": 8,
                                               "device_count": 1})
        self.assertEqual(manifest["messages"]["schema_version"], "UNVERSIONED")
        self.assertTrue(manifest["status"]["complete"])
        self.assertEqual(manifest["deployment"]["min_revision"], preflight.MIN_REVISION)
        self.assertEqual(manifest["deployment"]["policy_version"], 2)
        self.assertEqual(manifest["images"]["mcp"]["id"],
                         "sha256:" + self.host.images[self.values["MCP_IMAGE"]]["Id"])
        for m in manifest["members"]:
            self.assertEqual(m["sha256"], hashlib.sha256(files[m["path"]]).hexdigest())
        self.assertIn("not requested", manifest["components"]["downloads"])
        with tarfile.open(fileobj=io.BytesIO(self.decrypt())) as tar:
            for m in tar.getmembers():
                self.assertTrue(m.isfile())
                self.assertEqual((m.mode, m.uid, m.gid), (0o600, 10001, 10001))

    def test_downloads_only_when_requested_without_temporary_files(self):
        self.assertEqual(self.backup("--include-downloads"), 0, self.err)
        files, order = self.members(self.decrypt())
        names = [n for n in order if n.startswith("downloads/")]
        self.assertEqual(names, sorted(f"downloads/image-{i:032x}.jpg" for i in range(3)))
        self.assertEqual(order[-1], "MANIFEST.json")
        manifest = json.loads(files["MANIFEST.json"])
        self.assertEqual(manifest["components"]["downloads"], "included")
        self.assertIn("1 temporary", manifest["components"]["temporary_downloads"])
        self.assertFalse(any(".partial" in n for n in order))
        created = list(self.host.created.values())[0]
        self.assertIn("type=volume,src=wa-account-a-downloads,dst=/data/media/downloads,ro=true", created)

    def test_downloads_volume_is_not_mounted_by_default(self):
        self.assertEqual(self.backup(), 0, self.err)
        created = list(self.host.created.values())[0]
        self.assertFalse(any("downloads" in a for a in created))

    def test_corrupt_database_fails_without_staging(self):
        db = self.mp["messages"] / "messages.db"
        data = bytearray(db.read_bytes())
        data[100:4096] = os.urandom(3996)
        db.write_bytes(bytes(data))
        self.assertEqual(self.backup(), 1)
        self.assertIn("integrity", self.err)
        self.assertEqual(self.published() + self.staging(), [])

    def test_integrity_check_findings_fail(self):
        """integrity_check reports problems as rows, without an exception."""
        db = self.mp["messages"] / "messages.db"
        con = sqlite3.connect(db)
        con.execute("CREATE INDEX messages_content ON messages(content)")
        con.commit()
        con.execute("PRAGMA writable_schema=ON")
        con.execute("DELETE FROM sqlite_master WHERE name='messages_content'")
        con.commit()
        con.close()
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        self.assertNotEqual(con.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
        con.close()
        self.assertEqual(self.backup(), 1)
        self.assertIn("integrity", self.err)
        self.assertEqual(self.published() + self.staging(), [])

    def test_device_count_must_be_exactly_one(self):
        for devices in (0, 2):
            db = self.mp["session"] / "whatsapp.db"
            db.unlink()
            make_session_db(db, devices)
            self.assertEqual(self.backup(), 1, devices)
            self.assertIn("exactly one device", self.err)
            self.assertNotIn("10000000001", self.err + self.out)
        self.assertEqual(self.published() + self.staging(), [])

    def test_missing_schema_version_fails(self):
        db = self.mp["session"] / "whatsapp.db"
        con = sqlite3.connect(db)
        con.execute("DROP TABLE whatsmeow_version")
        con.commit()
        con.close()
        self.assertEqual(self.backup(), 1)
        self.assertIn("schema version", self.err)

    def test_unsafe_download_entries_refuse(self):
        d = self.mp["downloads"]
        cases = []
        (d / "link.jpg").symlink_to(d / f"image-{0:032x}.jpg")
        cases.append(d / "link.jpg")
        (d / "sub").mkdir(mode=0o700)
        cases.append(d / "sub")
        os.link(d / f"image-{1:032x}.jpg", d / "hard.jpg")
        cases.append(d / "hard.jpg")
        for path in cases:
            self.assertEqual(self.backup("--include-downloads"), 4, path.name)
            os.rmdir(path) if path.is_dir() and not path.is_symlink() else os.unlink(path)
        bad = d / f"image-{2:032x}.jpg"
        bad.chmod(0o644)
        self.assertEqual(self.backup("--include-downloads"), 4)
        self.assertEqual(self.published() + self.staging(), [])

    def test_unexpected_file_in_the_session_volume_refuses(self):
        (self.mp["session"] / "notes.txt").write_bytes(b"x")
        self.assertEqual(self.backup(), 4)
        self.assertIn("unexpected", self.err)

    def test_database_hardlink_or_mode_refuses(self):
        db = self.mp["session"] / "whatsapp.db"
        os.link(db, self.root / "second")
        self.assertEqual(self.backup(), 4)
        os.unlink(self.root / "second")
        db.chmod(0o640)
        self.assertEqual(self.backup(), 4)

    def test_limits(self):
        self.write_config(dict(self.values, BACKUP_MAX_SESSION_MIB="1"))
        db = self.mp["session"] / "whatsapp.db"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE padding (b BLOB)")
        con.executemany("INSERT INTO padding VALUES (?)", [(os.urandom(4096),) for _ in range(300)])
        con.commit()
        con.close()
        self.assertEqual(self.backup(), 1)
        self.assertIn("limit", self.err)
        self.write_config(dict(self.values, BACKUP_MAX_MEDIA_FILE_MIB="1"))
        big = self.mp["downloads"] / f"image-{9:032x}.jpg"
        big.write_bytes(os.urandom(MIB_PLUS))
        big.chmod(0o600)
        self.assertEqual(self.backup("--include-downloads"), 1)
        self.assertEqual(self.published() + self.staging(), [])

    def test_file_changing_while_read_aborts(self):
        self.host.reader_prefix = (
            "import os\n_orig = r._stream_file\n"
            "def change(out, fd, name, st):\n"
            "    m = _orig(out, fd, name, st)\n"
            "    if name == r.SESSION_MEMBER:\n"
            "        os.utime(%r, ns=(1, 1))\n"
            "    return m\n"
            "r._stream_file = change\n" % str(self.mp["session"] / "whatsapp.db"))
        self.assertEqual(self.backup(), 5)
        self.assertIn("changed", self.err)
        self.assertEqual(self.published(), [])
        self.assertEqual(len(self.staging()), 1)

    def test_secret_in_account_file_refuses(self):
        path = self.config_dir / "accounts" / f"{self.account}.conf"
        for text in (f"# {TOKEN}\n", "# AGE-SECRET-KEY-1SYNTHETIC\n", "# -----BEGIN OPENSSH PRIVATE KEY-----\n"):
            path.write_text(preflight_config(self.values) + text)
            self.assertEqual(self.backup(), 4, text[:12])
            self.assertIn("looks like it contains a token or key", self.err)
            self.assertNotIn(TOKEN, self.err)
        self.assertEqual(self.host.created, {})

    def test_manifest_contains_no_identities_or_keys(self):
        self.assertEqual(self.backup("--include-downloads"), 0, self.err)
        files, _ = self.members(self.decrypt())
        text = files["MANIFEST.json"].decode()
        for value in ("10000000001", "s.whatsapp.net", CHAT, "g.us", self.keys.recipient, self.keys.public, TOKEN,
                      "synthetic message"):
            self.assertNotIn(value, text)


MIB_PLUS = (1 << 20) + 1


def preflight_config(values):
    return "".join(f"{k}={v}\n" for k, v in values.items())


class StreamFormatTests(unittest.TestCase):
    LIMITS = {"session": 1 << 20, "messages": 1 << 20, "downloads": 1 << 20, "media_file": 1 << 16,
              "tar": 8 << 20}

    def stream(self, members, end=True):
        out = bytearray()
        for name, data in members:
            out += br.tar_header(name, len(data), 0) + data + bytes(br.padding(len(data)))
        if end:
            out += bytes(2 * br.BLOCK)
            out += bytes(-len(out) % br.RECORD)
        return bytes(out)

    def base(self):
        return [("session/whatsapp.db", b"s" * 700), ("messages/messages.db", b"m" * 10),
                ("config/account.conf", b"ACCOUNT_ID=a\n")]

    def manifest(self, members):
        listed = [{"path": n, "size": len(d), "sha256": hashlib.sha256(d).hexdigest()} for n, d in members]
        return json.dumps({"format": br.FORMAT, "format_version": br.FORMAT_VERSION, "session_freshness": "UNVERIFIED",
                           "members": listed, "status": {"complete": True}}).encode()

    def validate(self, data, downloads=False, chunk=777):
        v = br.StreamValidator(self.LIMITS, downloads)
        for i in range(0, len(data), chunk):
            v.feed(data[i:i + chunk])
        manifest = v.finish()
        br.check_manifest(manifest, v.members, {})
        return v

    def test_valid_stream_in_any_chunking_and_python_tarfile_reads_it(self):
        members = self.base()
        data = self.stream(members + [("MANIFEST.json", self.manifest(members))])
        for chunk in (1, 511, 512, 513, 4096, len(data)):
            self.validate(data, chunk=chunk)
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            self.assertEqual(len(tar.getmembers()), 4)

    def test_refused_streams(self):
        members = self.base()
        good = members + [("MANIFEST.json", self.manifest(members))]
        bad_manifest = members + [("MANIFEST.json", self.manifest(members[:2] + [("config/account.conf", b"X")]))]
        cases = {
            "order": [members[1], members[0], members[2], good[3]],
            "extra member after manifest": good + [("downloads/a.jpg", b"x")],
            "download without the flag": members + [("downloads/a.jpg", b"x"), good[3]],
            "manifest mismatch": bad_manifest,
            "missing manifest": members,
            "traversal": members + [("downloads/../x", b"x"), good[3]],
        }
        for what, ms in cases.items():
            with self.assertRaises(br.StreamError, msg=what):
                self.validate(self.stream(ms))
        data = bytearray(self.stream(good))
        data[200] ^= 1  # header checksum
        with self.assertRaises(br.StreamError):
            self.validate(bytes(data))
        with self.assertRaises(br.StreamError):
            self.validate(self.stream(good)[:-br.RECORD])  # truncated
        with self.assertRaises(br.StreamError):
            self.validate(self.stream(good) + b"x")  # trailing data
        with self.assertRaises(br.StreamError):
            self.validate(self.stream(good, end=False))

    def test_size_limits(self):
        members = [("session/whatsapp.db", b"s" * ((1 << 20) + 1))] + self.base()[1:]
        with self.assertRaises(br.StreamError):
            self.validate(self.stream(members + [("MANIFEST.json", self.manifest(members))]))
        members = self.base()
        data = self.stream(members + [("MANIFEST.json", self.manifest(members))])
        self.validate(data)
        v = br.StreamValidator(dict(self.LIMITS, tar=len(data) - 1), False)
        with self.assertRaisesRegex(br.StreamError, "BACKUP_MAX_TAR_MIB"):
            v.feed(data)

    def test_secret_heuristic(self):
        self.assertTrue(br.config_secret_problem("# " + "ab" * 32))
        self.assertTrue(br.config_secret_problem("X=AGE-SECRET-KEY-1ABC"))
        self.assertFalse(br.config_secret_problem("MCP_IMAGE_ID=sha256:" + "a" * 64 + "\nSEND_ALLOWLIST=10000000001"))


# --------------------------------------------------------------------------
# D: cryptography
# --------------------------------------------------------------------------

class CryptoTests(BackupCase):
    def test_signature_verifies_only_in_the_backup_namespace(self):
        self.assertEqual(self.backup(), 0, self.err)
        d = self.backup_dir / self.account / self.published()[0]
        self.assertEqual(sorted(p.name for p in d.iterdir()), ["backup.tar.age", "backup.tar.age.sig"])
        for ns, expected in (("whatsapp-mcp-backup", 0), ("file", 255)):
            with open(d / "backup.tar.age", "rb") as data:
                r = subprocess.run([tool("ssh-keygen"), "-Y", "verify", "-f", str(self.keydir / "allowed_signers"),
                                    "-I", "whatsapp-mcp-backup", "-n", ns, "-s", str(d / "backup.tar.age.sig")],
                                   stdin=data, capture_output=True)
            self.assertEqual(r.returncode, expected, ns)

    def test_sign_and_verify_with_real_ssh_keygen(self):
        data = self.root / "data.bin"
        data.write_bytes(os.urandom(5000))
        other = self.root / "other_signers"
        other.write_text(f'whatsapp-mcp-backup namespaces="whatsapp-mcp-backup" ssh-ed25519 {self.keys.other_public}\n')
        fds = {name: os.open(path, os.O_RDONLY) for name, path in (
            ("key", self.keydir / "signing_ed25519"), ("signers", self.keydir / "allowed_signers"),
            ("other", other), ("data", data))}
        self.addCleanup(lambda: [os.close(fd) for fd in fds.values()])
        sig = backup.sign(preflight, self.host, fds["key"], fds["data"])
        (self.root / "sig").write_bytes(sig)
        sig_fd = os.open(self.root / "sig", os.O_RDONLY)
        self.addCleanup(os.close, sig_fd)
        self.assertTrue(backup.verify(preflight, self.host, fds["signers"], fds["data"], sig_fd))
        self.assertFalse(backup.verify(preflight, self.host, fds["other"], fds["data"], sig_fd))
        data.write_bytes(os.urandom(5000))
        tampered = os.open(data, os.O_RDONLY)
        self.addCleanup(os.close, tampered)
        self.assertFalse(backup.verify(preflight, self.host, fds["signers"], tampered, sig_fd))

    def test_several_recipients_can_decrypt(self):
        (self.keydir / "recipients.txt").write_text(f"{self.keys.recipient}\n{self.keys.recipient2}\n")
        self.assertEqual(self.backup(), 0, self.err)
        self.assertEqual(self.decrypt(identity=self.keys.identity), self.decrypt(identity=self.keys.identity2))

    def test_no_plaintext_anywhere(self):
        self.assertEqual(self.backup("--include-downloads"), 0, self.err)
        session = (self.mp["session"] / "whatsapp.db").read_bytes()
        for path in self.backup_dir.rglob("*"):
            self.assertIn(path.name, (self.account, self.published()[0], "backup.tar.age", "backup.tar.age.sig"))
            if path.is_file():
                data = path.read_bytes()
                self.assertNotIn(b"SQLite format 3", data)
                self.assertNotIn(b"ACCOUNT_ID=", data)
                self.assertNotIn(session[4096:4160], data)
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            else:
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o700)

    def test_age_failure_leaves_staging_and_publishes_nothing(self):
        fake = self.root / "bin" / "age"
        fake.write_text("#!/bin/sh\ncat >/dev/null\nexit 3\n")
        fake.chmod(0o700)
        self.host.environ["WA_DEPLOY_AGE_CLI"] = str(fake)
        self.assertEqual(self.backup(), 5)
        self.assertIn("age failed", self.err)
        self.assertEqual(self.published(), [])
        [staging] = self.staging()
        self.assertIn(staging, self.err)

    def test_signing_failure_leaves_staging(self):
        with mock.patch.object(backup, "sign", side_effect=backup.BackupError("ssh-keygen could not sign the backup")):
            self.assertEqual(self.backup(), 5)
        self.assertEqual(self.published(), [])
        self.assertEqual(len(self.staging()), 1)

    def test_verification_failure_before_publication(self):
        with mock.patch.object(backup, "verify", return_value=False):
            self.assertEqual(self.backup(), 5)
        self.assertIn("does not verify", self.err)
        self.assertEqual(self.published(), [])


# --------------------------------------------------------------------------
# E: pipeline and publication
# --------------------------------------------------------------------------

class PublicationTests(BackupCase):
    def test_rename_without_noreplace_support_never_falls_back(self):
        with mock.patch.object(backup, "_renameat2", side_effect=OSError(errno.EINVAL, "x")):
            self.assertEqual(self.backup(), 5)
        self.assertIn("no fallback", self.err)
        self.assertEqual(self.published(), [])
        self.assertEqual(len(self.staging()), 1)

    def test_existing_target_is_never_overwritten(self):
        real = backup._renameat2

        def collide(sfd, src, dfd, dst):
            os.mkdir(dst, 0o700, dir_fd=dfd)
            (Path(f"/proc/self/fd/{dfd}") / dst / "keep").write_text("keep")
            return real(sfd, src, dfd, dst)
        with mock.patch.object(backup, "_renameat2", side_effect=collide):
            self.assertEqual(self.backup(), 5)
        [existing] = self.published()
        self.assertEqual(os.listdir(self.backup_dir / self.account / existing), ["keep"])
        self.assertEqual(len(self.staging()), 1)

    def test_failed_final_verification_is_published_unconfirmed(self):
        calls = []

        def verify(*args):
            calls.append(1)
            return len(calls) == 1
        with mock.patch.object(backup, "verify", side_effect=verify):
            self.assertEqual(self.backup(), 3)
        self.assertIn("published but not confirmed", self.err)
        self.assertEqual(len(self.published()), 1)
        self.assertEqual(self.staging(), [])

    def test_two_backups_never_share_a_directory(self):
        self.assertEqual(self.backup(), 0, self.err)
        self.assertEqual(self.backup(), 0, self.err)
        self.assertEqual(len(set(self.published())), 2)

    def test_reader_crash_mid_stream_publishes_nothing(self):
        self.host.reader_prefix = (
            "import os\n_orig = r._stream_file\n"
            "def crash(out, fd, name, st):\n"
            "    m = _orig(out, fd, name, st)\n"
            "    os._exit(1)\n"
            "r._stream_file = crash\n")
        self.assertEqual(self.backup(), 5)
        self.assertEqual(self.published(), [])
        self.assertEqual(len(self.staging()), 1)

    def test_timeout_kills_the_reader_and_publishes_nothing(self):
        pidfile = self.root / "reader.pid"
        self.host.reader_prefix = (
            "import os, time\n_orig = r._stream_file\n"
            "def slow(out, fd, name, st):\n"
            "    m = _orig(out, fd, name, st)\n"
            "    open(%r, 'w').write(str(os.getpid()))\n"
            "    time.sleep(60)\n    return m\n"
            "r._stream_file = slow\n" % str(pidfile))
        real = backup.load_settings

        def short(*args, **kwargs):
            s = real(*args, **kwargs)
            s.timeout = 2
            return s
        start = time.monotonic()
        with mock.patch.object(backup, "load_settings", side_effect=short):
            self.assertEqual(self.backup(), 5)
        self.assertLess(time.monotonic() - start, 30)
        self.assertIn("BACKUP_TIMEOUT_SECONDS", self.err)
        self.assertEqual(self.published(), [])
        self.assertTrue(self.host.killed)
        self.assertProcessGone(int(pidfile.read_text()))

    def test_signal_stops_the_run_without_orphans(self):
        pidfile = self.root / "reader.pid"
        self.host.reader_prefix = (
            "import os, time\n_orig = r._stream_file\n"
            "def slow(out, fd, name, st):\n"
            "    m = _orig(out, fd, name, st)\n"
            "    open(%r, 'w').write(str(os.getpid()))\n"
            "    time.sleep(60)\n    return m\n"
            "r._stream_file = slow\n" % str(pidfile))

        def send():
            for _ in range(200):
                if pidfile.exists() and pidfile.read_text():
                    break
                time.sleep(0.05)
            os.kill(os.getpid(), signal.SIGTERM)
        threading.Thread(target=send, daemon=True).start()
        self.assertEqual(self.backup(), 5)
        self.assertIn("interrupted", self.err)
        self.assertEqual(self.published(), [])
        self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)
        self.assertProcessGone(int(pidfile.read_text()))

    def assertProcessGone(self, pid):
        for _ in range(100):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.05)
        self.fail("reader process still running")

    def test_container_configuration_difference_never_starts_it(self):
        for change in ({"HostConfig": {"NetworkMode": "bridge"}}, {"HostConfig": {"LogConfig": {"Type": "journald"}}},
                       {"HostConfig": {"ReadonlyRootfs": False}}, {"HostConfig": {"CapAdd": ["CAP_NET_RAW"]}},
                       {"Config": {"User": "0:0"}}, {"Config": {"Env": ["container=podman", "X=1"]}},
                       {"Config": {"Tty": True}}, {"HostConfig": {"Privileged": True}}):
            self.host.removed.clear()
            self.host.started.clear()

            def hook(item, change=change):
                for k, v in change.items():
                    item[k].update(v)
            self.host.reader_item_hook = hook
            self.assertEqual(self.backup(), 4, change)
            self.assertIn("never started", self.err)
            self.assertEqual(self.host.started, [])
            self.assertEqual(len(self.host.removed), 1)
        self.assertEqual(self.published() + self.staging(), [])

    def test_writable_or_extra_mount_never_starts(self):
        def writable(item):
            item["Mounts"][1]["RW"] = True
        self.host.reader_item_hook = writable
        self.assertEqual(self.backup(), 4)

        def extra(item):
            item["Mounts"].append({"Type": "bind", "Source": "/run/user/1000/podman/podman.sock",
                                   "Destination": "/run/podman.sock", "RW": False})
        self.host.reader_item_hook = extra
        self.assertEqual(self.backup(), 4)
        self.assertEqual(self.host.started, [])

    def test_volume_created_by_the_engine_is_never_accepted(self):
        def recreate(cid):
            name = f"wa-{self.account}-messages"
            self.host.volumes[name] = dict(self.host.volumes[name], Labels={})
        self.host.after_create = recreate
        self.assertEqual(self.backup(), 4)
        self.assertEqual(self.host.started, [])

    def test_leftover_reader_container_is_reported(self):
        self.host.leftover = True
        self.assertEqual(self.backup(), 0, self.err)
        self.assertIn("still exists", self.err)


# --------------------------------------------------------------------------
# F: privacy and isolation
# --------------------------------------------------------------------------

class IsolationTests(BackupCase):
    def test_reader_container_arguments(self):
        self.assertEqual(self.backup("--include-downloads"), 0, self.err)
        [argv] = self.host.created.values()
        joined = " ".join(argv)
        for flag in ("--network none", "--log-driver none", "--user 10001:10001", "--read-only",
                     "--read-only-tmpfs=false", "--cap-drop ALL", "--security-opt no-new-privileges", "--rm"):
            self.assertIn(flag, joined)
        for forbidden in ("--privileged", "-p ", "--publish", "--tty", "-t ", "podman.sock", "docker.sock",
                          str(self.token), "uploads", str(self.keydir), str(self.config_dir), "--env", "-e "):
            self.assertNotIn(forbidden, joined)
        mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "--mount"]
        self.assertEqual(len(mounts), 4)
        self.assertTrue(all(m.endswith(",ro=true") for m in mounts))
        self.assertIn(f"type=bind,src={READER},dst=/opt/wa-backup/backup_reader.py,ro=true", mounts)
        image = "sha256:" + self.host.images[self.values["MCP_IMAGE"]]["Id"]
        self.assertIn(image, argv)
        self.assertNotIn(self.values["MCP_IMAGE"], argv)

    def test_output_contains_no_secrets_or_identities(self):
        self.write_config(dict(self.values, SEND_MODE="allowlist", SEND_ALLOWLIST="10000000001",
                               CHAT_SYNC_MODE="allowlist", CHAT_ALLOWLIST=CHAT))
        self.assertEqual(self.backup("--include-downloads"), 0, self.err)
        self.assertEqual(self.backup("--plan"), 0, self.err)
        for value in (TOKEN, "10000000001", CHAT, self.keys.recipient, self.keys.public, "AGE-SECRET-KEY",
                      "Traceback"):
            self.assertNotIn(value, self.out + self.err)

    def test_reader_errors_are_codes_without_tracebacks(self):
        r = subprocess.run([sys.executable, "-I", "-B", READER, "stream", "/nonexistent", "/nonexistent", "-",
                            "1", "1"], input=b"{}", capture_output=True)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stdout, b"")
        self.assertEqual(r.stderr, b"reader: input\n")
        r = subprocess.run([sys.executable, "-I", "-B", READER, "bogus"], input=b"", capture_output=True)
        self.assertEqual((r.returncode, r.stderr), (1, b"reader: input\n"))

    def test_other_accounts_are_not_touched(self):
        token_b = self.add_account("account-b", "b" * 64 + "\n", index=3, initialised=True)
        other = Path(self.host.volumes["wa-account-b-session"]["Mountpoint"])
        (other / "marker").write_text("b")
        before = sorted(p.name for p in other.iterdir())
        self.assertEqual(self.backup("--include-downloads"), 0, self.err)
        self.assertEqual(sorted(p.name for p in other.iterdir()), before)
        self.assertEqual(sorted(p.name for p in self.backup_dir.iterdir()), [self.account])
        [argv] = self.host.created.values()
        self.assertFalse(any("account-b" in a for a in argv))
        self.assertTrue(token_b.exists())

    def test_compose_sh_accepts_only_the_backup_flags(self):
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.home), "WA_DEPLOY_CONFIG_DIR": str(self.root / "none")}
        for args, code in ((["backup", "--force"], 2), (["backup", "--plan", "--plan"], 2),
                           (["backup", "--plan", "--include-downloads", "--x"], 2), (["backup", "x", "y", "z"], 2)):
            r = subprocess.run(["bash", COMPOSE_SH, self.account, *args], capture_output=True, env=env, timeout=30)
            self.assertEqual(r.returncode, code, args)
        r = subprocess.run(["bash", COMPOSE_SH, self.account, "backup", "--include-downloads", "--plan"],
                           capture_output=True, env=env, timeout=30)
        self.assertNotEqual(r.returncode, 2, r.stderr)  # accepted by compose.sh, refused later (no config dir)


if __name__ == "__main__":
    unittest.main()
