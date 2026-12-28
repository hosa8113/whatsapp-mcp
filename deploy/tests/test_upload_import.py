"""Upload import (compose.sh <account> import-upload <file>): synthetic files only.

The helper runs for real (FakeHost.run_helper starts it without a user
namespace and with the test user as the target owner); no container engine,
no bridge, no MCP server, no network.
"""

import errno
import json
import os
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import preflight
import upload_import as ui
from tests.support import BASE_CONFIG, DeployTestCase, MAPPED_GID, MAPPED_UID

REPO = preflight.REPO
HELPER = str(preflight.HERE / "upload_import.py")
PEM = b"-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n-----END OPENSSH PRIVATE KEY-----\n"


def checked(path):
    st = os.stat(path)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


class Dirs(unittest.TestCase):
    """A private upload directory (0700, own user) and a private source directory."""

    def setUp(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        import tempfile
        import shutil
        self.root = Path(tempfile.mkdtemp(prefix="wa-import-test-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.up = self.root / "uploads"
        self.up.mkdir(mode=0o700)
        self.src = self.root / "src"
        self.src.mkdir(mode=0o700)

    def source(self, name="file.pdf", data=b"synthetic content\n"):
        p = self.src / name
        p.write_bytes(data)
        return p

    def write(self, src, name=None, max_bytes=ui.MAX_UPLOAD_BYTES, meta=None, uid=None, gid=None, up=None):
        up = Path(up or self.up)
        fd = os.open(src, os.O_RDONLY | os.O_CLOEXEC)
        try:
            d = os.stat(up)
            ui.write_upload(fd, str(up), d.st_dev, d.st_ino, name or os.path.basename(src), meta or checked(src),
                            max_bytes, os.getuid() if uid is None else uid, os.getgid() if gid is None else gid)
        finally:
            os.close(fd)

    def code(self, *args, **kw):
        with self.assertRaises(ui.UploadImportError) as cm:
            self.write(*args, **kw)
        return cm.exception.code

    def listing(self):
        return sorted(os.listdir(self.up))


class TargetNameTests(unittest.TestCase):
    def test_valid(self):
        for name in ("rechnung.pdf", "Rechnung März 2026.pdf", "a b c.txt", "日本語.png", "x", "a" * 255,
                     "ü" * 127, "file.tar.gz", "Über_uns (v2).docx", "emoji 😀.jpg"):
            with self.subTest(name=name):
                self.assertEqual(ui.check_target_name(name), name)

    def test_invalid(self):
        for name in ("", ".", "..", ".hidden", ".env", "-x.pdf", "--help", "a/b", "a\\b", "a\x00b", "a\nb", "a\tb",
                     "a\x7fb", "a\u202eb.pdf", "a\u200bb", "a\u2028b", "a\ue000b", " lead.pdf", "trail.pdf ",
                     "trail.pdf\u00a0", "Ma\u0308rz.pdf", "a" * 256, "\u00fc" * 128, "\udcff.txt", ".import-x.partial"):
            with self.subTest(name=repr(name)), self.assertRaises(ui.UploadImportError) as cm:
                ui.check_target_name(name)
            if len(name) > 3:
                self.assertNotIn(name, str(cm.exception))

    def test_forbidden_names(self):
        for name in ("whatsapp.db", "messages.DB", "x.sqlite", "x.sqlite3", "messages.db-wal", "x-wal", "x-shm",
                     "x-journal", "server.key", "cert.pem", "a.p12", "a.pfx", "a.jks", "a.keystore", "id_rsa",
                     "ID_ED25519", "id_ecdsa", "bridge_token", "bridge.token", "session.lock"):
            with self.subTest(name=name), self.assertRaises(ui.UploadImportError) as cm:
                ui.check_target_name(name)
            self.assertEqual(cm.exception.code, "forbidden")

    def test_rules_match_bridge_and_mcp(self):
        go = (REPO / "whatsapp-bridge" / "media_files.go").read_text()
        py = (REPO / "whatsapp-mcp-server" / "media_files.py").read_text()
        suffixes = re.search(r"forbiddenUploadSuffixes = \[\]string\{(.*?)\}", go, re.S).group(1)
        self.assertEqual(set(re.findall(r'"([^"]+)"', suffixes)), set(ui._FORBIDDEN_SUFFIXES))
        names = re.search(r"forbiddenUploadNames = map\[string\]bool\{(.*?)\n\}", go, re.S).group(1)
        self.assertLessEqual(set(re.findall(r'"([^"]+)"', names)), ui._FORBIDDEN_NAMES)
        self.assertIn('b"SQLite format 3\\x00"', py)
        self.assertIn("PRIVATE KEY-----", go)

    def test_limit_matches_bridge_and_mcp(self):
        go = (REPO / "whatsapp-bridge" / "runtime_dirs.go").read_text()
        self.assertRegex(go, r"defaultMaxMediaBytes\s*=\s*64 << 20")
        self.assertEqual(ui.MAX_UPLOAD_BYTES, 64 << 20)
        sys.path.insert(0, str(REPO / "whatsapp-mcp-server"))
        cfg = (REPO / "whatsapp-mcp-server" / "config.py").read_text()
        self.assertIn("DEFAULT_MAX_MEDIA_BYTES = 64 << 20", cfg)
        compose = (preflight.HERE / "compose.yaml").read_text()
        self.assertNotIn("WHATSAPP_MEDIA_MAX_UPLOAD_BYTES", compose)  # no account overrides the default
        self.assertEqual(ui.CONTAINER_UPLOAD_DIR, "/data/media/uploads")
        self.assertIn("target: /data/media/uploads", compose)

    def test_forbidden_content(self):
        self.assertTrue(ui.forbidden_content(b"SQLite format 3\x00rest"))
        self.assertTrue(ui.forbidden_content(PEM))
        self.assertTrue(ui.forbidden_content(b"x" * 100 + b"-----BEGIN RSA PRIVATE KEY-----"))
        self.assertFalse(ui.forbidden_content(b"-----BEGIN CERTIFICATE-----"))
        self.assertFalse(ui.forbidden_content(b"%PDF-1.7"))


class OpenSourceTests(Dirs):
    def open(self, path, uid=None, **kw):
        src = ui.open_source(str(path), os.getuid() if uid is None else uid, **kw)
        self.addCleanup(src.close)
        return src

    def refused(self, path, *words, **kw):
        with self.assertRaises(ui.UploadImportError) as cm:
            self.open(path, **kw)
        for w in words:
            self.assertIn(w, str(cm.exception))
        self.assertNotIn(str(self.root), str(cm.exception))
        return cm.exception

    def test_regular_file(self):
        p = self.source("Rechnung März.pdf", b"abc")
        src = self.open(p)
        st = os.stat(p)
        self.assertEqual((src.dev, src.ino, src.size, src.name), (st.st_dev, st.st_ino, 3, "Rechnung März.pdf"))
        self.assertEqual(os.pread(src.fd, 10, 0), b"abc")
        flags = os.get_blocking(src.fd)
        self.assertFalse(flags)  # opened with O_NONBLOCK
        self.assertFalse(os.get_inheritable(src.fd))
        self.assertEqual(src.dirs[-1], (os.stat(self.src).st_dev, os.stat(self.src).st_ino))

    def test_relative_paths(self):
        p = self.source("rel.txt")
        src = self.open("./src/./rel.txt", cwd=str(self.root))
        self.assertEqual(src.ino, os.stat(p).st_ino)
        self.refused("src/../src/rel.txt", "..", cwd=str(self.root))

    def test_missing_and_types(self):
        self.refused(self.src / "missing", "does not exist")
        self.refused(self.src, "regular file")
        os.mkfifo(self.src / "fifo")
        self.refused(self.src / "fifo", "regular file")  # never opened: a FIFO cannot block
        s = socket.socket(socket.AF_UNIX)
        self.addCleanup(s.close)
        s.bind(str(self.src / "sock"))
        self.refused(self.src / "sock", "regular file")
        self.refused("/dev/null", "regular file")

    def test_symlinks(self):
        target = self.source("target.txt")
        os.symlink(target, self.src / "link")
        self.refused(self.src / "link", "symlink")
        os.symlink(self.src, self.root / "linked-dir")
        self.refused(self.root / "linked-dir" / "target.txt", "symlink")
        os.symlink("missing", self.src / "dangling")
        self.refused(self.src / "dangling", "symlink")

    def test_hard_link_owner_size(self):
        p = self.source("a.txt")
        os.link(p, self.src / "b.txt")
        self.refused(p, "hard link")
        q = self.source("c.txt", b"12345")
        self.refused(q, "owned by the current user", uid=os.getuid() + 1)
        self.refused(q, "upload limit", max_bytes=4)
        self.assertEqual(self.open(q, max_bytes=5).size, 5)

    def test_parent_swapped_between_check_and_open(self):
        d = self.src / "d"
        d.mkdir()
        (d / "f.txt").write_bytes(b"x")
        real_open = os.open

        def swapping(path, flags, *a, **kw):
            if path == "d" and kw.get("dir_fd") is not None and not getattr(swapping, "done", False):
                swapping.done = True
                os.rename(d, self.src / "d-old")
                os.symlink("/", d)
            return real_open(path, flags, *a, **kw)
        with mock.patch.object(ui.os, "open", swapping):
            self.refused(d / "f.txt")

    def swap_before_open(self, name, replace):
        """Replace the final component after its type check, right before it is opened."""
        real_open = os.open

        def swapping(path, flags, *a, **kw):
            if path == name and kw.get("dir_fd") is not None and not flags & os.O_DIRECTORY:
                replace()
            return real_open(path, flags, *a, **kw)
        return mock.patch.object(ui.os, "open", swapping)

    def test_file_swapped_for_a_symlink_before_open(self):
        p = self.source("f.txt")
        other = self.source("other.txt")

        def to_symlink():
            os.unlink(p)
            os.symlink(other, p)
        with self.swap_before_open("f.txt", to_symlink):
            self.refused(p, "cannot be opened (symlink")  # O_NOFOLLOW, not only the identity check

    def test_file_swapped_for_a_fifo_never_blocks(self):
        """O_NONBLOCK: a FIFO swapped in after the type check does not block the open."""
        p = self.source("f.txt")
        code = ("import os, sys\nsys.path.insert(0, %r)\nimport upload_import as ui\nreal = os.open\n"
                "def sw(path, flags, *a, **kw):\n"
                "    if path == 'f.txt' and kw.get('dir_fd') is not None and not flags & os.O_DIRECTORY:\n"
                "        os.unlink(%r); os.mkfifo(%r)\n"
                "    return real(path, flags, *a, **kw)\n"
                "ui.os.open = sw\n"
                "try:\n    ui.open_source(%r, os.getuid())\nexcept ui.UploadImportError as e:\n    print('refused', e)\n"
                % (str(preflight.HERE), str(p), str(p), str(p)))
        try:
            r = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            self.fail("opening a swapped-in FIFO blocked")
        self.assertIn("refused", r.stdout, r.stderr)

    def test_protected_directories(self):
        p = self.source("f.txt")
        src = self.open(p)
        self.assertIsNone(ui.protected_problem(src, [str(self.up), "/etc"]))
        self.assertIn("protected", ui.protected_problem(src, [str(self.src)]))
        self.assertIn("protected", ui.protected_problem(src, [str(self.root)]))
        # alias of a protected directory (here a symlink to it): refused by identity
        os.symlink(self.src, self.root / "alias")
        self.assertIn("identity", ui.protected_problem(src, [str(self.root / "alias")]))
        self.assertIsNone(ui.protected_problem(src, ["relative", "", str(self.root / "missing")]))


class WriteUploadTests(Dirs):
    def test_import(self):
        data = secrets.token_bytes(3 * ui.CHUNK + 17)
        p = self.source("Rechnung März 2026.pdf", data)
        self.write(p)
        f = self.up / "Rechnung März 2026.pdf"
        st = os.lstat(f)
        self.assertEqual(f.read_bytes(), data)
        self.assertEqual((stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode), st.st_nlink), (stat.S_IFREG, 0o600, 1))
        self.assertEqual((st.st_uid, st.st_gid), (os.getuid(), os.getgid()))
        self.assertEqual(self.listing(), ["Rechnung März 2026.pdf"])
        self.assertEqual(p.read_bytes(), data)  # source unchanged

    def test_empty_file(self):
        self.write(self.source("empty.txt", b""))
        self.assertEqual((self.up / "empty.txt").read_bytes(), b"")

    def test_limit(self):
        p = self.source("big.bin", b"x" * 1001)
        with mock.patch.object(ui, "fchown", mock.Mock(side_effect=AssertionError("temporary file created"))):
            self.assertEqual(self.code(p, max_bytes=1000), "too_large")  # refused before any file exists
        self.assertEqual(self.listing(), [])
        self.write(self.source("ok.bin", b"x" * 1000), max_bytes=1000)

    def test_full_limit_with_sparse_file(self):
        p = self.src / "limit.bin"
        with open(p, "wb") as f:
            f.truncate(ui.MAX_UPLOAD_BYTES + 1)
        self.assertEqual(self.code(p), "too_large")
        with open(p, "r+b") as f:
            f.truncate(ui.MAX_UPLOAD_BYTES)
        self.write(p)
        self.assertEqual(os.stat(self.up / "limit.bin").st_size, ui.MAX_UPLOAD_BYTES)

    def test_source_must_match_checked_file(self):
        p = self.source("a.txt", b"abc")
        meta = checked(p)
        p.write_bytes(b"abcd")
        self.assertEqual(self.code(p, meta=meta), "source")
        q = self.source("b.txt")
        self.assertEqual(self.code(q, meta=checked(p)), "source")
        os.link(q, self.src / "b2.txt")
        self.assertEqual(self.code(q), "source")
        self.assertEqual(self.listing(), [])

    def grow_during_copy(self, p, extra):
        real = ui.fchown

        def chown_then_grow(fd, uid, gid):  # after the first check, before the copy
            real(fd, uid, gid)
            with open(p, "ab") as f:
                f.write(extra)
        return mock.patch.object(ui, "fchown", chown_then_grow)

    def test_growing_file(self):
        p = self.source("grow.bin", b"x" * 900)
        with self.grow_during_copy(p, b"y" * 50):
            self.assertEqual(self.code(p, max_bytes=1000), "changed")
        p = self.source("grow2.bin", b"x" * 900)
        with self.grow_during_copy(p, b"y" * 500):  # the limit holds while copying
            self.assertEqual(self.code(p, max_bytes=1000), "too_large")
        self.assertEqual(self.listing(), [])

    def test_modified_file_same_size(self):
        p = self.source("mod.bin", b"a" * 100)
        os.utime(p, ns=(10**18, 10**18))
        real = ui.fchown

        def chown_then_modify(fd, uid, gid):
            real(fd, uid, gid)
            with open(p, "r+b") as f:
                f.write(b"b" * 100)
        with mock.patch.object(ui, "fchown", chown_then_modify):
            self.assertEqual(self.code(p), "changed")
        self.assertEqual(self.listing(), [])

    def test_forbidden_content(self):
        for name, data in (("db.bin", b"SQLite format 3\x00" + b"\x00" * 100), ("key.txt", PEM)):
            with self.subTest(name=name):
                self.assertEqual(self.code(self.source(name, data)), "forbidden")
        self.assertEqual(self.listing(), [])

    def test_name_checked_again(self):
        p = self.source("ok.txt")
        for name in ("../x", ".hidden", "a/b", "x.db"):
            with self.subTest(name=name):
                self.assertIn(self.code(p, name=name), ("name", "forbidden"))
        self.assertEqual(self.listing(), [])

    def test_existing_target_never_replaced(self):
        p = self.source("same.txt", b"new")
        (self.up / "same.txt").write_bytes(b"old")
        os.chmod(self.up / "same.txt", 0o600)
        before = os.stat(self.up / "same.txt")
        with mock.patch.object(ui, "fchown", mock.Mock(side_effect=AssertionError("temporary file created"))):
            self.assertEqual(self.code(p), "exists")  # refused before anything is written
        after = os.stat(self.up / "same.txt")
        self.assertEqual(((self.up / "same.txt").read_bytes(), before.st_ino, before.st_mtime_ns),
                         (b"old", after.st_ino, after.st_mtime_ns))
        os.symlink("/etc/passwd", self.up / "link.txt")
        self.assertEqual(self.code(self.source("link.txt")), "exists")
        self.assertTrue(os.path.islink(self.up / "link.txt"))
        self.assertEqual(self.listing(), ["link.txt", "same.txt"])

    def test_target_created_concurrently(self):
        p = self.source("race.txt", b"mine")
        real = ui.fchmod

        def chmod_then_race(fd, mode):
            real(fd, mode)
            (self.up / "race.txt").write_bytes(b"other")
        with mock.patch.object(ui, "fchmod", chmod_then_race):
            self.assertEqual(self.code(p), "exists")
        self.assertEqual((self.up / "race.txt").read_bytes(), b"other")
        self.assertEqual(self.listing(), ["race.txt"])

    def test_link_fallback_never_replaces(self):
        """Filesystems without RENAME_NOREPLACE: link + unlink of the own name."""
        p = self.source("fallback.txt", b"data")

        with mock.patch.object(ui.ctypes, "CDLL", lambda *a, **k: object()):
            self.write(p)
            self.assertEqual((self.up / "fallback.txt").read_bytes(), b"data")
            self.assertEqual(os.stat(self.up / "fallback.txt").st_nlink, 1)
            self.assertEqual(self.code(self.source("fallback.txt", b"x")), "exists")
        self.assertEqual(self.listing(), ["fallback.txt"])

    def test_link_fallback_unlink_failure_is_reported_as_published(self):
        """link succeeded, removing the temporary name failed: the file is
        visible with two links; reported as published, nothing removed."""
        p = self.source("two.txt", b"data")
        real_unlink = ui.os.unlink

        def failing_unlink(path, *a, **kw):
            if str(path).startswith(ui.TEMP_PREFIX):
                raise OSError(errno.EIO, "x")
            return real_unlink(path, *a, **kw)
        with mock.patch.object(ui.ctypes, "CDLL", lambda *a, **k: object()), \
                mock.patch.object(ui.os, "unlink", failing_unlink):
            self.assertEqual(self.code(p), "published_two_links")
        names = self.listing()
        self.assertEqual(len(names), 2)
        temp = [n for n in names if n.startswith(ui.TEMP_PREFIX)][0]
        a, b = os.lstat(self.up / "two.txt"), os.lstat(self.up / temp)
        self.assertEqual(((a.st_dev, a.st_ino), a.st_nlink), ((b.st_dev, b.st_ino), 2))
        self.assertEqual((self.up / "two.txt").read_bytes(), b"data")

    def test_errors_after_publication_are_not_reported_as_not_imported(self):
        p = self.source("synced.txt", b"data")
        real_fsync = ui.os.fsync

        def dir_fsync_fails(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "x")
            return real_fsync(fd)
        with mock.patch.object(ui.os, "fsync", dir_fsync_fails):
            self.assertEqual(self.code(p), "published_unconfirmed")
        self.assertEqual(((self.up / "synced.txt").read_bytes(), self.listing()), (b"data", ["synced.txt"]))
        q = self.source("linked.txt", b"data")
        real_publish = ui.publish

        def publish_then_link(dfd, old, new):
            real_publish(dfd, old, new)
            os.link(new, "other-link", src_dir_fd=dfd, dst_dir_fd=dfd)
        with mock.patch.object(ui, "publish", publish_then_link):
            self.assertEqual(self.code(q), "published_unverified")
        self.assertEqual(self.listing(), ["linked.txt", "other-link", "synced.txt"])
        self.assertTrue(set(ui.PUBLISHED) <= set(ui.HELPER_ERRORS))
        for code in ui.PUBLISHED:
            self.assertNotIn("nothing", ui.HELPER_ERRORS[code])

    def test_target_directory_checks(self):
        p = self.source("f.txt")
        os.chmod(self.up, 0o750)
        self.assertEqual(self.code(p), "target_dir")
        os.chmod(self.up, 0o700)
        self.assertEqual(self.code(p, uid=os.getuid() + 1), "target_dir")
        self.assertEqual(self.code(p, gid=os.getgid() + 1), "target_dir")
        d = os.stat(self.up)
        fd = os.open(p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        with self.assertRaises(ui.UploadImportError) as cm:  # identity changed: another directory at the path
            ui.write_upload(fd, str(self.up), d.st_dev, d.st_ino + 1, "f.txt", checked(p), 100, os.getuid(), os.getgid())
        self.assertEqual(cm.exception.code, "target_dir")
        os.rename(self.up, self.root / "uploads-old")
        os.symlink(self.root / "uploads-old", self.up)
        with self.assertRaises(ui.UploadImportError) as cm:  # symlink at the directory path
            ui.write_upload(fd, str(self.up), d.st_dev, d.st_ino, "f.txt", checked(p), 100, os.getuid(), os.getgid())
        self.assertEqual(cm.exception.code, "target_dir")
        os.unlink(self.up)
        (self.root / "parent-link").symlink_to(self.root)
        with self.assertRaises(ui.UploadImportError) as cm:  # symlink in a parent component
            ui.write_upload(fd, str(self.root / "parent-link" / "uploads-old"), d.st_dev, d.st_ino, "f.txt",
                            checked(p), 100, os.getuid(), os.getgid())
        self.assertEqual(cm.exception.code, "target_dir")
        self.assertEqual(os.listdir(self.root / "uploads-old"), [])
        for bad in ("relative", "/", str(self.root) + "/../uploads-old"):
            with self.subTest(path=bad), self.assertRaises(ui.UploadImportError):
                ui.write_upload(fd, bad, d.st_dev, d.st_ino, "f.txt", checked(p), 100, os.getuid(), os.getgid())

    def test_failures_remove_only_the_own_temporary_file(self):
        foreign = self.up / ".import-0123456789abcdef0123456789abcdef.partial"
        foreign.write_bytes(b"left over by a killed import")
        p = self.source("f.txt", b"payload" * 1000)
        cases = {
            "owner": mock.patch.object(ui, "fchown", mock.Mock(side_effect=OSError(errno.EPERM, "x"))),
            "mode": mock.patch.object(ui, "fchmod", mock.Mock(side_effect=OSError(errno.EPERM, "x"))),
            "publish": mock.patch.object(ui, "publish", mock.Mock(side_effect=OSError(errno.EIO, "x"))),
            "write": mock.patch.object(ui, "_read_all", mock.Mock(side_effect=OSError(errno.EIO, "x"))),
        }
        for want, patch in cases.items():
            with self.subTest(failure=want), patch:
                self.assertEqual(self.code(p), want)
            self.assertEqual(self.listing(), [foreign.name])
        self.assertEqual(foreign.read_bytes(), b"left over by a killed import")

    def test_partial_copy_is_never_published(self):
        p = self.source("f.txt", b"z" * 5000)
        real = ui._read_all

        def partial(fd, max_bytes, out_fd=None):
            if out_fd is not None:
                os.write(out_fd, b"z" * 100)
                raise OSError(errno.ENOSPC, "x")
            return real(fd, max_bytes, out_fd)
        with mock.patch.object(ui, "_read_all", partial):
            self.assertEqual(self.code(p), "write")
        self.assertEqual(self.listing(), [])

    def test_written_file_verified_before_publication(self):
        p = self.source("f.txt", b"q" * 5000)
        real = ui._read_all
        calls = []

        def tamper(fd, max_bytes, out_fd=None):
            res = real(fd, max_bytes, out_fd)
            if out_fd is not None:
                os.pwrite(out_fd, b"X", 10)  # the temporary file no longer matches what was read
            calls.append(out_fd)
            return res
        with mock.patch.object(ui, "_read_all", tamper):
            self.assertEqual(self.code(p), "verify")
        self.assertEqual(self.listing(), [])

    def test_swapped_temporary_file_is_not_removed(self):
        p = self.source("f.txt", b"data")
        real = ui.fchmod
        seen = {}

        def chmod_then_swap(fd, mode):
            real(fd, mode)
            temp = [n for n in os.listdir(self.up) if n.startswith(ui.TEMP_PREFIX)][0]
            os.rename(self.up / temp, self.up / "moved-away")
            (self.up / temp).write_bytes(b"not ours")
            seen["temp"] = temp
            raise OSError(errno.EPERM, "fail after the swap")
        with mock.patch.object(ui, "fchmod", chmod_then_swap):
            self.assertEqual(self.code(p), "mode")
        self.assertEqual((self.up / seen["temp"]).read_bytes(), b"not ours")

    def helper_proc(self, src, name):
        d = os.stat(self.up)
        args = ["helper", str(self.up), str(d.st_dev), str(d.st_ino), name, *map(str, checked(src)),
                str(ui.MAX_UPLOAD_BYTES), str(os.getuid()), str(os.getgid())]
        fd = os.open(src, os.O_RDONLY)
        try:
            return subprocess.Popen([sys.executable, "-I", "-B", HELPER, *args], stdin=fd, stdout=subprocess.PIPE,
                                    env={"PATH": "/usr/bin:/bin"})
        finally:
            os.close(fd)

    def test_concurrent_imports_with_the_same_name(self):
        for r in range(15):
            name = f"same-{r}.bin"
            srcs = []
            for i in range(2):
                (self.src / f"{r}-{i}").mkdir()
                srcs.append(self.source(f"{r}-{i}/{name}", bytes([65 + i]) * 200000))
            procs = [self.helper_proc(s, name) for s in srcs]
            words = sorted(p.communicate(timeout=60)[0].decode().strip() for p in procs)
            self.assertEqual(words, ["exists", "ok"], r)
            self.assertIn((self.up / name).read_bytes(), (b"A" * 200000, b"B" * 200000))
        self.assertFalse([n for n in self.listing() if n.startswith(ui.TEMP_PREFIX)])

    def test_concurrent_imports_with_different_names(self):
        procs = [self.helper_proc(self.source(f"n{i}.bin", bytes([48 + i]) * 100000), f"n{i}.bin") for i in range(4)]
        self.assertEqual([p.communicate(timeout=60)[0] for p in procs], [b"ok\n"] * 4)
        self.assertEqual(self.listing(), [f"n{i}.bin" for i in range(4)])


class HelperProcessTests(Dirs):
    """The helper as a process: argument checks, signals, SIGKILL."""

    def start(self, src, name, prefix=""):
        d = os.stat(self.up)
        args = ["helper", str(self.up), str(d.st_dev), str(d.st_ino), name, *map(str, checked(src)),
                str(ui.MAX_UPLOAD_BYTES), str(os.getuid()), str(os.getgid())]
        code = ("import os, sys, time\nsys.path.insert(0, %r)\nimport upload_import\n" % str(preflight.HERE)
                + prefix + "\nsys.exit(upload_import.helper_main(sys.argv[1:]))\n")
        fd = os.open(src, os.O_RDONLY)
        try:
            return subprocess.Popen([sys.executable, "-I", "-B", "-c", code, *args], stdin=fd,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={"PATH": "/usr/bin:/bin"})
        finally:
            os.close(fd)

    PAUSE = ("_c = upload_import.fchmod\n"
             "def _p(fd, mode):\n"
             "    _c(fd, mode); print('PAUSED', file=sys.stderr, flush=True); time.sleep(30)\n"
             "upload_import.fchmod = _p\n")

    def wait_paused(self, proc):
        self.assertEqual(proc.stderr.readline(), b"PAUSED\n")
        self.assertEqual(len([n for n in self.listing() if n.startswith(ui.TEMP_PREFIX)]), 1)

    def test_usage(self):
        for argv in ([], ["helper"], ["other"] + ["1"] * 12, ["helper", "/x", "a"] + ["1"] * 10):
            r = subprocess.run([sys.executable, "-I", "-B", HELPER, *argv], stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=30)
            self.assertEqual((r.returncode, r.stdout), (1, b"usage\n"))

    def test_signals_clean_up(self):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(sig=sig.name):
                proc = self.start(self.source("s.bin", b"x" * 1000), "s.bin", self.PAUSE)
                self.wait_paused(proc)
                proc.send_signal(sig)
                out, _ = proc.communicate(timeout=30)
                self.assertEqual((proc.returncode, out), (1, b"interrupted\n"))
                self.assertEqual(self.listing(), [])

    def test_late_signal_after_publication_is_ignored(self):
        prefix = ("_r = upload_import.publish\n"
                  "def _p(dfd, old, new):\n"
                  "    _r(dfd, old, new); os.kill(os.getpid(), __import__('signal').SIGTERM)\n"
                  "upload_import.publish = _p\n")
        proc = self.start(self.source("late.bin", b"x" * 100), "late.bin", prefix)
        self.assertEqual(proc.communicate(timeout=30)[0], b"ok\n")
        self.assertEqual(self.listing(), ["late.bin"])

    def test_unexpected_exception_after_publication(self):
        prefix = ("_r = upload_import.publish\n"
                  "def _p(dfd, old, new):\n"
                  "    _r(dfd, old, new); upload_import.os.fsync = lambda fd: 1 / 0\n"
                  "upload_import.publish = _p\n")
        proc = self.start(self.source("odd.bin", b"x"), "odd.bin", prefix)
        self.assertEqual(proc.communicate(timeout=30)[0], b"published_unverified\n")
        self.assertEqual(self.listing(), ["odd.bin"])

    def test_sigkill_between_link_and_unlink_leaves_two_links(self):
        """Link fallback: a SIGKILL between link and unlink leaves the final
        name and the private temporary name on one inode (two links); bridge
        and MCP server refuse such a file, nothing repairs it automatically."""
        prefix = ("upload_import.ctypes.CDLL = lambda *a, **k: object()\n"
                  "_u = upload_import.os.unlink\n"
                  "def _p(path, *a, **kw):\n"
                  "    if str(path).startswith(upload_import.TEMP_PREFIX):\n"
                  "        print('PAUSED', file=sys.stderr, flush=True); time.sleep(30)\n"
                  "    return _u(path, *a, **kw)\n"
                  "upload_import.os.unlink = _p\n")
        proc = self.start(self.source("half.bin", b"h" * 100), "half.bin", prefix)
        self.assertEqual(proc.stderr.readline(), b"PAUSED\n")
        proc.kill()
        proc.communicate(timeout=30)
        names = self.listing()
        temp = [n for n in names if n.startswith(ui.TEMP_PREFIX)]
        self.assertEqual(len(names), 2)
        self.assertEqual(os.lstat(self.up / "half.bin").st_nlink, 2)
        self.assertEqual(os.lstat(self.up / "half.bin").st_ino, os.lstat(self.up / temp[0]).st_ino)
        proc = self.start(self.source("half.bin", b"again"), "half.bin")
        self.assertEqual(proc.communicate(timeout=30)[0], b"exists\n")
        self.assertEqual(self.listing(), names)

    def test_timeout_after_publication_reports_the_outcome(self):
        src = self.source("slow.bin", b"s" * 100)
        d = os.stat(self.up)
        args = ["helper", str(self.up), str(d.st_dev), str(d.st_ino), "slow.bin", *map(str, checked(src)),
                str(ui.MAX_UPLOAD_BYTES), str(os.getuid()), str(os.getgid())]
        helper = ("import os, sys, time\nsys.path.insert(0, %r)\nimport upload_import\n"
                  "_r = upload_import.publish\n"
                  "def _p(dfd, old, new):\n    _r(dfd, old, new); time.sleep(2)\n"
                  "upload_import.publish = _p\n"
                  "sys.exit(upload_import.helper_main(sys.argv[1:]))\n" % str(preflight.HERE))
        fd = os.open(src, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        rc, out = preflight.Host({"PATH": "/usr/bin:/bin"}).run_helper(
            [sys.executable, "-I", "-B", "-c", helper, *args], fd, timeout=0.5)
        self.assertEqual((rc, out), (0, "ok\n"))
        self.assertEqual(self.listing(), ["slow.bin"])

    def test_sigkill_leaves_a_private_temporary_file(self):
        proc = self.start(self.source("k.bin", b"secret-ish" * 100), "k.bin", self.PAUSE)
        self.wait_paused(proc)
        proc.kill()
        proc.communicate(timeout=30)
        left = self.listing()
        self.assertEqual(len(left), 1)
        self.assertTrue(left[0].startswith(ui.TEMP_PREFIX) and left[0].endswith(ui.TEMP_SUFFIX))
        st = os.lstat(self.up / left[0])
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        # a later import works and never touches the leftover
        proc = self.start(self.source("k.bin", b"again"), "k.bin")
        self.assertEqual(proc.communicate(timeout=30)[0], b"ok\n")
        self.assertEqual(sorted(self.listing()), sorted(left + ["k.bin"]))

    # Like `podman unshare`: exits on SIGTERM/SIGINT/SIGHUP without passing it on,
    # leaving its child running.
    NON_FORWARDING = ("import os, signal, subprocess, sys\n"
                      "for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):\n"
                      "    signal.signal(s, lambda *a: os._exit(0))\n"
                      "sys.exit(subprocess.Popen(sys.argv[1:]).wait())\n")

    def test_wrapper_forwards_sigterm(self):
        """preflight.Host.run_helper sends SIGTERM to the helper's process group:
        the helper cleans up even behind an intermediate process that does not
        forward signals, and the wrapper reports the interruption."""
        src = self.source("w.bin", b"y" * 1000)
        d = os.stat(self.up)
        args = ["helper", str(self.up), str(d.st_dev), str(d.st_ino), "w.bin", *map(str, checked(src)),
                str(ui.MAX_UPLOAD_BYTES), str(os.getuid()), str(os.getgid())]
        helper = ("import os, sys, time\nsys.path.insert(0, %r)\nimport upload_import\n" % str(preflight.HERE)
                  + self.PAUSE + "\nsys.exit(upload_import.helper_main(sys.argv[1:]))\n")
        wrapper = ("import json, os, sys\nsys.path.insert(0, %r)\nimport preflight\n"
                   "fd = os.open(sys.argv[1], os.O_RDONLY)\n"
                   "rc, out = preflight.Host({'PATH': '/usr/bin:/bin'}).run_helper(json.loads(sys.argv[2]), fd)\n"
                   "print(rc, out.strip(), flush=True)\n" % str(preflight.HERE))
        for via in ([], [sys.executable, "-I", "-c", self.NON_FORWARDING]):
            with self.subTest(intermediate=bool(via)):
                self.forward_once(src, via, wrapper, helper, args)

    def forward_once(self, src, via, wrapper, helper, args):
        proc = subprocess.Popen([sys.executable, "-I", "-B", "-c", wrapper, str(src),
                                 json.dumps(via + [sys.executable, "-I", "-B", "-c", helper, *args])],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(300):
            if [n for n in self.listing() if n.startswith(ui.TEMP_PREFIX)]:
                break
            time.sleep(0.02)
        time.sleep(0.2)
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=30)
        # the helper's own answer; the exit code of an intermediate (podman) does not count
        self.assertEqual(out.decode().split()[1:], ["interrupted"])
        self.assertEqual(self.listing(), [])


class ImportOperationTests(DeployTestCase):
    """preflight.main(["import-upload", ...]) with the synthetic host."""

    def setUp(self):
        super().setUp()
        self.provision()
        self.up = self.data / "uploads"
        self.srcdir = self.root / "outside"
        self.srcdir.mkdir(mode=0o700)

    def source(self, name="doc.pdf", data=b"%PDF-1.7 synthetic\n", where=None):
        p = (where or self.srcdir) / name
        p.write_bytes(data)
        return p

    def run_import(self, path, account=None):
        import contextlib
        import io
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = preflight.main(["import-upload", account or self.account, str(path)], self.host)
        return rc, out.getvalue(), err.getvalue()

    def test_import(self):
        p = self.source("Rechnung März 2026.pdf")
        rc, out, err = self.run_import(p)
        self.assertEqual((rc, out, err), (0, "/data/media/uploads/Rechnung März 2026.pdf\n", ""))
        self.assertEqual((self.up / "Rechnung März 2026.pdf").read_bytes(), p.read_bytes())
        st = os.lstat(self.up / "Rechnung März 2026.pdf")
        self.assertEqual((stat.S_IMODE(st.st_mode), st.st_nlink), (0o600, 1))
        argv = self.host.helper_runs[0][0]
        self.assertEqual([os.path.basename(argv[0]), argv[1], argv[2]], ["podman", "unshare", "/usr/bin/python3"])
        self.assertEqual(argv[3:7], ["-I", "-B", HELPER, "helper"])
        self.assertEqual(argv[-2:], ["10001", "10001"])  # the real helper sets container UID/GID 10001
        self.assertEqual(argv[7], str(self.up))

    def test_needs_no_engine_socket_container_or_session(self):
        self.assertFalse(self.socket_path.exists())
        rc, _, _ = self.run_import(self.source())
        self.assertEqual(rc, 0)
        commands = {" ".join([os.path.basename(c[0])] + c[1:3]) for c in self.host.calls}
        self.assertEqual(commands, {"podman unshare cat", "podman unshare /usr/bin/python3"})
        self.assertEqual(self.destructive_calls(), [])
        self.assertFalse(any("compose" in c[0] for c in self.host.calls))

    def test_relative_source(self):
        self.source("rel.txt")
        old = os.getcwd()
        os.chdir(self.srcdir)
        self.addCleanup(os.chdir, old)
        rc, out, _ = self.run_import("rel.txt")
        self.assertEqual((rc, out), (0, "/data/media/uploads/rel.txt\n"))

    def refused(self, path, *words, account=None):
        rc, out, err = self.run_import(path, account)
        self.assertEqual((rc, out), (1, ""), err)
        for w in words:
            self.assertIn(w, err)
        self.assertNotIn(str(self.root), err)  # no host paths in messages
        return err

    def test_refusals_leave_the_upload_directory_unchanged(self):
        os.symlink(self.source("t.txt"), self.srcdir / "link.txt")
        (self.srcdir / "sub").mkdir()
        os.link(self.source("h.txt"), self.srcdir / "h2.txt")
        os.mkfifo(self.srcdir / "fifo")
        os.symlink(self.srcdir, self.root / "alias")
        big = self.srcdir / "big.bin"
        with open(big, "wb") as f:
            f.truncate(ui.MAX_UPLOAD_BYTES + 1)
        cases = {
            "missing": (self.srcdir / "nope.pdf", "does not exist"),
            "directory": (self.srcdir / "sub", "regular file"),
            "trailing slash": (str(self.srcdir / "sub") + "/", "must be a file"),
            "symlink": (self.srcdir / "link.txt", "symlink"),
            "symlink parent": (self.root / "alias" / "t.txt", "symlink"),
            "hard link": (self.srcdir / "h.txt", "hard link"),
            "fifo": (self.srcdir / "fifo", "regular file"),
            "device": ("/dev/null", "regular file"),
            "too large": (big, "upload limit"),
            "hidden name": (self.source(".hidden"), "must not start"),
            "option-like name": (self.source("-rf"), "must not start"),
            "control character": (self.source("a\nb.txt"), "control"),
            "forbidden name": (self.source("export.sqlite"), "never imported"),
            "sqlite content": (self.source("innocent.txt", b"SQLite format 3\x00" + b"\x00" * 64), "never imported"),
            "key content": (self.source("notes.txt", PEM), "never imported"),
            "dotdot": (str(self.srcdir) + "/../outside/t.txt", ".."),
        }
        for why, (path, word) in cases.items():
            with self.subTest(case=why):
                self.refused(path, word)
                self.assertEqual(os.listdir(self.up), [])
        self.assertEqual(self.host.helper_runs, [])  # every refusal before the helper

    def test_protected_source_directories(self):
        other = self.root / "data" / "account-b"
        (other / "secrets").mkdir(parents=True, mode=0o700)
        (other / "uploads").mkdir(mode=0o700)
        self.write_config(dict(BASE_CONFIG, ACCOUNT_ID="account-b", BACKEND_SUBNET="172.31.252.0/28",
                               BRIDGE_IP="172.31.252.2", EGRESS_SUBNET="172.31.253.0/28",
                               UPLOAD_DIR=str(other / "uploads"), TOKEN_FILE=str(other / "secrets" / "bridge_token")),
                          "account-b")
        (self.home / ".ssh").mkdir(mode=0o700)
        (self.home / ".local" / "share" / "containers").mkdir(parents=True, mode=0o700)
        places = {
            "deployment configuration": self.config_dir,
            "own token directory": self.data / "secrets",
            "other token directory": other / "secrets",
            "own upload directory": self.up,
            "other upload directory": other / "uploads",
            "ssh": self.home / ".ssh",
            "container storage": self.home / ".local" / "share" / "containers",
        }
        for why, where in places.items():
            with self.subTest(place=why):
                p = self.source(f"x-{len(os.listdir(where))}.txt", b"synthetic", where)
                self.refused(p, "protected")
                p.unlink()
        self.assertEqual(os.listdir(self.up), [])
        self.assertEqual(os.listdir(other / "uploads"), [])

    def test_existing_target(self):
        (self.up / "doc.pdf").write_bytes(b"existing")
        self.refused(self.source("doc.pdf"), "already exists")
        self.assertEqual((self.up / "doc.pdf").read_bytes(), b"existing")

    def test_unsafe_upload_directory(self):
        p = self.source()
        self.host.owner[str(self.up)] = (MAPPED_UID, MAPPED_GID, 0o750)
        self.refused(p, "mode 0700")
        self.host.owner[str(self.up)] = (os.getuid(), os.getgid(), 0o700)
        self.refused(p, "container UID/GID 10001")
        self.host.owner[str(self.up)] = (MAPPED_UID, MAPPED_GID, 0o700)
        os.rename(self.up, self.data / "real")
        os.symlink(self.data / "real", self.up)
        self.host.owner.pop(str(self.up))
        self.refused(p, "symlink")
        self.assertEqual(self.host.helper_runs, [])

    def test_upload_directory_replaced_after_the_check(self):
        """The helper verifies device and inode itself."""
        p = self.source()
        self.host.helper_prefix = ("import shutil\n"
                                   "_d = sys.argv[2]\n"
                                   "os.rename(_d, _d + '-old'); os.mkdir(_d, 0o700)\n")
        self.refused(p, "does not match the checked directory")
        self.assertEqual(os.listdir(self.up), [])
        self.assertEqual(os.listdir(str(self.up) + "-old"), [])

    def test_account_mapping(self):
        """The target is always the configured directory of the named account."""
        other = self.root / "data" / "account-b"
        (other / "secrets").mkdir(parents=True, mode=0o700)
        (other / "uploads").mkdir(mode=0o700)
        self.host.owner[str(other / "uploads")] = (MAPPED_UID, MAPPED_GID, 0o700)
        self.write_config(dict(BASE_CONFIG, ACCOUNT_ID="account-b", BACKEND_SUBNET="172.31.252.0/28",
                               BRIDGE_IP="172.31.252.2", EGRESS_SUBNET="172.31.253.0/28",
                               UPLOAD_DIR=str(other / "uploads"), TOKEN_FILE=str(other / "secrets" / "bridge_token")),
                          "account-b")
        self.host.environ["WHATSAPP_MEDIA_UPLOAD_DIR"] = str(self.up)  # inherited variables are ignored
        rc, out, _ = self.run_import(self.source("for-b.txt"), "account-b")
        self.assertEqual((rc, out), (0, "/data/media/uploads/for-b.txt\n"))
        self.assertEqual(os.listdir(other / "uploads"), ["for-b.txt"])
        self.assertEqual(os.listdir(self.up), [])
        rc, _, _ = self.run_import(self.source("for-a.txt"))
        self.assertEqual(os.listdir(self.up), ["for-a.txt"])
        self.assertEqual(os.listdir(other / "uploads"), ["for-b.txt"])
        # overlapping upload directories of two accounts deny
        self.write_config(dict(BASE_CONFIG, ACCOUNT_ID="account-b", BACKEND_SUBNET="172.31.252.0/28",
                               BRIDGE_IP="172.31.252.2", EGRESS_SUBNET="172.31.253.0/28",
                               UPLOAD_DIR=str(self.up), TOKEN_FILE=str(other / "secrets" / "bridge_token")), "account-b")
        self.refused(self.source("x.txt"), "overlaps the upload directory of account account-b")

    def test_invalid_account_and_arguments(self):
        p = self.source()
        self.assertEqual(self.run_import(p, "../a")[0], 2)
        self.assertEqual(self.run_import(p, "unknown")[0], 1)
        self.assertEqual(preflight.main(["import-upload", self.account], self.host), 2)
        self.assertEqual(preflight.main(["import-upload", self.account, str(p), "x"], self.host), 2)

    def test_published_but_unconfirmed(self):
        p = self.source("pub.pdf")
        self.host.helper_prefix = ("_f = upload_import.os.fsync\n"
                                   "def _s(fd):\n"
                                   "    if __import__('stat').S_ISDIR(os.fstat(fd).st_mode): raise OSError(5, 'x')\n"
                                   "    return _f(fd)\n"
                                   "upload_import.os.fsync = _s\n")
        rc, out, err = self.run_import(p)
        self.assertEqual((rc, out), (preflight.PUBLISHED_EXIT, ""))
        self.assertIn("published", err)
        self.assertIn("/data/media/uploads/pub.pdf exists", err)
        self.assertNotIn("nothing", err)
        self.assertNotIn(str(self.root), err)
        self.assertEqual(os.listdir(self.up), ["pub.pdf"])

    def test_helper_failure_reported(self):
        p = self.source()
        self.host.helper_prefix = "upload_import.publish = lambda *a: (_ for _ in ()).throw(OSError(5, 'x'))\n"
        self.refused(p, "could not be published")
        self.assertEqual(os.listdir(self.up), [])
        self.host.helper_prefix = "sys.exit(7)\n"
        self.refused(p, "helper failed")

    def test_docker_requires_the_container_user(self):
        self.values.update(RUNTIME="docker", DOCKER_ENDPOINT="unix:///run/docker.sock")
        self.write_config()
        if (os.getuid(), os.getgid()) == (10001, 10001):
            self.skipTest("test user is 10001")
        self.refused(self.source(), "must run as UID/GID 10001")
        self.assertEqual(self.host.helper_runs, [])


class WrapperTests(unittest.TestCase):
    """deploy/compose.sh: argument count and one-argument passing of the file name."""

    def run_wrapper(self, *args):
        import tempfile
        d = tempfile.mkdtemp(prefix="wa-wrapper-test-")
        self.addCleanup(__import__("shutil").rmtree, d, ignore_errors=True)
        fake = Path(d) / "python3"
        fake.write_text("#!/bin/sh\nprintf '%s\\0' \"$@\"\n")
        fake.chmod(0o700)
        r = subprocess.run(["/bin/bash", str(preflight.HERE / "compose.sh"), *args], capture_output=True,
                           env={"PATH": f"{d}:/usr/bin:/bin"}, timeout=30)
        return r.returncode, r.stdout.split(b"\0")[:-1]

    def test_arguments(self):
        rc, argv = self.run_wrapper("account-a", "import-upload", "my file *.pdf")
        self.assertEqual(rc, 0)
        self.assertEqual(argv, [b"-I", str(preflight.HERE / "preflight.py").encode(), b"import-upload",
                                    b"account-a", b"my file *.pdf"])
        rc, argv = self.run_wrapper("account-a", "import-upload", "--help")
        self.assertEqual(argv[-1], b"--help")  # passed as the file argument, never an option
        for args in (("account-a", "import-upload"), ("account-a", "import-upload", "a", "b"),
                     ("account-a", "status", "x"), ("Account", "import-upload", "a"), ("account-a",)):
            with self.subTest(args=args):
                self.assertEqual(self.run_wrapper(*args)[0], 2)
        rc, argv = self.run_wrapper("account-a", "status")
        self.assertEqual(argv[-3:], [b"compose", b"account-a", b"status"])


if __name__ == "__main__":
    unittest.main()
