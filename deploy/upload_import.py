"""Import of one file into the upload directory of one account (standard library only).

    deploy/compose.sh <account> import-upload <file>

Two parts:

* The wrapper process (preflight.py, as the operator) checks the account,
  validates the target name, opens the source exactly once and checks it
  (open_source, protected_problem, forbidden_name, forbidden_content).
* The helper (this file run as a script, `helper` subcommand) writes the
  file. With rootless Podman it runs inside the user namespace
  (`podman unshare`), where the upload directory of container UID 10001 is
  writable. It reads the already opened source from its stdin and never
  opens the source path; every write is relative to a verified descriptor
  of the upload directory, and the result is published under its final
  name without ever replacing an existing file.

The helper reports exactly one word on stdout (`ok` or an error code from
HELPER_ERRORS); it never prints paths, names or contents.
"""

import ctypes
import errno
import hashlib
import os
import secrets
import signal
import stat
import sys
import unicodedata
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

# Same default as WHATSAPP_MEDIA_MAX_UPLOAD_BYTES in the bridge
# (runtime_dirs.go) and the MCP server (config.py); compose.yaml does not
# override it, so it is the limit of every account.
MAX_UPLOAD_BYTES = 64 << 20
CONTAINER_UPLOAD_DIR = "/data/media/uploads"
MAX_NAME_BYTES = 255
# Temporary files of this import; target names never start with "." and
# therefore never collide with them.
TEMP_PREFIX = ".import-"
TEMP_SUFFIX = ".partial"
CHUNK = 1 << 20
RENAME_NOREPLACE = 1

# Same rules as forbiddenUploadName/forbiddenUploadContent in the bridge and
# media_files.py in the MCP server, plus names of the deployment's own secrets.
_FORBIDDEN_SUFFIXES = (
    ".db", ".sqlite", ".sqlite3", "-wal", "-shm", "-journal",
    ".key", ".pem", ".p12", ".pfx", ".jks", ".keystore",
)
_FORBIDDEN_NAMES = frozenset({"id_rsa", "id_ecdsa", "id_ed25519", ".bridge-token",
                              "bridge_token", "bridge.token", "session.lock"})
_SQLITE_MAGIC = b"SQLite format 3\x00"
# Unicode categories refused in target names: controls, format characters
# (e.g. bidirectional overrides), surrogates, private use, unassigned,
# line and paragraph separators.
_REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})

HELPER_ERRORS = {
    "exists": "a file with this name already exists in the upload directory; nothing was changed",
    "too_large": "the file exceeds the upload limit (WHATSAPP_MEDIA_MAX_UPLOAD_BYTES)",
    "changed": "the source file changed during the import; nothing was imported",
    "source": "the source descriptor does not match the checked file",
    "target_dir": "the upload directory does not match the checked directory (type, owner, mode or identity)",
    "name": "invalid target name",
    "forbidden": "the file looks like a database, session or key file and is never imported",
    "owner": "the owner of the imported file could not be set",
    "mode": "the mode of the imported file could not be set",
    "write": "the file could not be written",
    "verify": "the written file does not match the source",
    "publish": "the file could not be published",
    "interrupted": "the import was interrupted; nothing was imported",
    "usage": "internal helper usage error",
    # The file is visible under its final name, but the import is not confirmed
    # (see README, Upload import); the wrapper exits with PUBLISHED_EXIT.
    "published_two_links": "the file was published, but its temporary name .import-*.partial could not be removed: "
                           "it has two hard links, and the bridge and the MCP server refuse it until that name "
                           "is removed",
    "published_unconfirmed": "the file was published, but the upload directory could not be synced: "
                             "its persistence is not confirmed",
    "published_unverified": "the file was published, but the check of its final name failed",
}
PUBLISHED = frozenset(k for k in HELPER_ERRORS if k.startswith("published_"))


class UploadImportError(Exception):
    """A refused import; the message contains no path, name or content."""

    def __init__(self, message: str, code: str = "error"):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------
# Names and content
# --------------------------------------------------------------------------

def forbidden_name(name: str) -> bool:
    lower = name.lower()
    return (lower in _FORBIDDEN_NAMES or lower == ".env" or lower.startswith(".env.")
            or lower.endswith(_FORBIDDEN_SUFFIXES))


def forbidden_content(head: bytes) -> bool:
    if head.startswith(_SQLITE_MAGIC):
        return True
    return b"-----BEGIN" in head and b"PRIVATE KEY-----" in head


def check_target_name(name: str) -> str:
    """The target is the source's base name, unchanged: refused instead of normalised."""
    if not isinstance(name, str) or not name:
        raise UploadImportError("the file name is empty", "name")
    try:
        encoded = name.encode("utf-8")
    except UnicodeEncodeError:
        raise UploadImportError("the file name is not valid UTF-8", "name") from None
    if name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise UploadImportError("the file name must be a single name without separators", "name")
    if len(encoded) > MAX_NAME_BYTES:
        raise UploadImportError(f"the file name is longer than {MAX_NAME_BYTES} bytes", "name")
    if any(unicodedata.category(c) in _REFUSED_CATEGORIES for c in name):
        raise UploadImportError("the file name contains control or invisible characters", "name")
    if name[0] in ".-":
        raise UploadImportError("the file name must not start with '.' or '-'", "name")
    if name != name.strip():
        raise UploadImportError("the file name must not start or end with white space", "name")
    if unicodedata.normalize("NFC", name) != name:
        raise UploadImportError("the file name is not in Unicode NFC form (rename the file first)", "name")
    if forbidden_name(name):
        raise UploadImportError(HELPER_ERRORS["forbidden"], "forbidden")
    return name


# --------------------------------------------------------------------------
# Source (wrapper process, as the operator)
# --------------------------------------------------------------------------

@dataclass
class SourceFile:
    fd: int
    name: str
    path: str                        # normalised absolute path (never printed)
    dirs: List[Tuple[int, int]]      # (st_dev, st_ino) of "/" and every parent directory
    dev: int
    ino: int
    size: int
    mtime_ns: int
    ctime_ns: int

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


def source_components(path: str, cwd: str) -> List[str]:
    """Absolute components of the source path. Relative paths start at the
    (physical) working directory; '..' is refused, '.' and repeated '/' are
    dropped. No component is resolved here."""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise UploadImportError("the source path is empty")
    full = path if path.startswith("/") else cwd.rstrip("/") + "/" + path
    parts = [p for p in full.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise UploadImportError("the source path must not contain '..'")
    if not parts:
        raise UploadImportError("the source must be a file")
    return parts


def open_source(path: str, uid: int, max_bytes: int = MAX_UPLOAD_BYTES, cwd: Optional[str] = None) -> SourceFile:
    """Open the source once. Every directory from "/" on is opened relative to
    the previous one without following symlinks (a symlink anywhere in the
    path is refused), the file itself with O_RDONLY|O_NOFOLLOW|O_NONBLOCK|
    O_CLOEXEC after its type was checked without opening it. All checks are
    then made on the descriptor."""
    parts = source_components(path, os.getcwd() if cwd is None else cwd)
    dir_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    dfd = os.open("/", dir_flags)
    dirs: List[Tuple[int, int]] = []
    try:
        st = os.fstat(dfd)
        dirs.append((st.st_dev, st.st_ino))
        for part in parts[:-1]:
            try:
                pre = os.stat(part, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                raise UploadImportError("the source file does not exist") from None
            except OSError:
                raise UploadImportError("a directory of the source path cannot be inspected") from None
            if stat.S_ISLNK(pre.st_mode):
                raise UploadImportError("no component of the source path may be a symlink")
            if not stat.S_ISDIR(pre.st_mode):
                raise UploadImportError("a component of the source path is not a directory")
            try:
                nfd = os.open(part, dir_flags, dir_fd=dfd)
            except OSError:
                raise UploadImportError("a directory of the source path cannot be opened") from None
            os.close(dfd)
            dfd = nfd
            st = os.fstat(dfd)
            if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (pre.st_dev, pre.st_ino):
                raise UploadImportError("a directory of the source path changed while it was opened")
            dirs.append((st.st_dev, st.st_ino))
        name = parts[-1]
        try:
            pre = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            raise UploadImportError("the source file does not exist") from None
        except OSError:
            raise UploadImportError("the source file cannot be inspected") from None
        if stat.S_ISLNK(pre.st_mode):
            raise UploadImportError("the source must not be a symlink")
        if not stat.S_ISREG(pre.st_mode):
            raise UploadImportError("the source must be a regular file (not a directory, FIFO, socket or device)")
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except OSError:
            raise UploadImportError("the source file cannot be opened (symlink or permission)") from None
    finally:
        os.close(dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (pre.st_dev, pre.st_ino):
            raise UploadImportError("the source file changed while it was opened")
        if st.st_nlink != 1:
            raise UploadImportError("the source file must have exactly one hard link")
        if st.st_uid != uid:
            raise UploadImportError("the source file must be owned by the current user")
        if st.st_size > max_bytes:
            raise UploadImportError(HELPER_ERRORS["too_large"], "too_large")
    except BaseException:
        os.close(fd)
        raise
    return SourceFile(fd, name, "/" + "/".join(parts), dirs, st.st_dev, st.st_ino, st.st_size,
                      st.st_mtime_ns, st.st_ctime_ns)


def _within(path: str, parent: str) -> bool:
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def protected_problem(src: SourceFile, protected: Iterable[str]) -> Optional[str]:
    """Refuse sources inside protected directories, by path and by the
    identity (device, inode) of every directory on the opened path, so an
    alias such as a bind mount of a protected directory is refused too."""
    ids = set(src.dirs)
    for path in protected:
        if not path or not os.path.isabs(path):
            continue
        if _within(src.path, os.path.normpath(path)):
            return "the source is inside a protected directory (deployment configuration, secrets, " \
                   "upload or runtime data, container storage or a system directory)"
        try:
            st = os.stat(path)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) in ids:
            return "the source is inside a protected directory (by identity)"
    return None


# --------------------------------------------------------------------------
# Helper (inside the user namespace)
# --------------------------------------------------------------------------

class _Interrupted(Exception):
    pass


class _PublishedTwoLinks(Exception):
    """link() published the file, but the temporary name could not be removed."""


_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
_published = [False]


def _on_signal(signum, frame):
    # After the publication the import is complete: a late signal changes nothing.
    if not _published[0]:
        raise _Interrupted()


def _open_dir(path: str, dev: int, ino: int, uid: int, gid: int) -> int:
    parts = [p for p in path.split("/") if p]
    if not path.startswith("/") or not parts or any(p in (".", "..") for p in parts):
        raise UploadImportError("", "target_dir")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    dfd = os.open("/", flags)
    try:
        for part in parts[:-1]:
            try:
                nfd = os.open(part, flags, dir_fd=dfd)
            except OSError:
                raise UploadImportError("", "target_dir") from None
            os.close(dfd)
            dfd = nfd
        try:
            fd = os.open(parts[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
        except OSError:
            raise UploadImportError("", "target_dir") from None
    finally:
        os.close(dfd)
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (dev, ino) \
            or (st.st_uid, st.st_gid) != (uid, gid) or stat.S_IMODE(st.st_mode) != 0o700:
        os.close(fd)
        raise UploadImportError("", "target_dir")
    return fd


def _rename_noreplace(dfd: int, old: str, new: str) -> None:
    """Publish without replacing: renameat2(RENAME_NOREPLACE); on a filesystem
    without it, link (never replaces) and remove the own temporary name."""
    fn = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if fn is not None:
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        if fn(dfd, os.fsencode(old), dfd, os.fsencode(new), RENAME_NOREPLACE) == 0:
            return
        err = ctypes.get_errno()
        if err not in (errno.EINVAL, errno.ENOSYS):
            raise OSError(err, os.strerror(err))
    os.link(old, new, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
    # From here on the file is visible under its final name with two links;
    # bridge and MCP server refuse it until the temporary name is gone.
    try:
        os.unlink(old, dir_fd=dfd)
    except OSError:
        raise _PublishedTwoLinks() from None


# Replaced in tests (error injection); production: the functions above / os.*
publish = _rename_noreplace
fchown = os.fchown
fchmod = os.fchmod


def _read_all(fd: int, max_bytes: int, out_fd: Optional[int] = None) -> Tuple[int, str]:
    """Stream fd from offset 0 (never more than max_bytes + 1 bytes); copy to
    out_fd if given. Returns (bytes, sha256)."""
    h, off = hashlib.sha256(), 0
    while True:
        chunk = os.pread(fd, CHUNK, off)
        if not chunk:
            return off, h.hexdigest()
        off += len(chunk)
        if off > max_bytes:
            raise UploadImportError("", "too_large")
        h.update(chunk)
        if out_fd is not None:
            view = memoryview(chunk)
            while view:
                view = view[os.write(out_fd, view):]


def write_upload(src_fd: int, upload_dir: str, dir_dev: int, dir_ino: int, name: str,
                 src: Tuple[int, int, int, int, int], max_bytes: int, uid: int, gid: int) -> None:
    """Copy src_fd into upload_dir/name. src = (dev, ino, size, mtime_ns,
    ctime_ns) as checked by the wrapper. Raises UploadImportError(code)."""
    try:
        check_target_name(name)
    except UploadImportError as exc:
        raise UploadImportError("", exc.code) from None
    st = os.fstat(src_fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or \
            (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) != src:
        raise UploadImportError("", "source")
    if src[2] > max_bytes:
        raise UploadImportError("", "too_large")
    if forbidden_content(os.pread(src_fd, 4096, 0)):
        raise UploadImportError("", "forbidden")
    _published[0] = False
    dfd = _open_dir(upload_dir, dir_dev, dir_ino, uid, gid)
    temp = TEMP_PREFIX + secrets.token_hex(16) + TEMP_SUFFIX
    tfd, published = -1, False
    try:
        try:
            os.stat(name, dir_fd=dfd, follow_symlinks=False)
            raise UploadImportError("", "exists")
        except FileNotFoundError:
            pass
        try:
            tfd = os.open(temp, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        except OSError:
            raise UploadImportError("", "write") from None
        try:
            fchown(tfd, uid, gid)
        except OSError:
            raise UploadImportError("", "owner") from None
        try:
            fchmod(tfd, 0o600)
        except OSError:
            raise UploadImportError("", "mode") from None
        try:
            copied, digest = _read_all(src_fd, max_bytes, tfd)
            os.fsync(tfd)
        except OSError:
            raise UploadImportError("", "write") from None
        after = os.fstat(src_fd)
        if copied != src[2] or (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) != src:
            raise UploadImportError("", "changed")
        tst = os.fstat(tfd)
        if not stat.S_ISREG(tst.st_mode) or tst.st_nlink != 1 or (tst.st_uid, tst.st_gid) != (uid, gid) \
                or stat.S_IMODE(tst.st_mode) != 0o600 or tst.st_size != copied:
            raise UploadImportError("", "verify")
        if _read_all(tfd, max_bytes) != (copied, digest):
            raise UploadImportError("", "verify")
        if forbidden_content(os.pread(tfd, 4096, 0)):
            raise UploadImportError("", "forbidden")
        old = signal.pthread_sigmask(signal.SIG_BLOCK, _SIGNALS)
        try:
            publish(dfd, temp, name)
            published = _published[0] = True
        except _PublishedTwoLinks:
            published = _published[0] = True
            raise UploadImportError("", "published_two_links") from None
        except OSError as exc:
            raise UploadImportError("", "exists" if exc.errno == errno.EEXIST else "publish") from None
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old)
        # Published: no error from here on means "nothing was imported".
        try:
            os.fsync(dfd)
        except OSError:
            raise UploadImportError("", "published_unconfirmed") from None
        try:
            fin = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            raise UploadImportError("", "published_unverified") from None
        if (fin.st_dev, fin.st_ino) != (tst.st_dev, tst.st_ino) or fin.st_nlink != 1:
            raise UploadImportError("", "published_unverified")
    finally:
        # no signal interrupts the cleanup; a pending one arrives afterwards
        old = signal.pthread_sigmask(signal.SIG_BLOCK, _SIGNALS)
        try:
            if not published:
                _remove_own_temp(dfd, temp, tfd)
            if tfd >= 0:
                os.close(tfd)
            os.close(dfd)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old)


def _remove_own_temp(dfd: int, temp: str, tfd: int) -> None:
    """Remove exactly the temporary file this import created: same name and
    same inode as its descriptor. Nothing else is ever removed."""
    if tfd < 0:
        return
    try:
        cur = os.stat(temp, dir_fd=dfd, follow_symlinks=False)
        own = os.fstat(tfd)
    except OSError:
        return
    if (cur.st_dev, cur.st_ino) == (own.st_dev, own.st_ino):
        os.unlink(temp, dir_fd=dfd)


def helper_main(argv: List[str]) -> int:
    """helper <upload_dir> <dir_dev> <dir_ino> <name> <src_dev> <src_ino> <size>
    <mtime_ns> <ctime_ns> <max_bytes> <uid> <gid>; the source is stdin."""
    for sig in _SIGNALS:
        signal.signal(sig, _on_signal)
    code = "ok"
    try:
        if len(argv) != 13 or argv[0] != "helper" or not all(a.isdigit() for a in argv[2:4] + argv[5:]):
            code = "usage"
        else:
            n = [int(a) for a in argv[5:]]
            write_upload(0, argv[1], int(argv[2]), int(argv[3]), argv[4], tuple(n[:5]), n[5], n[6], n[7])
    except UploadImportError as exc:
        code = exc.code if exc.code in HELPER_ERRORS else "write"
    except _Interrupted:
        code = "interrupted"
    except Exception:
        code = "write"
    finally:
        for sig in _SIGNALS:
            signal.signal(sig, signal.SIG_IGN)
    if _published[0] and code != "ok" and code not in PUBLISHED:
        code = "published_unverified"
    sys.stdout.write(code + "\n")
    sys.stdout.flush()
    return 0 if code == "ok" else 1


if __name__ == "__main__":
    sys.exit(helper_main(sys.argv[1:]))
