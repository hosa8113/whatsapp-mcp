#!/usr/bin/env python3
"""Backup reader and backup stream format 1 (stage 07.7b, manifest 2 since 07.7c;
Python standard library only).

  backup_reader.py stream <session-dir> <messages-dir> <downloads-dir|-> <uid> <gid>

Runs inside the isolated, verified reader container created by
deploy/backup.py (network none, read-only root, read-only volumes, no log
driver, UID/GID 10001). It reads the run description (JSON) from stdin, takes
the bridge's session lock (session.lock, flock) and holds it for the whole
stream, checks every file and both databases, and only then writes the
plaintext TAR to stdout. Nothing is written to disk. On an error the only
output on stderr is one line "reader: <code>" (codes: READER_ERRORS).

The host imports this module for StreamValidator: it checks the stream while
it passes through the wrapper on its way to age and compares every archived
byte with the manifest. The restore (restore.py, restore_worker.py) uses the
same validator on the decrypted stream.

Stream format 1 (uncompressed, restricted ustar):
  session/whatsapp.db, messages/messages.db, config/account.conf,
  downloads/<name> (sorted, only with --include-downloads), MANIFEST.json,
  two zero blocks, zero padding to a multiple of 10240 bytes.
Every member is a regular file, mode 0600, uid/gid 10001, no names longer
than 99 bytes, no links, directories, PAX or GNU extensions.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
from typing import Dict, List, Optional, Tuple

FORMAT = "whatsapp-mcp-backup"
# 1: stage 07.7b; 2: adds session_registry (stage 07.7c). The TAR layout is the same.
FORMAT_VERSION = 2
READABLE_FORMAT_VERSIONS = (1, 2)
BLOCK = 512
RECORD = 10240
CHUNK = 1 << 20
MEMBER_UID = MEMBER_GID = 10001
MEMBER_MODE = 0o600
SESSION_MEMBER = "session/whatsapp.db"
MESSAGES_MEMBER = "messages/messages.db"
CONFIG_MEMBER = "config/account.conf"
MANIFEST_MEMBER = "MANIFEST.json"
DOWNLOAD_PREFIX = "downloads/"
MAX_CONFIG_BYTES = 16 * 1024
MAX_MANIFEST_BYTES = 1 << 20
MAX_INPUT_BYTES = 128 * 1024
MAX_DOWNLOAD_FILES = 100000
MAX_NAME_BYTES = 99
SESSION_FRESHNESS = "UNVERIFIED"
DOWNLOAD_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,%d}" % (MAX_NAME_BYTES - len(DOWNLOAD_PREFIX) - 1))
# session.instance: the registry marker (stage 07.7c); checked, never archived (the
# manifest records the instance id; an activated restore gets a new marker)
MARKER_NAME = "session.instance"
# session.generation: the bridge's own start counter (stage 07.7d, S1); checked, never
# archived (a restored copy starts its own count; the registry records the value)
GENERATION_NAME = "session.generation"
SESSION_ENTRIES = frozenset({"session.lock", "whatsapp.db", MARKER_NAME, GENERATION_NAME})
MESSAGES_ENTRIES = frozenset({"messages.db"})
SIDECAR_SUFFIXES = ("-journal", "-wal", "-shm")
PARTIAL_PREFIX = ".partial-"
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
ACCOUNT_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?")
UTC_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
LOCAL_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[+-][0-9]{2}:[0-9]{2}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
INSTANCE_RE = re.compile(r"[0-9a-f]{32}")
LABEL_VALUE_RE = re.compile(r"[ -~]{0,512}")
LIMIT_KEYS = ("session", "messages", "downloads", "media_file", "tar")

# security refusals (exit 4) and failures (exit 1); the host maps them to fixed texts
READER_ERRORS = {
    "input": (1, "the reader got an invalid run description"),
    "session_dir": (4, "the session volume is not a private directory of container UID 10001"),
    "messages_dir": (4, "the messages volume is not a private directory of container UID 10001"),
    "downloads_dir": (4, "the downloads volume is not a private directory of container UID 10001"),
    "session_lock_missing": (4, "the session volume has no session.lock (never used by a bridge); nothing to back up"),
    "session_lock_unsafe": (4, "session.lock is not a private regular file of container UID 10001"),
    "session_locked": (4, "the session is in use (session.lock is held by another process)"),
    "journal_present": (4, "a SQLite journal, WAL or SHM file exists (the bridge did not stop cleanly); "
                           "start and stop the bridge once, then try again"),
    "unexpected_entry": (4, "a volume contains an unexpected file, directory or link"),
    "unsafe_file": (4, "a file is not a private regular file of container UID 10001 with exactly one link"),
    "missing_database": (1, "a database file is missing"),
    "too_large": (1, "a file or the archive exceeds its configured limit"),
    "too_many_files": (1, "the downloads volume contains too many files"),
    "integrity": (1, "a database failed PRAGMA integrity_check"),
    "schema": (1, "the session database has no readable whatsmeow schema version"),
    "device_count": (1, "the session database does not contain exactly one device"),
    "changed": (1, "a file changed while it was read"),
    "config": (4, "the account configuration looks like it contains a secret"),
    "output": (1, "the archive stream could not be written"),
    "internal": (1, "the reader failed"),
}


class ReaderError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code if code in READER_ERRORS else "internal"


class StreamError(Exception):
    """The stream does not have the expected format; the message is a fixed text."""


# --------------------------------------------------------------------------
# Shared checks
# --------------------------------------------------------------------------

_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN"),
    re.compile(r"AGE-SECRET-KEY-", re.IGNORECASE),
    re.compile(r"PRIVATE KEY"),
    re.compile(r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+) AAAA"),
    re.compile(r"(?<![0-9A-Za-z:])[0-9A-Fa-f]{32,}"),  # tokens; image IDs carry the sha256: prefix
    re.compile(r"Bearer\s", re.IGNORECASE),
)


def config_secret_problem(text: str) -> bool:
    """Heuristic: the account file (comments included) must not contain token or key material."""
    return any(p.search(text) for p in _SECRET_PATTERNS)


def tar_header(name: str, size: int, mtime: int) -> bytes:
    raw = name.encode("ascii")
    if not 0 < len(raw) <= MAX_NAME_BYTES or not 0 <= size < 8 ** 11:
        raise ValueError("member does not fit format 1")
    mtime = min(max(int(mtime), 0), 8 ** 11 - 1)
    h = bytearray(BLOCK)
    h[0:len(raw)] = raw
    h[100:108] = b"%07o\0" % MEMBER_MODE
    h[108:116] = b"%07o\0" % MEMBER_UID
    h[116:124] = b"%07o\0" % MEMBER_GID
    h[124:136] = b"%011o\0" % size
    h[136:148] = b"%011o\0" % mtime
    h[148:156] = b" " * 8
    h[156:157] = b"0"
    h[257:263] = b"ustar\0"
    h[263:265] = b"00"
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h)


def padding(size: int) -> int:
    return -size % BLOCK


def tar_size(sizes: List[int]) -> int:
    """Exact stream size for members of these sizes."""
    total = sum(BLOCK + s + padding(s) for s in sizes) + 2 * BLOCK
    return total + (-total % RECORD)


# --------------------------------------------------------------------------
# Stream validation (host side)
# --------------------------------------------------------------------------

class StreamValidator:
    """Checks a format-1 stream incrementally; finish() returns the manifest."""

    def __init__(self, limits: Dict[str, int], include_downloads: bool, sink=None):
        """sink (restore): begin(name, size), data(bytes), end(member) for every member."""
        self.limits = limits
        self.sink = sink
        self.include_downloads = include_downloads
        self.buf = bytearray()
        self.total = 0
        self.state = "header"
        self.current: Optional[dict] = None
        self.remaining = 0
        self.pad = 0
        self.trailing = 0  # zero bytes after the first end-of-archive block
        self.members: List[dict] = []
        self.manifest_bytes = bytearray()
        self.downloads_total = 0

    def feed(self, data: bytes) -> None:
        self.total += len(data)
        if self.total > self.limits["tar"]:
            raise StreamError("the archive stream exceeds BACKUP_MAX_TAR_MIB")
        self.buf += data
        while self._step():
            pass

    def _step(self) -> bool:
        if self.state == "header":
            if len(self.buf) < BLOCK:
                return False
            block = bytes(self.buf[:BLOCK])
            del self.buf[:BLOCK]
            if block == bytes(BLOCK):
                raise StreamError("the archive stream ends before MANIFEST.json")
            self._header(block)
            return True
        if self.state == "data":
            if not self.buf:
                return False
            n = min(self.remaining, len(self.buf))
            part = bytes(self.buf[:n])
            del self.buf[:n]
            self.current["hash"].update(part)
            if self.sink is not None:
                self.sink.data(part)
            if self.current["path"] == MANIFEST_MEMBER:
                self.manifest_bytes += part
            self.remaining -= n
            if self.remaining == 0:
                self.state = "pad"
                self.pad = padding(self.current["size"])
            return True
        if self.state == "pad":
            n = min(self.pad, len(self.buf))
            if n == 0 and self.pad:
                return False
            if bytes(self.buf[:n]) != bytes(n):
                raise StreamError("the archive stream has non-zero padding")
            del self.buf[:n]
            self.pad -= n
            if self.pad == 0:
                m = self.current
                self.members.append({"path": m["path"], "size": m["size"], "mtime": m["mtime"],
                                     "sha256": m["hash"].hexdigest()})
                if self.sink is not None:
                    self.sink.end(self.members[-1])
                self.state = "header" if m["path"] != MANIFEST_MEMBER else "after_manifest"
            return True
        if self.state == "after_manifest":
            if len(self.buf) < BLOCK:
                return False
            if bytes(self.buf[:BLOCK]) != bytes(BLOCK):
                raise StreamError("the archive stream has a member after MANIFEST.json")
            del self.buf[:BLOCK]
            self.state = "end"
            return True
        if self.state == "end":
            if self.buf.strip(b"\0"):
                raise StreamError("the archive stream has data after its end")
            self.trailing += len(self.buf)
            del self.buf[:len(self.buf)]
            return False
        raise StreamError("the archive stream is in an unexpected state")

    def _header(self, block: bytes) -> None:
        def octal(field: bytes) -> int:
            text = field.rstrip(b"\0 ").decode("ascii", "replace")
            if not re.fullmatch(r"[0-7]{1,11}", text):
                raise StreamError("the archive stream has an invalid header field")
            return int(text, 8)
        check = sum(block[:148]) + 256 + sum(block[156:])
        if octal(block[148:156]) != check:
            raise StreamError("the archive stream has a header with a wrong checksum")
        if block[257:265] != b"ustar\x0000" or block[156:157] != b"0":
            raise StreamError("the archive stream has a member that is not a plain ustar file")
        if block[157:257].strip(b"\0") or block[265:500].strip(b"\0") or block[500:].strip(b"\0"):
            raise StreamError("the archive stream has a header with links, owner names or a prefix")
        raw = block[:100]
        name_bytes = raw.split(b"\0", 1)[0]
        if raw[len(name_bytes):].strip(b"\0"):
            raise StreamError("the archive stream has an invalid member name")
        try:
            name = name_bytes.decode("ascii")
        except UnicodeDecodeError:
            raise StreamError("the archive stream has an invalid member name") from None
        if (octal(block[100:108]), octal(block[108:116]), octal(block[116:124])) != (MEMBER_MODE, MEMBER_UID, MEMBER_GID):
            raise StreamError("the archive stream has a member with unexpected mode or owner")
        size, mtime = octal(block[124:136]), octal(block[136:148])
        self._check_order(name, size)
        self.current = {"path": name, "size": size, "mtime": mtime, "hash": hashlib.sha256()}
        if self.sink is not None:
            self.sink.begin(name, size)
        self.remaining = size
        self.state = "data" if size else "pad"
        self.pad = 0

    def _check_order(self, name: str, size: int) -> None:
        index = len(self.members)
        fixed = (SESSION_MEMBER, MESSAGES_MEMBER, CONFIG_MEMBER)
        limit = {SESSION_MEMBER: self.limits["session"], MESSAGES_MEMBER: self.limits["messages"],
                 CONFIG_MEMBER: MAX_CONFIG_BYTES, MANIFEST_MEMBER: MAX_MANIFEST_BYTES}
        if index < 3:
            ok = name == fixed[index]
        elif name == MANIFEST_MEMBER:
            ok = True
        else:
            short = name[len(DOWNLOAD_PREFIX):]
            ok = (self.include_downloads and name.startswith(DOWNLOAD_PREFIX) and DOWNLOAD_NAME_RE.fullmatch(short)
                  is not None and not short.startswith(PARTIAL_PREFIX)
                  and (index == 3 or self.members[-1]["path"] < name) and index - 3 < MAX_DOWNLOAD_FILES)
            if ok:
                self.downloads_total += size
                ok = size <= self.limits["media_file"] and self.downloads_total <= self.limits["downloads"]
                if not ok:
                    raise StreamError("the archive stream has downloads above their limits")
        if not ok:
            raise StreamError("the archive stream has an unexpected member or member order")
        if name in limit and size > limit[name]:
            raise StreamError("the archive stream has a member above its limit")

    def finish(self) -> dict:
        if self.state != "end" or self.trailing < BLOCK or self.total % RECORD:
            raise StreamError("the archive stream ended early (no complete end of archive)")
        if not self.members or self.members[-1]["path"] != MANIFEST_MEMBER:
            raise StreamError("the archive stream has no MANIFEST.json")
        try:
            manifest = json.loads(bytes(self.manifest_bytes).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise StreamError("MANIFEST.json is not valid JSON") from None
        if not isinstance(manifest, dict):
            raise StreamError("MANIFEST.json is not an object")
        return manifest


def check_manifest(manifest: dict, members: List[dict], expect: Dict[str, object]) -> None:
    """The manifest must describe exactly the archived members (path, size, SHA-256)
    and carry the expected run values; raises StreamError."""
    if manifest.get("format") != FORMAT or manifest.get("format_version") != FORMAT_VERSION:
        raise StreamError("MANIFEST.json has an unexpected format")
    for key, value in expect.items():
        if manifest.get(key) != value:
            raise StreamError(f"MANIFEST.json has an unexpected value for {key}")
    if manifest.get("session_freshness") != SESSION_FRESHNESS:
        raise StreamError("MANIFEST.json does not mark the session freshness as UNVERIFIED")
    listed = manifest.get("members")
    if not isinstance(listed, list):
        raise StreamError("MANIFEST.json has no member list")
    archived = [(m["path"], m["size"], m["sha256"]) for m in members if m["path"] != MANIFEST_MEMBER]
    try:
        described = [(m["path"], m["size"], m["sha256"]) for m in listed]
    except (TypeError, KeyError):
        raise StreamError("MANIFEST.json has an invalid member list") from None
    if described != archived:
        raise StreamError("MANIFEST.json does not match the archived bytes")
    status = manifest.get("status")
    if not isinstance(status, dict) or status.get("complete") is not True:
        raise StreamError("MANIFEST.json does not mark the backup as complete")


# --------------------------------------------------------------------------
# Reader (container side)
# --------------------------------------------------------------------------

def _stat_key(st: os.stat_result) -> Tuple[int, ...]:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_uid, st.st_gid, st.st_mode,
            st.st_nlink)


def _open_dir(path: str, uid: int, gid: int, code: str) -> int:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise ReaderError(code) from None
    st = os.fstat(fd)
    if (st.st_uid, st.st_gid) != (uid, gid) or stat.S_IMODE(st.st_mode) != 0o700:
        os.close(fd)
        raise ReaderError(code)
    return fd


def _entries(dfd: int) -> List[str]:
    return sorted(os.listdir(dfd))


def _check_entries(names: List[str], allowed: frozenset, db: str) -> None:
    for name in names:
        if any(name == db + s for s in SIDECAR_SUFFIXES):
            raise ReaderError("journal_present")
        if name not in allowed:
            raise ReaderError("unexpected_entry")


def _open_file(dfd: int, name: str, uid: int, gid: int, missing: str = "missing_database") -> Tuple[int, os.stat_result]:
    try:
        lst = os.lstat(name, dir_fd=dfd)
    except FileNotFoundError:
        raise ReaderError(missing) from None
    if not stat.S_ISREG(lst.st_mode):
        raise ReaderError("unsafe_file")
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    except OSError:
        raise ReaderError("unsafe_file") from None
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or (st.st_uid, st.st_gid) != (uid, gid)
            or stat.S_IMODE(st.st_mode) != 0o600 or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino)):
        os.close(fd)
        raise ReaderError("unsafe_file")
    return fd, st


def _unchanged(fd: int, dfd: int, name: str, before: os.stat_result) -> None:
    try:
        now, path_now = os.fstat(fd), os.lstat(name, dir_fd=dfd)
    except OSError:
        raise ReaderError("changed") from None
    if _stat_key(now) != _stat_key(before) or _stat_key(path_now) != _stat_key(before):
        raise ReaderError("changed")


def _lock_session(dfd: int, uid: int, gid: int) -> int:
    try:
        fd, _ = _open_file(dfd, "session.lock", uid, gid, missing="session_lock_missing")
    except ReaderError as exc:
        raise ReaderError("session_lock_unsafe" if exc.code == "unsafe_file" else exc.code) from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise ReaderError("session_locked") from None
    except OSError:
        os.close(fd)
        raise ReaderError("session_lock_unsafe") from None
    return fd


def _sqlite(fd: int) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:/proc/self/fd/{fd}?mode=ro&immutable=1", uri=True, isolation_level=None)
    con.execute("PRAGMA query_only=1")
    con.execute("PRAGMA temp_store=MEMORY")
    return con


def _integrity(con: sqlite3.Connection) -> None:
    try:
        rows = con.execute("PRAGMA integrity_check").fetchall()
    except sqlite3.Error:
        raise ReaderError("integrity") from None
    if rows != [("ok",)]:
        raise ReaderError("integrity")


def check_session_db(fd: int) -> Dict[str, object]:
    try:
        con = _sqlite(fd)
    except sqlite3.Error:
        raise ReaderError("integrity") from None
    try:
        _integrity(con)
        try:
            rows = con.execute("SELECT version, compat FROM whatsmeow_version").fetchall()
        except sqlite3.Error:
            raise ReaderError("schema") from None
        if len(rows) != 1 or not all(isinstance(v, int) for v in rows[0]):
            raise ReaderError("schema")
        try:
            count = con.execute("SELECT COUNT(*) FROM whatsmeow_device").fetchone()[0]
        except sqlite3.Error:
            raise ReaderError("schema") from None
        if count != 1:
            raise ReaderError("device_count")
        return {"integrity": "ok", "whatsmeow_version": rows[0][0], "whatsmeow_compat": rows[0][1],
                "device_count": 1}
    finally:
        con.close()


def check_messages_db(fd: int) -> Dict[str, object]:
    try:
        con = _sqlite(fd)
    except sqlite3.Error:
        raise ReaderError("integrity") from None
    try:
        _integrity(con)
        try:
            schema = con.execute("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").fetchall()
            user_version = con.execute("PRAGMA user_version").fetchone()[0]
        except sqlite3.Error:
            raise ReaderError("integrity") from None
        digest = hashlib.sha256(json.dumps(schema, separators=(",", ":")).encode("utf-8")).hexdigest()
        return {"integrity": "ok", "schema_sha256": digest, "schema_version": "UNVERSIONED",
                "user_version": user_version}
    finally:
        con.close()


def _read_input(raw: bytes) -> dict:
    """The run description from the wrapper; strictly typed."""
    try:
        run = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ReaderError("input") from None
    keys = {"format_version", "backup_uuid", "account", "created_utc", "created_europe_zurich", "include_downloads",
            "limits", "config_b64", "deployment", "images", "offline", "session_registry"}
    if not isinstance(run, dict) or set(run) != keys or run["format_version"] != FORMAT_VERSION:
        raise ReaderError("input")
    ok = (isinstance(run["backup_uuid"], str) and UUID_RE.fullmatch(run["backup_uuid"])
          and isinstance(run["account"], str) and ACCOUNT_RE.fullmatch(run["account"])
          and isinstance(run["created_utc"], str) and UTC_RE.fullmatch(run["created_utc"])
          and isinstance(run["created_europe_zurich"], str) and LOCAL_RE.fullmatch(run["created_europe_zurich"])
          and isinstance(run["include_downloads"], bool) and isinstance(run["limits"], dict)
          and set(run["limits"]) == set(LIMIT_KEYS)
          and all(type(v) is int and 0 < v < 2 ** 40 for v in run["limits"].values())
          and isinstance(run["config_b64"], str) and run["offline"] is True)
    if not ok or not _valid_info(run["deployment"]) or not _valid_info(run["images"]) \
            or not valid_session_registry(run["session_registry"]):
        raise ReaderError("input")
    try:
        config = base64.b64decode(run["config_b64"], validate=True)
        text = config.decode("ascii")
    except (ValueError, UnicodeDecodeError):
        raise ReaderError("input") from None
    if not 0 < len(config) <= MAX_CONFIG_BYTES:
        raise ReaderError("input")
    if config_secret_problem(text):
        raise ReaderError("config")
    run["config"] = config
    return run


def valid_session_registry(value: object) -> bool:
    """The registry binding of the backed-up session (manifest 2): registered
    (instance id, observed generation) or unregistered; never an identity."""
    if not isinstance(value, dict) or set(value) != {"status", "instance_id", "generation", "generation_status"}:
        return False
    if value["status"] == "REGISTERED":
        return (isinstance(value["instance_id"], str) and INSTANCE_RE.fullmatch(value["instance_id"]) is not None
                and type(value["generation"]) is int and 0 <= value["generation"] < 2 ** 62
                and value["generation_status"] in ("OBSERVED", "UNKNOWN"))
    return value == {"status": "UNREGISTERED", "instance_id": None, "generation": None, "generation_status": "NONE"}


def _valid_info(value: object, depth: int = 0) -> bool:
    """Nested objects of short printable strings, booleans and small integers."""
    if depth > 3 or not isinstance(value, dict) or len(value) > 64:
        return False
    for k, v in value.items():
        if not isinstance(k, str) or not re.fullmatch(r"[A-Za-z0-9._/-]{1,128}", k):
            return False
        if isinstance(v, dict):
            if not _valid_info(v, depth + 1):
                return False
        elif not (isinstance(v, bool) or (type(v) is int and 0 <= v < 2 ** 31)
                  or (isinstance(v, str) and LABEL_VALUE_RE.fullmatch(v))):
            return False
    return True


class _Out:
    def __init__(self, fd: int):
        self.fd = fd

    def write(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            try:
                n = os.write(self.fd, view)
            except OSError:
                raise ReaderError("output") from None
            view = view[n:]


def _stream_file(out: _Out, fd: int, name: str, st: os.stat_result) -> dict:
    out.write(tar_header(name, st.st_size, st.st_mtime_ns // 10 ** 9))
    h, offset = hashlib.sha256(), 0
    while offset < st.st_size:
        data = os.pread(fd, min(CHUNK, st.st_size - offset), offset)
        if not data:
            raise ReaderError("changed")
        h.update(data)
        out.write(data)
        offset += len(data)
    if os.pread(fd, 1, st.st_size):
        raise ReaderError("changed")
    out.write(bytes(padding(st.st_size)))
    return {"path": name, "type": "file", "size": st.st_size, "sha256": h.hexdigest(), "mode": "0600",
            "mtime_ns": st.st_mtime_ns}


def _stream_bytes(out: _Out, name: str, data: bytes, mtime: int) -> dict:
    out.write(tar_header(name, len(data), mtime))
    out.write(data)
    out.write(bytes(padding(len(data))))
    return {"path": name, "type": "file", "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "mode": "0600", "mtime_ns": mtime * 10 ** 9}


def _scan_downloads(dfd: int, uid: int, gid: int, limits: Dict[str, int]) -> Tuple[List[Tuple[str, os.stat_result]], int]:
    files, partial, total = [], 0, 0
    names = _entries(dfd)
    if len(names) > MAX_DOWNLOAD_FILES:
        raise ReaderError("too_many_files")
    for name in names:
        st = os.lstat(name, dir_fd=dfd)
        if name.startswith(PARTIAL_PREFIX) and stat.S_ISREG(st.st_mode):
            partial += 1
            continue
        if not stat.S_ISREG(st.st_mode) or not DOWNLOAD_NAME_RE.fullmatch(name):
            raise ReaderError("unexpected_entry")
        if st.st_nlink != 1 or (st.st_uid, st.st_gid) != (uid, gid) or stat.S_IMODE(st.st_mode) != 0o600:
            raise ReaderError("unsafe_file")
        total += st.st_size
        if st.st_size > limits["media_file"] or total > limits["downloads"]:
            raise ReaderError("too_large")
        files.append((name, st))
    return files, partial


def build_manifest(run: dict, members: List[dict], session: dict, messages: dict, partial: Optional[int]) -> bytes:
    downloads = ("included" if run["include_downloads"] else "excluded: not requested (--include-downloads)")
    manifest = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "backup_uuid": run["backup_uuid"],
        "account": run["account"],
        "created_utc": run["created_utc"],
        "created_europe_zurich": run["created_europe_zurich"],
        "deployment": run["deployment"],
        "images": run["images"],
        "session": session,
        "messages": messages,
        "components": {
            "session": "included",
            "messages": "included",
            "config": "included",
            "downloads": downloads,
            "uploads": "excluded: never backed up",
            "bridge_token": "excluded: never backed up (a new token is created on recovery)",
            "session_lock": "excluded: lock file",
            "journals": "excluded: none present (checked)",
            "temporary_downloads": ("excluded: %d temporary .partial file(s)" % partial) if partial is not None
            else "excluded: downloads not requested",
            "keys_logs_audit": "excluded: never part of a volume backup",
        },
        "members": members,
        "limits": run["limits"],
        "status": {
            "offline": "verified by the wrapper under the account lock: no container holds the account's volumes",
            "session_lock": "held by the reader for the whole stream",
            "journals": "none present",
            "integrity": {"session": session["integrity"], "messages": messages["integrity"]},
            "unchanged_while_read": True,
            "complete": True,
        },
        "session_registry": run["session_registry"],
        "session_freshness": SESSION_FRESHNESS,
        "session_freshness_note": "the session generation only counts uses this engine observed (S1 partial); "
                                  "this backup is never demonstrably current (S8)",
    }
    data = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    if len(data) > MAX_MANIFEST_BYTES:
        raise ReaderError("too_large")
    return data


def stream(session_dir: str, messages_dir: str, downloads_dir: Optional[str], uid: int, gid: int,
           raw_input: bytes, out_fd: int) -> None:
    run = _read_input(raw_input)
    limits = run["limits"]
    if run["include_downloads"] != (downloads_dir is not None):
        raise ReaderError("input")
    sdir = _open_dir(session_dir, uid, gid, "session_dir")
    mdir = _open_dir(messages_dir, uid, gid, "messages_dir")
    ddir = _open_dir(downloads_dir, uid, gid, "downloads_dir") if downloads_dir is not None else None
    lock = _lock_session(sdir, uid, gid)  # held until the process ends
    session_names, messages_names = _entries(sdir), _entries(mdir)
    _check_entries(session_names, SESSION_ENTRIES, "whatsapp.db")
    _check_entries(messages_names, MESSAGES_ENTRIES, "messages.db")
    for extra in (MARKER_NAME, GENERATION_NAME):
        if extra in session_names:
            mfd0, _ = _open_file(sdir, extra, uid, gid)
            os.close(mfd0)
    sfd, sst = _open_file(sdir, "whatsapp.db", uid, gid)
    mfd, mst = _open_file(mdir, "messages.db", uid, gid)
    if sst.st_size > limits["session"] or mst.st_size > limits["messages"]:
        raise ReaderError("too_large")
    session = check_session_db(sfd)
    messages = check_messages_db(mfd)
    _unchanged(sfd, sdir, "whatsapp.db", sst)
    _unchanged(mfd, mdir, "messages.db", mst)
    files, partial = (_scan_downloads(ddir, uid, gid, limits) if ddir is not None else ([], None))
    # without the manifest (not built yet); the wrapper checks the exact total
    if tar_size([sst.st_size, mst.st_size, len(run["config"]), *(st.st_size for _, st in files)]) > limits["tar"]:
        raise ReaderError("too_large")

    # every check passed: the first byte of the stream
    out = _Out(out_fd)
    members = [_stream_file(out, sfd, SESSION_MEMBER, sst), _stream_file(out, mfd, MESSAGES_MEMBER, mst)]
    _unchanged(sfd, sdir, "whatsapp.db", sst)
    _unchanged(mfd, mdir, "messages.db", mst)
    members.append(_stream_bytes(out, CONFIG_MEMBER, run["config"], 0))
    for name, before in files:
        fd, st = _open_file(ddir, name, uid, gid)
        try:
            if _stat_key(st) != _stat_key(before):
                raise ReaderError("changed")
            members.append(_stream_file(out, fd, DOWNLOAD_PREFIX + name, st))
            _unchanged(fd, ddir, name, st)
        finally:
            os.close(fd)
    # nothing appeared, disappeared or changed meanwhile
    if _entries(sdir) != session_names or _entries(mdir) != messages_names:
        raise ReaderError("changed")
    if ddir is not None:
        if [n for n in _entries(ddir) if not n.startswith(PARTIAL_PREFIX)] != [n for n, _ in files]:
            raise ReaderError("changed")
    _unchanged(sfd, sdir, "whatsapp.db", sst)
    _unchanged(mfd, mdir, "messages.db", mst)
    held, path_now = os.fstat(lock), os.lstat("session.lock", dir_fd=sdir)
    if (held.st_dev, held.st_ino) != (path_now.st_dev, path_now.st_ino):
        raise ReaderError("changed")
    manifest = build_manifest(run, members, session, messages, partial)
    out.write(tar_header(MANIFEST_MEMBER, len(manifest), 0))
    out.write(manifest)
    out.write(bytes(padding(len(manifest))))
    total = sum(BLOCK + m["size"] + padding(m["size"]) for m in members) + BLOCK + len(manifest) + \
        padding(len(manifest))
    end = 2 * BLOCK + (-(total + 2 * BLOCK) % RECORD)
    out.write(bytes(end))


def _read_stdin(limit: int) -> bytes:
    data = bytearray()
    while True:
        chunk = os.read(0, 65536)
        if not chunk:
            return bytes(data)
        data += chunk
        if len(data) > limit:
            raise ReaderError("input")


def main(argv: List[str]) -> int:
    try:
        if len(argv) != 6 or argv[0] != "stream" or not argv[4].isdigit() or not argv[5].isdigit():
            raise ReaderError("input")
        downloads = None if argv[3] == "-" else argv[3]
        stream(argv[1], argv[2], downloads, int(argv[4]), int(argv[5]), _read_stdin(MAX_INPUT_BYTES), 1)
        return 0
    except ReaderError as exc:
        code = exc.code
    except Exception:  # never a traceback: it could contain paths or values
        code = "internal"
    try:
        os.write(2, f"reader: {code}\n".encode("ascii"))
    except OSError:
        pass
    return READER_ERRORS[code][0]


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(sys.argv[1:]))
