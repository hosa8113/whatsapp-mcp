#!/usr/bin/env python3
"""Restore worker (stage 07.7c; Python standard library only).

  restore_worker.py write <session-dir> <messages-dir> <downloads-dir> <uid> <gid>
  restore_worker.py copy <src-session> <src-messages> <src-downloads> <dst-session> <dst-messages> <dst-downloads> <uid> <gid>
  restore_worker.py compare <staged-session-dir> <other-session-dir> <uid> <gid>

Runs inside an isolated, verified container created by deploy/restore.py
(network none, no log driver, read-only root, UID/GID 10001, no capabilities;
only this file, backup_reader.py and the named volumes are mounted).

write    reads one JSON line (limits) and then the decrypted format-1 TAR
         stream from stdin, validates it with backup_reader.StreamValidator and
         writes session/whatsapp.db, messages/messages.db and downloads/<name>
         into the empty staging volumes (dir fd, O_EXCL, O_NOFOLLOW, 0600, fsync;
         nothing is taken from the TAR but names and bytes). The archived account
         file and the manifest are never written. Then it re-reads every file,
         runs its own integrity and schema checks and prints one JSON line.
copy     activation: copies a validated staging set into the empty canonical
         volumes of the target account, compares every hash and the content
         digest recorded at staging, re-checks both databases.
compare  transient identity comparison of two sessions under both session
         locks: public device features only, an HMAC key that exists only in
         this process, compare_digest; prints SAME, DIFFERENT or UNTESTED.

Errors: one line "worker: <code>" on stderr (codes: WORKER_ERRORS), never a
traceback, a path or a value. A failed write leaves the staging volumes as
they are (never activated, never deleted automatically).
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import sqlite3
import stat
import sys
from typing import Dict, List, Optional, Tuple


def _load_reader():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backup_reader.py")
    loaded = sys.modules.get("backup_reader")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", "")) == os.path.realpath(path):
        return loaded
    spec = importlib.util.spec_from_file_location("backup_reader", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["backup_reader"] = module
    spec.loader.exec_module(module)
    return module


br = _load_reader()

CHUNK = 1 << 20
MAX_PREAMBLE = 4096
LOCK_NAME = "session.lock"
SESSION_DB, MESSAGES_DB = "whatsapp.db", "messages.db"

# The whatsmeow schema the current bridge image writes (store/sqlstore/upgrades,
# v16, compatible with v8). Any other version would be migrated automatically by
# the bridge at start (S5) and is refused for activation.
SUPPORTED_SESSION_SCHEMA = frozenset({(16, 8)})
SESSION_TABLES = {
    "whatsmeow_app_state_mutation_macs": ("index_mac", "jid", "name", "value_mac", "version"),
    "whatsmeow_app_state_sync_keys": ("fingerprint", "jid", "key_data", "key_id", "timestamp"),
    "whatsmeow_app_state_version": ("hash", "jid", "name", "version"),
    "whatsmeow_chat_settings": ("archived", "chat_jid", "muted_until", "our_jid", "pinned", "wasa_root_secret_id"),
    "whatsmeow_contacts": ("business_name", "first_name", "full_name", "our_jid", "push_name", "redacted_phone",
                           "their_jid"),
    "whatsmeow_device": ("adv_account_sig", "adv_account_sig_key", "adv_details", "adv_device_sig", "adv_key",
                         "business_name", "companion_meta_nonce", "facebook_uuid", "identity_key", "jid", "lid",
                         "lid_migration_ts", "noise_key", "platform", "push_name", "registration_id",
                         "signed_pre_key", "signed_pre_key_id", "signed_pre_key_sig"),
    "whatsmeow_event_buffer": ("ciphertext_hash", "insert_timestamp", "our_jid", "plaintext", "server_timestamp"),
    "whatsmeow_identity_keys": ("identity", "our_jid", "their_id"),
    "whatsmeow_lid_map": ("lid", "pn"),
    "whatsmeow_message_secrets": ("chat_jid", "key", "message_id", "our_jid", "sender_jid"),
    "whatsmeow_nct_salt": ("our_jid", "salt"),
    "whatsmeow_pre_keys": ("jid", "key", "key_id", "uploaded"),
    "whatsmeow_privacy_tokens": ("our_jid", "sender_timestamp", "their_jid", "timestamp", "token"),
    "whatsmeow_retry_buffer": ("chat_jid", "format", "message_id", "our_jid", "plaintext", "timestamp"),
    "whatsmeow_sender_keys": ("chat_id", "our_jid", "sender_id", "sender_key"),
    "whatsmeow_sessions": ("our_jid", "session", "their_id"),
    "whatsmeow_version": ("compat", "version"),
}
# messages.db has no schema version: the bridge creates exactly these tables
# (whatsapp-bridge/main.go, NewMessageStore; text kept byte for byte, checked by
# the deployment tests). Its sqlite_master fingerprint is the documented schema.
MESSAGES_SCHEMA_SQL = '\n\t\tCREATE TABLE IF NOT EXISTS chats (\n\t\t\tjid TEXT PRIMARY KEY,\n\t\t\tname TEXT,\n\t\t\tlast_message_time TIMESTAMP\n\t\t);\n\t\t\n\t\tCREATE TABLE IF NOT EXISTS messages (\n\t\t\tid TEXT,\n\t\t\tchat_jid TEXT,\n\t\t\tsender TEXT,\n\t\t\tcontent TEXT,\n\t\t\ttimestamp TIMESTAMP,\n\t\t\tis_from_me BOOLEAN,\n\t\t\tmedia_type TEXT,\n\t\t\tfilename TEXT,\n\t\t\turl TEXT,\n\t\t\tmedia_key BLOB,\n\t\t\tfile_sha256 BLOB,\n\t\t\tfile_enc_sha256 BLOB,\n\t\t\tfile_length INTEGER,\n\t\t\tPRIMARY KEY (id, chat_jid),\n\t\t\tFOREIGN KEY (chat_jid) REFERENCES chats(jid)\n\t\t);\n\n\t\tCREATE TABLE IF NOT EXISTS monitored_jids (\n\t\t\tjid TEXT PRIMARY KEY,\n\t\t\tlabel TEXT,\n\t\t\tadded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP\n\t\t);\n\t'

# security refusals (exit 4) and failures (exit 1)
WORKER_ERRORS = {
    "input": (1, "the restore worker got an invalid description"),
    "target_dir": (4, "a target volume is not an empty private directory of container UID 10001"),
    "source_dir": (4, "a staging volume is not a private directory of container UID 10001"),
    "source_entry": (4, "a staging volume contains an unexpected file, directory or link"),
    "unsafe_file": (4, "a staged file is not a private regular file of container UID 10001 with one link"),
    "lock": (4, "a session lock is missing or held by another process"),
    "stream": (4, "the decrypted archive stream was refused"),
    "manifest": (4, "MANIFEST.json does not describe exactly the archived bytes"),
    "write": (1, "a restored file could not be written (disk full or I/O error)"),
    "fsync": (1, "a restored file or directory could not be synced"),
    "verify": (1, "a restored file does not match the archived bytes"),
    "content": (4, "the staged files do not match the content recorded at staging"),
    "integrity": (1, "a restored database failed PRAGMA integrity_check"),
    "schema": (4, "a restored database has an unsupported schema"),
    "internal": (1, "the restore worker failed"),
}


class WorkerError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code if code in WORKER_ERRORS else "internal"


# --------------------------------------------------------------------------
# Files
# --------------------------------------------------------------------------

def _open_dir(path: str, uid: int, gid: int, code: str, empty: bool) -> int:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise WorkerError(code) from None
    st = os.fstat(fd)
    if (st.st_uid, st.st_gid) != (uid, gid) or stat.S_IMODE(st.st_mode) != 0o700 or (empty and os.listdir(fd)):
        os.close(fd)
        raise WorkerError(code)
    return fd


def _create(dfd: int, name: str, uid: int, gid: int) -> int:
    """A new private file; never replaces or follows anything."""
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    except OSError as exc:
        raise WorkerError("write" if exc.errno in (errno.ENOSPC, errno.EIO, errno.EDQUOT) else "target_dir") from None
    try:
        os.fchmod(fd, 0o600)
        st = os.fstat(fd)
        if (st.st_uid, st.st_gid) != (uid, gid) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise WorkerError("target_dir")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        try:
            n = os.write(fd, view)
        except OSError:
            raise WorkerError("write") from None
        view = view[n:]


def _fsync(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError:
        raise WorkerError("fsync") from None


def _open_source(dfd: int, name: str, uid: int, gid: int) -> Tuple[int, os.stat_result]:
    try:
        lst = os.lstat(name, dir_fd=dfd)
        if not stat.S_ISREG(lst.st_mode):
            raise WorkerError("unsafe_file")
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    except OSError:
        raise WorkerError("unsafe_file") from None
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or (st.st_uid, st.st_gid) != (uid, gid)
            or stat.S_IMODE(st.st_mode) != 0o600 or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino)):
        os.close(fd)
        raise WorkerError("unsafe_file")
    return fd, st


def _hash_fd(fd: int) -> Tuple[int, str]:
    h, offset = hashlib.sha256(), 0
    while True:
        data = os.pread(fd, CHUNK, offset)
        if not data:
            return offset, h.hexdigest()
        h.update(data)
        offset += len(data)


def _lock(dfd: int, uid: int, gid: int, create: bool) -> int:
    """The session lock of a volume (created exclusively in a new target)."""
    try:
        if create:
            fd = _create(dfd, LOCK_NAME, uid, gid)
            _fsync(fd)
        else:
            fd, _ = _open_source(dfd, LOCK_NAME, uid, gid)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except WorkerError as exc:
        raise WorkerError("lock" if exc.code == "unsafe_file" else exc.code) from None
    except OSError:
        raise WorkerError("lock") from None
    return fd


def content_digest(members: List[dict]) -> str:
    """Digest of the restorable members (databases and downloads; not the
    account file or the manifest): path, size and SHA-256, sorted by path."""
    h = hashlib.sha256()
    for m in sorted((m for m in members if m["path"] not in (br.CONFIG_MEMBER, br.MANIFEST_MEMBER)),
                    key=lambda m: m["path"]):
        h.update(f"{m['path']}\0{m['size']}\0{m['sha256']}\n".encode("ascii"))
    return h.hexdigest()


# --------------------------------------------------------------------------
# Database checks (own checks; the manifest is never trusted)
# --------------------------------------------------------------------------

def _header_ok(fd: int) -> bool:
    """SQLite file with the rollback journal (bytes 18/19 = 1: never WAL)."""
    head = os.pread(fd, 100, 0)
    return len(head) == 100 and head[:16] == b"SQLite format 3\0" and head[18:20] == b"\x01\x01"


def _integrity(con: sqlite3.Connection) -> None:
    try:
        rows = con.execute("PRAGMA integrity_check").fetchall()
    except sqlite3.Error:
        raise WorkerError("integrity") from None
    if rows != [("ok",)]:
        raise WorkerError("integrity")


def messages_fingerprint(con: sqlite3.Connection) -> str:
    schema = con.execute("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").fetchall()
    return hashlib.sha256(json.dumps(schema, separators=(",", ":")).encode("utf-8")).hexdigest()


def expected_messages_fingerprint() -> str:
    con = sqlite3.connect(":memory:")
    try:
        con.executescript(MESSAGES_SCHEMA_SQL)
        return messages_fingerprint(con)
    finally:
        con.close()


def check_session_db(fd: int) -> Dict[str, object]:
    result: Dict[str, object] = {"schema": "unsupported", "problem": "", "version": None, "compat": None}
    if not _header_ok(fd):
        raise WorkerError("integrity")
    try:
        con = br._sqlite(fd)
    except sqlite3.Error:
        raise WorkerError("integrity") from None
    try:
        _integrity(con)
        try:
            tables = {r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            columns = {t: tuple(sorted(r[1] for r in con.execute(f"PRAGMA table_info(\"{t}\")")))
                       for t in tables if re.fullmatch(r"[a-z_]{1,64}", t)}
            version = con.execute("SELECT version, compat FROM whatsmeow_version").fetchall() \
                if "whatsmeow_version" in tables else []
            devices = con.execute("SELECT COUNT(*) FROM whatsmeow_device").fetchone()[0] \
                if "whatsmeow_device" in tables else 0
        except sqlite3.Error:
            raise WorkerError("integrity") from None
        if len(version) == 1 and all(type(v) is int for v in version[0]):
            result["version"], result["compat"] = version[0]
        if (result["version"], result["compat"]) not in SUPPORTED_SESSION_SCHEMA:
            result["problem"] = "whatsmeow schema version is not the one the current bridge writes"
        elif tables != set(SESSION_TABLES) or columns != SESSION_TABLES:
            result["problem"] = "whatsmeow tables or columns differ from the supported schema"
        elif devices != 1:
            result["problem"] = "the session database does not contain exactly one device"
        else:
            result["schema"] = "supported"
        return result
    finally:
        con.close()


def check_messages_db(fd: int) -> Dict[str, object]:
    result: Dict[str, object] = {"schema": "unsupported", "problem": ""}
    if not _header_ok(fd):
        raise WorkerError("integrity")
    try:
        con = br._sqlite(fd)
    except sqlite3.Error:
        raise WorkerError("integrity") from None
    try:
        _integrity(con)
        try:
            fingerprint = messages_fingerprint(con)
            user_version = con.execute("PRAGMA user_version").fetchone()[0]
        except sqlite3.Error:
            raise WorkerError("integrity") from None
        if fingerprint != expected_messages_fingerprint() or user_version != 0:
            result["problem"] = "messages.db tables differ from the schema the current bridge creates"
        else:
            result["schema"] = "supported"
        return result
    finally:
        con.close()


def check_databases(sdir: int, mdir: int, uid: int, gid: int) -> Dict[str, object]:
    sfd, _ = _open_source(sdir, SESSION_DB, uid, gid)
    try:
        session = check_session_db(sfd)
    finally:
        os.close(sfd)
    mfd, _ = _open_source(mdir, MESSAGES_DB, uid, gid)
    try:
        messages = check_messages_db(mfd)
    finally:
        os.close(mfd)
    return {"integrity": "ok", "session_schema": session["schema"], "session_problem": session["problem"],
            "whatsmeow_version": session["version"], "whatsmeow_compat": session["compat"],
            "messages_schema": messages["schema"], "messages_problem": messages["problem"]}


# --------------------------------------------------------------------------
# write: decrypted stream -> staging volumes
# --------------------------------------------------------------------------

class _Writer:
    """StreamValidator sink: only the restorable members become files."""

    def __init__(self, sdir: int, mdir: int, ddir: int, uid: int, gid: int):
        self.dirs = {"session": sdir, "messages": mdir, "downloads": ddir}
        self.uid, self.gid = uid, gid
        self.fd = -1
        self.files: List[Tuple[int, str, str]] = []  # dir fd, name, archive path

    def target(self, name: str) -> Optional[Tuple[int, str]]:
        if name == br.SESSION_MEMBER:
            return self.dirs["session"], SESSION_DB
        if name == br.MESSAGES_MEMBER:
            return self.dirs["messages"], MESSAGES_DB
        if name.startswith(br.DOWNLOAD_PREFIX):
            return self.dirs["downloads"], name[len(br.DOWNLOAD_PREFIX):]
        return None  # config/account.conf (reference only) and MANIFEST.json are never written

    def begin(self, name: str, size: int) -> None:
        where = self.target(name)
        if where is not None:
            self.fd = _create(where[0], where[1], self.uid, self.gid)
            self.files.append((where[0], where[1], name))

    def data(self, part: bytes) -> None:
        if self.fd >= 0:
            _write_all(self.fd, part)

    def end(self, member: dict) -> None:
        if self.fd >= 0:
            fd, self.fd = self.fd, -1
            try:
                _fsync(fd)
            finally:
                os.close(fd)

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


def _read_preamble(fd: int) -> dict:
    data = bytearray()
    while not data.endswith(b"\n"):
        b = os.read(fd, 1)
        if not b or len(data) >= MAX_PREAMBLE:
            raise WorkerError("input")
        data += b
    try:
        run = json.loads(bytes(data).decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise WorkerError("input") from None
    return run


def _limits(run: dict) -> Dict[str, int]:
    limits = run.get("limits") if isinstance(run, dict) else None
    if not isinstance(limits, dict) or set(limits) != set(br.LIMIT_KEYS) \
            or not all(type(v) is int and 0 < v < 2 ** 40 for v in limits.values()):
        raise WorkerError("input")
    return limits


def manifest_members_match(manifest_bytes: bytes, members: List[dict]) -> None:
    """Strict JSON (duplicate keys refused); the member list must equal the archive."""
    def pairs(items):
        obj = {}
        for k, v in items:
            if k in obj:
                raise ValueError("duplicate")
            obj[k] = v
        return obj
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"), object_pairs_hook=pairs)
        listed = [(m["path"], m["size"], m["sha256"]) for m in manifest["members"]]
    except (UnicodeDecodeError, ValueError, TypeError, KeyError):
        raise WorkerError("manifest") from None
    if listed != [(m["path"], m["size"], m["sha256"]) for m in members if m["path"] != br.MANIFEST_MEMBER]:
        raise WorkerError("manifest")


def write(dirs: List[str], uid: int, gid: int, in_fd: int, out_fd: int) -> None:
    limits = _limits(_read_preamble(in_fd))
    sdir, mdir, ddir = (_open_dir(d, uid, gid, "target_dir", empty=True) for d in dirs)
    lock = _lock(sdir, uid, gid, create=True)  # held until the process ends
    writer = _Writer(sdir, mdir, ddir, uid, gid)
    validator = br.StreamValidator(limits, True, writer)
    try:
        while True:
            chunk = os.read(in_fd, CHUNK)
            if not chunk:
                break
            validator.feed(chunk)
        validator.finish()
    except br.StreamError:
        raise WorkerError("stream") from None
    finally:
        writer.close()
    manifest_members_match(bytes(validator.manifest_bytes), validator.members)
    for d in (sdir, mdir, ddir):
        _fsync(d)
    # read back what is on disk now
    sizes = {m["path"]: (m["size"], m["sha256"]) for m in validator.members}
    for dfd, name, path in writer.files:
        fd, _ = _open_source(dfd, name, uid, gid)
        try:
            if _hash_fd(fd) != sizes[path]:
                raise WorkerError("verify")
        finally:
            os.close(fd)
    if sorted(os.listdir(sdir)) != sorted([LOCK_NAME, SESSION_DB]) or os.listdir(mdir) != [MESSAGES_DB]:
        raise WorkerError("verify")
    result = check_databases(sdir, mdir, uid, gid)
    restorable = [m for m in validator.members if m["path"] not in (br.CONFIG_MEMBER, br.MANIFEST_MEMBER)]
    result.update({"members": len(validator.members), "bytes": sum(m["size"] for m in restorable),
                   "downloads": sum(1 for m in restorable if m["path"].startswith(br.DOWNLOAD_PREFIX)),
                   "content_sha256": content_digest(validator.members)})
    os.write(out_fd, (json.dumps(result, sort_keys=True) + "\n").encode("ascii"))
    del lock


# --------------------------------------------------------------------------
# copy: staging volumes -> new canonical volumes (activation)
# --------------------------------------------------------------------------

def _staged_files(sdir: int, mdir: int, ddir: int, uid: int, gid: int) -> List[Tuple[int, str, str]]:
    if sorted(os.listdir(sdir)) != sorted([LOCK_NAME, SESSION_DB]) or os.listdir(mdir) != [MESSAGES_DB]:
        raise WorkerError("source_entry")
    files = [(sdir, SESSION_DB, br.SESSION_MEMBER), (mdir, MESSAGES_DB, br.MESSAGES_MEMBER)]
    names = sorted(os.listdir(ddir))
    if len(names) > br.MAX_DOWNLOAD_FILES:
        raise WorkerError("source_entry")
    for name in names:
        if not br.DOWNLOAD_NAME_RE.fullmatch(name) or name.startswith(br.PARTIAL_PREFIX):
            raise WorkerError("source_entry")
        files.append((ddir, name, br.DOWNLOAD_PREFIX + name))
    return files


def copy(dirs: List[str], uid: int, gid: int, in_fd: int, out_fd: int) -> None:
    run = _read_preamble(in_fd)
    expected = run.get("content_sha256") if isinstance(run, dict) else None
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise WorkerError("input")
    src = [_open_dir(d, uid, gid, "source_dir", empty=False) for d in dirs[:3]]
    dst = [_open_dir(d, uid, gid, "target_dir", empty=True) for d in dirs[3:]]
    held = (_lock(src[0], uid, gid, create=False), _lock(dst[0], uid, gid, create=True))
    files = _staged_files(*src, uid, gid)
    members = []
    for (sfd, name, path), target in zip(files, [dst[0], dst[1]] + [dst[2]] * (len(files) - 2)):
        fd, st = _open_source(sfd, name, uid, gid)
        try:
            out = _create(target, name, uid, gid)
            h, offset = hashlib.sha256(), 0
            try:
                while offset < st.st_size:
                    data = os.pread(fd, min(CHUNK, st.st_size - offset), offset)
                    if not data:
                        raise WorkerError("verify")
                    h.update(data)
                    _write_all(out, data)
                    offset += len(data)
                if os.pread(fd, 1, st.st_size):
                    raise WorkerError("verify")
                _fsync(out)
            finally:
                os.close(out)
        finally:
            os.close(fd)
        members.append({"path": path, "size": st.st_size, "sha256": h.hexdigest()})
        check_fd, _ = _open_source(target, name, uid, gid)
        try:
            if _hash_fd(check_fd) != (st.st_size, h.hexdigest()):
                raise WorkerError("verify")
        finally:
            os.close(check_fd)
    for d in dst:
        _fsync(d)
    if content_digest(members) != expected:
        raise WorkerError("content")
    result = check_databases(dst[0], dst[1], uid, gid)
    if result["session_schema"] != "supported" or result["messages_schema"] != "supported":
        raise WorkerError("schema")
    result.update({"members": len(members), "bytes": sum(m["size"] for m in members),
                   "downloads": len(members) - 2, "content_sha256": content_digest(members)})
    os.write(out_fd, (json.dumps(result, sort_keys=True) + "\n").encode("ascii"))
    del held


# --------------------------------------------------------------------------
# compare: transient identity comparison (nothing is persisted or printed but the verdict)
# --------------------------------------------------------------------------

def _user_part(value: object) -> Optional[bytes]:
    if not isinstance(value, str) or "@" not in value:
        return None
    user = value.split("@", 1)[0].split(":", 1)[0].split(".", 1)[0]
    return user.encode("utf-8") if user else None


def device_features(fd: int) -> Dict[str, bytes]:
    """Public features of the only device: JID user part, LID user part,
    account signature key. Never a private key column."""
    try:
        con = br._sqlite(fd)
    except sqlite3.Error:
        return {}
    try:
        cols = {r[1] for r in con.execute("PRAGMA table_info(whatsmeow_device)")}
        wanted = [c for c in ("jid", "lid", "adv_account_sig_key") if c in cols]
        if not wanted:
            return {}
        rows = con.execute(f"SELECT {', '.join(wanted)} FROM whatsmeow_device").fetchall()
    except sqlite3.Error:
        return {}
    finally:
        con.close()
    if len(rows) != 1:
        return {}
    row = dict(zip(wanted, rows[0]))
    features = {}
    for name in ("jid", "lid"):
        user = _user_part(row.get(name))
        if user:
            features[name] = user
    key = row.get("adv_account_sig_key")
    if isinstance(key, bytes) and len(key) == 32:
        features["account_key"] = key
    return features


def compare_features(a: Dict[str, bytes], b: Dict[str, bytes]) -> str:
    """SAME if any comparable feature is equal; DIFFERENT only if the JID user
    part or the account key was comparable and every comparable feature
    differs; UNTESTED otherwise (never counted as DIFFERENT)."""
    key = secrets.token_bytes(32)

    def mac(domain: str, value: bytes) -> bytes:
        return hmac.new(key, domain.encode("ascii") + b"\0" + value, hashlib.sha256).digest()
    compared = [f for f in ("jid", "lid", "account_key") if f in a and f in b]
    if any(hmac.compare_digest(mac(f, a[f]), mac(f, b[f])) for f in compared):
        return "SAME"
    if "jid" in compared or "account_key" in compared:
        return "DIFFERENT"
    return "UNTESTED"


def compare(dirs: List[str], uid: int, gid: int, out_fd: int) -> None:
    verdict = "UNTESTED"
    try:
        held, features = [], []
        for d in dirs:
            dfd = _open_dir(d, uid, gid, "source_dir", empty=False)
            held.append(_lock(dfd, uid, gid, create=False))
            fd, _ = _open_source(dfd, SESSION_DB, uid, gid)
            try:
                features.append(device_features(fd))
            finally:
                os.close(fd)
        verdict = compare_features(*features)
    except WorkerError:
        verdict = "UNTESTED"
    os.write(out_fd, (verdict + "\n").encode("ascii"))


def main(argv: List[str]) -> int:
    try:
        if len(argv) == 6 and argv[0] == "write" and argv[4].isdigit() and argv[5].isdigit():
            write(argv[1:4], int(argv[4]), int(argv[5]), 0, 1)
            return 0
        if len(argv) == 9 and argv[0] == "copy" and argv[7].isdigit() and argv[8].isdigit():
            copy(argv[1:7], int(argv[7]), int(argv[8]), 0, 1)
            return 0
        if len(argv) == 5 and argv[0] == "compare" and argv[3].isdigit() and argv[4].isdigit():
            compare(argv[1:3], int(argv[3]), int(argv[4]), 1)
            return 0
        raise WorkerError("input")
    except WorkerError as exc:
        code = exc.code
    except Exception:  # never a traceback: it could contain paths or values
        code = "internal"
    try:
        os.write(2, f"worker: {code}\n".encode("ascii"))
    except OSError:
        pass
    return WORKER_ERRORS[code][0]


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(sys.argv[1:]))
