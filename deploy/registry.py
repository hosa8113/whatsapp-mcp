#!/usr/bin/env python3
"""Session registry, session markers and conservative session generations
(stage 07.7c; Python standard library only).

  deploy/compose.sh <account> session --status | --register | --retire <instance-id>
  (--register on an existing, paired session is its explicit marker migration)
  registry.py marker read|write ...   helper run via `podman unshare` (inside the user namespace)

The registry is one JSON file per deployment configuration directory,
<config dir>/registry/registry.json (directory 0700, file 0600), changed only
under the host-wide lock <config dir>/run/_registry.lock and replaced
atomically (temporary file, fsync, rename, fsync of the directory). Lock
order: _init -> account locks (sorted) -> _registry -> _tokens.

It never contains phone numbers, JIDs, LIDs, identity fingerprints, keys or
tokens: only random instance ids, volume identities, lifecycle states,
generation counters, container snapshots and backup/restore references.

A missing, damaged or contradictory registry denies (fail closed); it is never
repaired, reset or recreated automatically. A first installation (no registry
directory, no session marker in any account's session volume) is the only
state in which a missing registry counts as empty.

Session marker: <session volume>/session.instance, a private file of container
UID 10001 with the line "whatsapp-mcp-session-instance 1 <32 hex>". It holds
no WhatsApp identity and proves nothing alone (a copied session copies it); it
is always checked together with the registry and the volume identity.

Generation (S1): a counter per instance that is raised at least once whenever
the session may have been used since the last observation: before every
start-bridge and pair through the wrapper, and whenever the account's bridge
container (ID, StartedAt, RestartCount, running) differs from the last
observation or cannot be read (automatic engine restarts, direct starts,
crashes, a replaced container, unclear states). Equal generations therefore
mean "no use was observed in between"; uses outside this engine (other
hosts, processes outside containers, direct one-off containers that are
removed again) are not seen.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import secrets
import stat
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

FORMAT = "whatsapp-mcp-session-registry"
FORMAT_VERSION = 1
REGISTRY_DIR = "registry"
REGISTRY_FILE = "registry.json"
MAX_REGISTRY_BYTES = 4 << 20
MAX_ENTRIES = 10000
REGISTRY_LOCK_WAIT = 15.0
MARKER_NAME = "session.instance"
MARKER_PREFIX = "whatsapp-mcp-session-instance 1 "
# the bridge's own start counter in the session volume (stage 07.7d, S1): raised by
# every bridge start under the session lock before any database is opened for writing
GENERATION_NAME = "session.generation"
GENERATION_RE = re.compile(rb"whatsapp-mcp-session-generation 1 (0|[1-9][0-9]{0,18})\n")
MAX_GENERATION = 2 ** 62
PROOF_FORMAT = "whatsapp-mcp-backup-proof"
DEPLOYMENT_FORMAT = "whatsapp-mcp-deployment"
PROOFS_DIR = "backup-proofs"
DEPLOYMENTS_DIR = "deployments"
MAX_SMALL_FILE = 64 * 1024
MAX_PROOFS = 1000
INSTANCE_RE = re.compile(r"[0-9a-f]{32}")
RESTORE_RE = re.compile(r"[0-9a-f]{32}")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
TS_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
ACCOUNT_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?")
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
TEXT_RE = re.compile(r"[ -~]{0,300}")
PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+)+")
CONTAINER_UID = CONTAINER_GID = 10001

# instance states: startable only when "active"
# updating / rollback_pending (stage 07.7d): an image update or rollback is not finished;
# like every state except active they block start-bridge, pair and run-mcp
INSTANCE_STATES = frozenset({"registering", "active", "activating", "quarantined", "retired", "unknown",
                             "updating", "rollback_pending"})
# restore states; nothing but staged_validated may be activated
RESTORE_STATES = frozenset({"staged_incomplete", "staged_validated", "activated", "unknown"})
# a restored session is never "current" (S1 is partial; S8)
FRESHNESS = frozenset({"OUTDATED", "UNKNOWN"})
SCHEMA_VERDICTS = frozenset({"supported", "unsupported"})
ORIGIN_STATUS = frozenset({"REGISTERED", "UNREGISTERED"})


class RegistryError(Exception):
    """Fixed reason, no values."""


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_id() -> str:
    return secrets.token_hex(16)


# --------------------------------------------------------------------------
# Strict JSON and schema
# --------------------------------------------------------------------------

def strict_json(data: bytes, max_depth: int = 8):
    """JSON with duplicate keys, NaN/Infinity and excessive nesting refused."""
    def pairs(items):
        obj = {}
        for k, v in items:
            if k in obj:
                raise ValueError("duplicate key")
            obj[k] = v
        return obj

    def constant(name):
        raise ValueError("non-finite number")
    value = json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)

    def depth(v, d=0):
        if d > max_depth:
            raise ValueError("too deep")
        if isinstance(v, dict):
            for x in v.values():
                depth(x, d + 1)
        elif isinstance(v, list):
            for x in v:
                depth(x, d + 1)
    depth(value)
    return value


def _is_int(v, low=0, high=2 ** 62) -> bool:
    return type(v) is int and low <= v <= high


def _check_vid(v) -> bool:
    return (isinstance(v, dict) and set(v) == {"name", "created_at", "mountpoint", "dev", "ino"}
            and isinstance(v["name"], str) and NAME_RE.fullmatch(v["name"]) is not None
            and isinstance(v["created_at"], str) and TEXT_RE.fullmatch(v["created_at"]) is not None
            and isinstance(v["mountpoint"], str) and PATH_RE.fullmatch(v["mountpoint"]) is not None
            and _is_int(v["dev"]) and _is_int(v["ino"]))


def _check_snapshot(s) -> bool:
    if s is None:
        return True
    # without session_generation: recorded before stage 07.7d (differs from every
    # current snapshot, so the first observation raises the generation)
    if not isinstance(s, dict) or set(s) not in ({"bridge"}, {"bridge", "session_generation"}):
        return False
    if "session_generation" in s and not _is_int(s["session_generation"], 0, MAX_GENERATION - 1):
        return False
    b = s["bridge"]
    return b is None or (isinstance(b, dict) and set(b) == {"id", "started_at", "restart_count", "running"}
                         and isinstance(b["id"], str) and SHA256_RE.fullmatch(b["id"]) is not None
                         and isinstance(b["started_at"], str) and TEXT_RE.fullmatch(b["started_at"]) is not None
                         and _is_int(b["restart_count"]) and isinstance(b["running"], bool))


def _check_text(v) -> bool:
    return isinstance(v, str) and TEXT_RE.fullmatch(v) is not None


def _check_instance(iid: str, e) -> bool:
    if not INSTANCE_RE.fullmatch(iid) or not isinstance(e, dict):
        return False
    keys = {"account", "state", "volumes", "generation", "observed", "pending", "origin", "created_utc",
            "updated_utc", "reason"}
    if set(e) != keys:
        return False
    origin = e["origin"]
    origin_ok = isinstance(origin, dict) and (
        origin == {"kind": "registered"} or
        (set(origin) == {"kind", "restore_id", "backup_uuid", "origin_instance_id", "source_account"}
         and origin["kind"] == "restore"
         and isinstance(origin["source_account"], str) and ACCOUNT_RE.fullmatch(origin["source_account"]) is not None
         and isinstance(origin["restore_id"], str) and RESTORE_RE.fullmatch(origin["restore_id"]) is not None
         and (origin["backup_uuid"] is None or (isinstance(origin["backup_uuid"], str)
                                                and UUID_RE.fullmatch(origin["backup_uuid"]) is not None))
         and (origin["origin_instance_id"] is None or (isinstance(origin["origin_instance_id"], str)
                                                       and INSTANCE_RE.fullmatch(origin["origin_instance_id"]))))
    )
    return (isinstance(e["account"], str) and ACCOUNT_RE.fullmatch(e["account"]) is not None
            and e["state"] in INSTANCE_STATES
            and isinstance(e["volumes"], dict) and set(e["volumes"]) == {"session", "messages", "downloads"}
            and all(_check_vid(v) for v in e["volumes"].values())
            and _is_int(e["generation"]) and _check_snapshot(e["observed"])
            and e["pending"] in (None, "start-bridge", "pair") and origin_ok
            and isinstance(e["created_utc"], str) and TS_RE.fullmatch(e["created_utc"]) is not None
            and isinstance(e["updated_utc"], str) and TS_RE.fullmatch(e["updated_utc"]) is not None
            and _check_text(e["reason"]))


def _opt(value, pattern) -> bool:
    return value is None or (isinstance(value, str) and pattern.fullmatch(value) is not None)


def _check_result(res) -> bool:
    keys = {"members", "bytes", "downloads", "content_sha256", "session_schema", "messages_schema", "integrity",
            "manifest_format_version", "origin_status", "manifest_generation"}
    return res is None or (
        isinstance(res, dict) and set(res) == keys
        and _is_int(res["members"]) and _is_int(res["bytes"]) and _is_int(res["downloads"])
        and isinstance(res["content_sha256"], str) and SHA256_RE.fullmatch(res["content_sha256"]) is not None
        and res["session_schema"] in SCHEMA_VERDICTS and res["messages_schema"] in SCHEMA_VERDICTS
        and res["integrity"] == "ok" and res["manifest_format_version"] in (1, 2)
        and res["origin_status"] in ORIGIN_STATUS
        and (res["manifest_generation"] is None or _is_int(res["manifest_generation"])))


def _check_restore(rid: str, r) -> bool:
    if not RESTORE_RE.fullmatch(rid) or not isinstance(r, dict):
        return False
    keys = {"account", "source_account", "state", "backup", "volumes", "result", "freshness", "origin_instance_id",
            "instance_id", "created_utc", "updated_utc", "reason"}
    if set(r) != keys:
        return False
    b = r["backup"]
    backup_ok = (isinstance(b, dict) and set(b) == {"path", "ciphertext_sha256", "size", "backup_uuid"}
                 and isinstance(b["path"], str) and PATH_RE.fullmatch(b["path"]) is not None
                 and isinstance(b["ciphertext_sha256"], str) and SHA256_RE.fullmatch(b["ciphertext_sha256"]) is not None
                 and _is_int(b["size"]) and _opt(b["backup_uuid"], UUID_RE))
    return (isinstance(r["account"], str) and ACCOUNT_RE.fullmatch(r["account"]) is not None
            and _opt(r["source_account"], ACCOUNT_RE) and r["state"] in RESTORE_STATES and backup_ok
            and isinstance(r["volumes"], dict) and set(r["volumes"]) <= {"session", "messages", "downloads"}
            and all(_check_vid(v) for v in r["volumes"].values())
            and _check_result(r["result"]) and (r["freshness"] is None or r["freshness"] in FRESHNESS)
            and _opt(r["origin_instance_id"], INSTANCE_RE) and _opt(r["instance_id"], INSTANCE_RE)
            and isinstance(r["created_utc"], str) and TS_RE.fullmatch(r["created_utc"]) is not None
            and isinstance(r["updated_utc"], str) and TS_RE.fullmatch(r["updated_utc"]) is not None
            and _check_text(r["reason"])
            # a validated or activated restore has its result and all three volumes
            and (r["state"] not in ("staged_validated", "activated")
                 or (r["result"] is not None and set(r["volumes"]) == {"session", "messages", "downloads"}))
            and ((r["state"] == "activated") == (r["instance_id"] is not None)))


def validate(doc) -> dict:
    if not isinstance(doc, dict) or set(doc) != {"format", "format_version", "revision", "instances", "restores"}:
        raise RegistryError("the session registry has an unexpected structure")
    if doc["format"] != FORMAT or doc["format_version"] != FORMAT_VERSION:
        raise RegistryError("the session registry has an unknown format or version")
    if not _is_int(doc["revision"]) or not isinstance(doc["instances"], dict) or not isinstance(doc["restores"], dict):
        raise RegistryError("the session registry has an unexpected structure")
    if len(doc["instances"]) + len(doc["restores"]) > MAX_ENTRIES:
        raise RegistryError("the session registry has too many entries")
    for iid, e in doc["instances"].items():
        if not _check_instance(iid, e):
            raise RegistryError("the session registry contains an invalid instance entry")
    for rid, r in doc["restores"].items():
        if not _check_restore(rid, r):
            raise RegistryError("the session registry contains an invalid restore entry")
    # contradictions: one volume bound to two non-retired instances; one live instance per account
    bound: Dict[Tuple[str, int, int], str] = {}
    live: Dict[str, str] = {}
    for iid, e in doc["instances"].items():
        if e["state"] == "retired":
            continue
        for v in e["volumes"].values():
            key = (v["name"], v["dev"], v["ino"])
            if key in bound:
                raise RegistryError("the session registry is contradictory (a volume belongs to two instances)")
            bound[key] = iid
        if e["account"] in live:
            raise RegistryError("the session registry is contradictory (two live instances of one account)")
        live[e["account"]] = iid
    staged: Dict[Tuple[str, int, int], str] = {}
    for rid, r in doc["restores"].items():
        if r["instance_id"] is not None and r["instance_id"] not in doc["instances"]:
            raise RegistryError("the session registry is contradictory (a restore refers to a missing instance)")
        for v in r["volumes"].values():
            key = (v["name"], v["dev"], v["ino"])
            if key in staged or key in bound:
                raise RegistryError("the session registry is contradictory (a staging volume is used twice)")
            staged[key] = rid
    return doc


def empty() -> dict:
    return {"format": FORMAT, "format_version": FORMAT_VERSION, "revision": 0, "instances": {}, "restores": {}}


# --------------------------------------------------------------------------
# Files and locks
# --------------------------------------------------------------------------

def registry_dir(pf, ctx) -> str:
    return os.path.join(str(ctx.paths.config_dir), REGISTRY_DIR)


def registry_lock(pf, ctx):
    try:
        return pf.AccountLock(ctx, "_registry", "the session registry is in use by another operation; try again",
                              wait=REGISTRY_LOCK_WAIT)
    except pf.DeployError:
        raise


def _read_file(pf, ctx, path: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise
    except OSError:
        raise RegistryError("the session registry cannot be opened (symlink or permission)") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != ctx.host.getuid() \
                or stat.S_IMODE(st.st_mode) != 0o600:
            raise RegistryError("the session registry must be a private regular file (0600, one link, yours)")
        if st.st_size > MAX_REGISTRY_BYTES:
            raise RegistryError("the session registry is too large")
        data = os.pread(fd, MAX_REGISTRY_BYTES + 1, 0)
        if len(data) != st.st_size:
            raise RegistryError("the session registry changed while it was read")
        return data
    finally:
        os.close(fd)


def load(pf, ctx, check_markers=True) -> dict:
    """The registry, or an empty one for a first installation; fail closed otherwise."""
    d = registry_dir(pf, ctx)
    try:
        pf._check_private_dir(ctx.host, d, "the session registry directory")
    except pf.DeployError as exc:
        if not os.path.lexists(d):
            if check_markers and any_marker(pf, ctx):
                raise RegistryError("the session registry is missing although session markers exist; it is never "
                                    "recreated automatically (see README, Session registry)") from None
            return empty()
        raise RegistryError(str(exc)) from None
    path = os.path.join(d, REGISTRY_FILE)
    try:
        data = _read_file(pf, ctx, path)
    except FileNotFoundError:
        raise RegistryError("the session registry file is missing although its directory exists (lost or "
                            "interrupted); it is never recreated automatically") from None
    try:
        doc = strict_json(data)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise RegistryError("the session registry is damaged (invalid JSON); it is never repaired automatically") \
            from None
    return validate(doc)


def save(pf, ctx, doc: dict, expected_revision: int) -> None:
    """Atomic replacement under the registry lock (caller holds it)."""
    validate(doc)
    d = registry_dir(pf, ctx)
    if not os.path.lexists(d):
        os.mkdir(d, 0o700)
        _fsync_dir(os.path.dirname(d))
    pf._check_private_dir(ctx.host, d, "the session registry directory")
    current_path = os.path.join(d, REGISTRY_FILE)
    if os.path.lexists(current_path):
        current = validate(strict_json(_read_file(pf, ctx, current_path)))
        if current["revision"] != expected_revision:
            raise RegistryError("the session registry was changed concurrently; nothing was changed")
    elif expected_revision != 0:
        raise RegistryError("the session registry disappeared; nothing was changed")
    doc = dict(doc, revision=expected_revision + 1)
    data = json.dumps(doc, indent=1, sort_keys=True).encode("utf-8") + b"\n"
    if len(data) > MAX_REGISTRY_BYTES:
        raise RegistryError("the session registry would become too large")
    dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        tmp = f".registry-{secrets.token_hex(8)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, REGISTRY_FILE, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def leftover_temporaries(pf, ctx) -> int:
    d = registry_dir(pf, ctx)
    try:
        return sum(1 for n in os.listdir(d) if n.startswith(".registry-") and n.endswith(".tmp"))
    except OSError:
        return 0


# --------------------------------------------------------------------------
# Volume identity and container snapshots
# --------------------------------------------------------------------------

def volume_identity(pf, ctx, name: str, labels: Optional[Dict[str, str]] = None) -> dict:
    """name, engine creation time, mountpoint and its device/inode; labels (if
    given) must match exactly the expected subset."""
    host, cfg = ctx.host, ctx.cfg
    rc, out = host.run([pf.runtime_cli(host, cfg), "volume", "inspect", name], cfg)
    data = pf._json(out, "volume inspect") if rc == 0 else None
    if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
        raise RegistryError(f"volume {name} cannot be inspected")
    item = data[0]
    if labels is not None:
        found = pf._labels(item.get("Labels"))
        if any(found.get(k) != v for k, v in labels.items()):
            raise RegistryError(f"volume {name} does not carry the expected labels")
    mountpoint, created = item.get("Mountpoint"), item.get("CreatedAt", "")
    if not isinstance(mountpoint, str) or not PATH_RE.fullmatch(mountpoint) or not mountpoint.endswith(f"/{name}/_data"):
        raise RegistryError(f"volume {name} has an unexpected mountpoint")
    if not isinstance(created, str) or not TEXT_RE.fullmatch(created):
        raise RegistryError(f"volume {name} has an unexpected creation time")
    st = host.lstat(mountpoint)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise RegistryError(f"volume {name} has an unexpected mountpoint")
    return {"name": name, "created_at": created, "mountpoint": mountpoint, "dev": st.st_dev, "ino": st.st_ino}


def account_volumes(pf, ctx) -> Dict[str, dict]:
    """Identities of the account's three canonical volumes (labels verified)."""
    vols = pf.list_volumes(ctx.host, ctx.cfg)
    result = {}
    for kind in pf.VOLUME_KINDS:
        if vols.get(kind) is None:
            raise RegistryError(f"volume {ctx.cfg.volume_name(kind)} is missing")
        result[kind] = volume_identity(pf, ctx, ctx.cfg.volume_name(kind))
    return result


def snapshot(pf, ctx) -> Optional[dict]:
    """The account's bridge container and the bridge's start counter in the
    session volume, as the generation sees them; None if unclear."""
    host, cfg = ctx.host, ctx.cfg
    try:
        bridges = pf.bridge_containers(host, cfg)
        vol = pf.list_volumes(host, cfg).get("session")
    except pf.DeployError:
        return None
    if len(bridges) > 1 or vol is None:
        return None
    try:
        [counter] = read_generations(pf, ctx, [vol.mountpoint])
    except RegistryError:
        return None
    if counter is None:
        return None
    if not bridges:
        return {"bridge": None, "session_generation": counter}
    item = pf.inspect_container(host, cfg, bridges[0].id)
    if not item:
        return None
    state = item.get("State") if isinstance(item.get("State"), dict) else {}
    cid = pf.normalize_image_id(item.get("Id") or bridges[0].id)
    started, restarts, running = state.get("StartedAt"), item.get("RestartCount"), state.get("Running")
    if cid is None or not isinstance(started, str) or not TEXT_RE.fullmatch(started) or not _is_int(restarts) \
            or not isinstance(running, bool):
        return None
    return {"bridge": {"id": cid[len("sha256:"):], "started_at": started, "restart_count": restarts,
                       "running": running}, "session_generation": counter}


def observe(entry: dict, current: Optional[dict]) -> bool:
    """Conservative generation update; returns True if the generation was raised.
    A planned start (pending) already raised it; any snapshot afterwards is its
    result. Otherwise every difference and every unreadable state raises it."""
    if entry["pending"] is not None:
        entry["pending"] = None
        entry["observed"] = current
        if current is None:
            entry["generation"] += 1
            return True
        return False
    if current is None or entry["observed"] is None or current != entry["observed"]:
        entry["generation"] += 1
        entry["observed"] = current
        return True
    return False


def generation_status(entry: dict) -> str:
    return "tracked" if entry["observed"] is not None and entry["pending"] is None else "UNKNOWN"


# --------------------------------------------------------------------------
# Marker helper (runs inside the user namespace)
# --------------------------------------------------------------------------

def _open_session_dir(path: str, uid: int, gid: int) -> int:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if (st.st_uid, st.st_gid) != (uid, gid) or stat.S_IMODE(st.st_mode) != 0o700:
        os.close(fd)
        raise OSError(errno.EPERM, "owner")
    return fd


def parse_marker(data: bytes) -> Optional[str]:
    m = re.fullmatch(rb"whatsapp-mcp-session-instance 1 ([0-9a-f]{32})\n", data)
    return m.group(1).decode("ascii") if m else None


def read_marker_dir(path: str, uid: int, gid: int) -> str:
    """One status line: '<marker> <entries>' where marker is absent, invalid
    or the instance id, and entries is empty, lock-only or data."""
    try:
        dfd = _open_session_dir(path, uid, gid)
    except OSError:
        return "dir_error -"
    try:
        names = os.listdir(dfd)
        # the start counter holds no session data (a start that failed before any database)
        entries = "empty" if not names else (
            "lock-only" if set(names) in ({"session.lock"}, {"session.lock", GENERATION_NAME}) else "data")
        try:
            lst = os.lstat(MARKER_NAME, dir_fd=dfd)
        except FileNotFoundError:
            return f"absent {entries}"
        if not stat.S_ISREG(lst.st_mode):
            return f"invalid {entries}"
        try:
            fd = os.open(MARKER_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except OSError:
            return f"invalid {entries}"
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or (st.st_uid, st.st_gid) != (uid, gid)
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 128):
                return f"invalid {entries}"
            iid = parse_marker(os.pread(fd, 129, 0))
            return f"{iid} {entries}" if iid else f"invalid {entries}"
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def read_generation_dir(path: str, uid: int, gid: int) -> str:
    """The bridge's start counter: 'none' (never started by a 07.7d bridge), the
    number, or 'invalid' (unsafe, unparsable, or a leftover temporary file of an
    interrupted update: never repaired)."""
    try:
        dfd = _open_session_dir(path, uid, gid)
    except OSError:
        return "invalid"
    try:
        if any(n.startswith("." + GENERATION_NAME + "-") for n in os.listdir(dfd)):
            return "invalid"
        try:
            lst = os.lstat(GENERATION_NAME, dir_fd=dfd)
        except FileNotFoundError:
            return "none"
        if not stat.S_ISREG(lst.st_mode):
            return "invalid"
        try:
            fd = os.open(GENERATION_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except OSError:
            return "invalid"
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or (st.st_uid, st.st_gid) != (uid, gid)
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 64
                    or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino)):
                return "invalid"
            m = GENERATION_RE.fullmatch(os.pread(fd, 65, 0))
            if not m or int(m.group(1)) >= MAX_GENERATION:
                return "invalid"
            return m.group(1).decode("ascii")
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def write_marker_dir(path: str, dev: int, ino: int, iid: str, uid: int, gid: int, owner: Tuple[int, int]) -> str:
    """Exclusive creation under the session lock; never replaces a marker."""
    if not INSTANCE_RE.fullmatch(iid):
        return "invalid"
    try:
        dfd = _open_session_dir(path, uid, gid)
    except OSError:
        return "dir_error"
    try:
        st = os.fstat(dfd)
        if (st.st_dev, st.st_ino) != (dev, ino):
            return "dir_changed"
        try:
            lfd = os.open("session.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except OSError:
            return "no_lock"
        try:
            lst = os.fstat(lfd)
            if not stat.S_ISREG(lst.st_mode) or lst.st_nlink != 1 or (lst.st_uid, lst.st_gid) != (uid, gid):
                return "no_lock"
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return "locked"
            if os.path.lexists(os.path.join(f"/proc/self/fd/{dfd}", MARKER_NAME)):
                return "exists"
            tmp = f".{MARKER_NAME}-{secrets.token_hex(8)}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            try:
                os.fchown(fd, *owner)
                os.fchmod(fd, 0o600)
                data = (MARKER_PREFIX + iid + "\n").encode("ascii")
                if os.write(fd, data) != len(data):
                    raise OSError(errno.EIO, "short write")
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.link(tmp, MARKER_NAME, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
            except FileExistsError:
                os.unlink(tmp, dir_fd=dfd)
                return "exists"
            os.unlink(tmp, dir_fd=dfd)
            os.fsync(dfd)
            return "ok"
        finally:
            os.close(lfd)
    finally:
        os.close(dfd)


def helper_main(argv: List[str]) -> int:
    """marker read <uid> <gid> -- <dir>...  |  marker write <uid> <gid> <dir> <dev> <ino> <instance>
    |  marker generation <uid> <gid> -- <dir>..."""
    try:
        if len(argv) >= 5 and argv[:2] == ["marker", "read"] and argv[4] == "--":
            uid, gid = int(argv[2]), int(argv[3])
            for path in argv[5:]:
                print(read_marker_dir(path, uid, gid))
            return 0
        if len(argv) >= 5 and argv[:2] == ["marker", "generation"] and argv[4] == "--":
            uid, gid = int(argv[2]), int(argv[3])
            for path in argv[5:]:
                print(read_generation_dir(path, uid, gid))
            return 0
        if len(argv) == 8 and argv[:2] == ["marker", "write"]:
            uid, gid = int(argv[2]), int(argv[3])
            print(write_marker_dir(argv[4], int(argv[5]), int(argv[6]), argv[7], uid, gid,
                                   (CONTAINER_UID if uid == 0 else uid, CONTAINER_GID if gid == 0 else gid)))
            return 0
    except Exception:  # never a traceback
        print("error")
        return 1
    print("usage")
    return 2


# host side ---------------------------------------------------------------

def helper_argv(pf, ctx, *args: str) -> List[str]:
    return [pf.runtime_cli(ctx.host, ctx.cfg), "unshare", "/usr/bin/python3", "-I", "-B",
            str(pf.HERE / "registry.py"), *args]


def read_markers(pf, ctx, mountpoints: List[str]) -> List[Tuple[str, str]]:
    if not mountpoints:
        return []
    rc, out = ctx.host.run(helper_argv(pf, ctx, "marker", "read", str(pf.CONTAINER_UID), str(pf.CONTAINER_GID),
                                       "--", *mountpoints), ctx.cfg)
    lines = out.splitlines() if rc == 0 else []
    if len(lines) != len(mountpoints):
        raise RegistryError("the session marker helper failed (podman unshare)")
    result = []
    for line in lines:
        parts = line.split(" ")
        if len(parts) != 2 or parts[1] not in ("empty", "lock-only", "data", "-") or not (
                parts[0] in ("absent", "invalid", "dir_error") or INSTANCE_RE.fullmatch(parts[0])):
            raise RegistryError("the session marker helper returned an unexpected answer")
        result.append((parts[0], parts[1]))
    return result


def read_generations(pf, ctx, mountpoints: List[str]) -> List[Optional[int]]:
    """The bridge start counters (0: none yet; None: invalid or unsafe)."""
    if not mountpoints:
        return []
    rc, out = ctx.host.run(helper_argv(pf, ctx, "marker", "generation", str(pf.CONTAINER_UID),
                                       str(pf.CONTAINER_GID), "--", *mountpoints), ctx.cfg)
    lines = out.splitlines() if rc == 0 else []
    if len(lines) != len(mountpoints):
        raise RegistryError("the session marker helper failed (podman unshare)")
    result: List[Optional[int]] = []
    for line in lines:
        if line == "none":
            result.append(0)
        elif line == "invalid":
            result.append(None)
        elif re.fullmatch(r"0|[1-9][0-9]{0,18}", line) and int(line) < MAX_GENERATION:
            result.append(int(line))
        else:
            raise RegistryError("the session marker helper returned an unexpected answer")
    return result


class MarkerNotWritten(RegistryError):
    """The helper answered before writing anything."""


def write_marker(pf, ctx, vid: dict, iid: str) -> None:
    rc, out = ctx.host.run(helper_argv(pf, ctx, "marker", "write", str(pf.CONTAINER_UID), str(pf.CONTAINER_GID),
                                       vid["mountpoint"], str(vid["dev"]), str(vid["ino"]), iid), ctx.cfg)
    word = out.strip()
    reasons = {"locked": "the session is in use (session.lock is held)", "exists": "a session marker already exists",
               "no_lock": "the session volume has no usable session.lock", "dir_changed": "the session volume changed",
               "dir_error": "the session volume is not a private directory of container UID 10001"}
    if rc == 0 and word in reasons:
        raise MarkerNotWritten(reasons[word] + "; no session marker was written")
    if rc != 0 or word != "ok":
        raise RegistryError("the session marker helper failed; the marker may or may not exist")


def any_marker(pf, ctx) -> bool:
    """Whether any account of this configuration directory has a session marker."""
    host = ctx.host
    accounts = [ctx.cfg, *pf.load_other_accounts(host, ctx.paths, ctx.cfg.account)]
    mountpoints = []
    for cfg in accounts:
        if cfg.runtime != ctx.cfg.runtime:
            raise RegistryError("accounts with another RUNTIME share this configuration directory")
        vol = pf.list_volumes(host, cfg).get("session")
        if vol is not None:
            mountpoints.append(vol.mountpoint)
    return any(m[0] != "absent" for m in read_markers(pf, ctx, mountpoints))


# --------------------------------------------------------------------------
# Lookups and lifecycle guards
# --------------------------------------------------------------------------

def live_instance(doc: dict, account: str) -> Optional[Tuple[str, dict]]:
    for iid, e in doc["instances"].items():
        if e["account"] == account and e["state"] != "retired":
            return iid, e
    return None


def lineage_conflicts(doc: dict, source_account: str, origin_iid: Optional[str]) -> List[str]:
    """Non-retired instances that may hold the same WhatsApp session as a backup
    of source_account (instance origin_iid, if the backup knew it): the source
    account's own instance, every instance restored from a backup of it, and the
    origin instance with everything restored from it. Deliberately broader than
    the actual copy relation (conservative)."""
    found = []
    for iid, e in doc["instances"].items():
        if e["state"] == "retired":
            continue
        o = e["origin"]
        restored = o["kind"] == "restore"
        if (e["account"] == source_account or (restored and o["source_account"] == source_account)
                or (origin_iid is not None and (iid == origin_iid
                                                or (restored and o["origin_instance_id"] == origin_iid)))):
            found.append(iid)
    return sorted(found)


def retired_on(doc: dict, vids: Dict[str, dict]) -> bool:
    """Whether a retired instance was registered on any of these volumes."""
    keys = {(v["name"], v["dev"], v["ino"]) for v in vids.values()}
    return any(e["state"] == "retired" and any((v["name"], v["dev"], v["ino"]) in keys for v in e["volumes"].values())
               for e in doc["instances"].values())


def bound_instance(pf, ctx, doc: dict, vids: Dict[str, dict]) -> Tuple[str, dict]:
    """The account's live instance; its volume identities must equal the current ones."""
    found = live_instance(doc, ctx.cfg.account)
    if found is None and retired_on(doc, vids):
        raise RegistryError("the session instance on these volumes is retired (retired instances are never "
                            "started or registered again)")
    if found is None:
        raise RegistryError("this account has no registered session instance (register it explicitly with "
                            "'session --register'; see README, Session registry)")
    iid, e = found
    if e["volumes"] != vids:
        raise RegistryError("the account's volumes are not the volumes registered for its session instance "
                            "(replaced or recreated); refused")
    return iid, e


def check_marker(pf, ctx, vid: dict, iid: str) -> str:
    [(marker, entries)] = read_markers(pf, ctx, [vid["mountpoint"]])
    if marker != iid:
        raise RegistryError("the session marker does not match the registered instance (missing, invalid or a "
                            "different instance); refused")
    return entries


def guard(pf, ctx, operation: str) -> None:
    """Registry checks of start-bridge, pair and run-mcp (under the account lock
    where the operation takes it). Raises DeployError."""
    try:
        _guard(pf, ctx, operation)
    except RegistryError as exc:
        raise pf.DeployError(f"{exc}; nothing was started") from None


def _guard(pf, ctx, operation: str) -> None:
    vids = account_volumes(pf, ctx)
    dep = load_deployment(pf, ctx)
    if dep is not None and dep["state"] != "idle":
        raise RegistryError(f"{dep['operation']['kind']} {dep['operation']['id']} is not finished "
                            f"({dep['state']}); see 'update --resolve'")
    if operation == "run-mcp":
        doc = load(pf, ctx)
        iid, e = bound_instance(pf, ctx, doc, vids)
        if e["state"] != "active":
            raise RegistryError(f"the session instance is {e['state']}; the MCP server is not started")
        return
    with registry_lock(pf, ctx):
        doc = load(pf, ctx)
        revision = doc["revision"]
        found = live_instance(doc, ctx.cfg.account)
        if operation == "pair" and found is None and not retired_on(doc, vids):
            [(marker, entries)] = read_markers(pf, ctx, [vids["session"]["mountpoint"]])
            if marker != "absent" or entries not in ("empty", "lock-only"):
                raise RegistryError("pair: the session volume is not empty and not registered (an existing "
                                    "session must be registered first; a restored one stays in quarantine)")
            return  # a new pairing; register it afterwards with 'session --register'
        iid, e = bound_instance(pf, ctx, doc, vids)
        if e["state"] != "active":
            raise RegistryError(f"the session instance is {e['state']} (only active instances may connect; "
                                "quarantined, retired, unknown and unfinished instances are blocked)")
        check_marker(pf, ctx, vids["session"], iid)
        observe(e, snapshot(pf, ctx))
        e["generation"] += 1
        e["pending"] = operation
        e["updated_utc"] = now_utc()
        save(pf, ctx, doc, revision)


def backup_binding(pf, ctx, detail: Optional[dict] = None) -> dict:
    """Under the account lock, before the backup: the registry assignment that
    goes into the manifest. Unregistered accounts are backed up as
    UNREGISTERED (no marker may exist); registered ones must be active or
    quarantined with a matching marker; the generation is observed first."""
    try:
        vids = account_volumes(pf, ctx)
        with registry_lock(pf, ctx):
            doc = load(pf, ctx)
            found = live_instance(doc, ctx.cfg.account)
            if found is None:
                [(marker, _)] = read_markers(pf, ctx, [vids["session"]["mountpoint"]])
                if marker != "absent":
                    raise RegistryError("the session volume has a marker but the registry has no instance for it")
                return {"status": "UNREGISTERED", "instance_id": None, "generation": None,
                        "generation_status": "NONE"}
            iid, e = bound_instance(pf, ctx, doc, vids)
            if e["state"] not in ("active", "quarantined"):
                raise RegistryError(f"the session instance is {e['state']}")
            check_marker(pf, ctx, vids["session"], iid)
            revision = doc["revision"]
            current = snapshot(pf, ctx)
            if current is None or (current["bridge"] is not None and current["bridge"]["running"]):
                raise RegistryError("the bridge container state is unclear")
            observe(e, current)
            if generation_status(e) != "tracked":  # not reachable with a readable snapshot; fail closed
                raise RegistryError("the session generation could not be observed")
            e["updated_utc"] = now_utc()
            save(pf, ctx, doc, revision)
            if detail is not None:
                detail.update(observed=e["observed"])
            return {"status": "REGISTERED", "instance_id": iid, "generation": e["generation"],
                    "generation_status": "OBSERVED"}
    except RegistryError as exc:
        raise pf.DeployError(f"{exc}; nothing was backed up") from None


def status_line(pf, ctx) -> str:
    """Read-only registry summary for status (no lock, no marker read)."""
    try:
        doc = load(pf, ctx, check_markers=False)
    except RegistryError as exc:
        return f"registry\terror: {exc}"
    found = live_instance(doc, ctx.cfg.account)
    if found is None:
        return "registry\tunregistered"
    iid, e = found
    line = f"registry\t{e['state']}\tinstance={iid[:12]}\tgeneration={e['generation']}({generation_status(e)})"
    try:
        dep = load_deployment(pf, ctx)
    except RegistryError as exc:
        return line + f"\tdeployment=error: {exc}"
    if dep is not None:
        line += f"\tdeployment={dep['state']}" + (f" operation={dep['operation']['id']}" if dep["operation"] else "")
    return line


# --------------------------------------------------------------------------
# session subcommand
# --------------------------------------------------------------------------

def run_session(pf, ctx, action: str, arg: Optional[str]) -> int:
    try:
        if action == "--status":
            return _session_status(pf, ctx)
        lock = pf.AccountLock(ctx, busy="another lifecycle operation of this account is running; nothing was changed")
        with lock:
            if action == "--register":
                return _register(pf, ctx)
            if action == "--retire":
                return _retire(pf, ctx, arg or "")
    except RegistryError as exc:
        pf.eprint(f"error: {exc}")
        return 4
    raise pf.UsageError("session: --status | --register | --retire <instance-id>")


def _offline(pf, ctx) -> None:
    backup = pf._load_module("backup")
    problems = backup.offline_problems(pf, ctx)
    if problems:
        for p in problems:
            pf.eprint(f"error: {p}")
        raise RegistryError("a container holds the account's volumes; stop it first (nothing is stopped here)")


def _session_status(pf, ctx) -> int:
    doc = load(pf, ctx, check_markers=False)
    print(f"registry: revision {doc['revision']}; leftover temporary files: {leftover_temporaries(pf, ctx)}")
    for iid, e in sorted(doc["instances"].items(), key=lambda x: x[1]["created_utc"]):
        if e["account"] != ctx.cfg.account:
            continue
        origin = e["origin"]["kind"] + (f" restore={e['origin']['restore_id'][:12]}" if e["origin"]["kind"] == "restore"
                                        else "")
        print(f"instance {iid}\t{e['state']}\tgeneration={e['generation']}({generation_status(e)})\t{origin}\t"
              f"updated={e['updated_utc']}" + (f"\treason={e['reason']}" if e["reason"] else ""))
    dep = load_deployment(pf, ctx)
    if dep is not None:
        pair = lambda p: f"{p['bridge'][7:19]}/{p['mcp'][7:19]}" if p else "-"  # noqa: E731
        print(f"deployment\t{dep['state']}\tcurrent={pair(dep['current'])}\tprevious={pair(dep['previous'])}"
              + (f"\toperation={dep['operation']['id']} ({dep['operation']['kind']})" if dep["operation"] else ""))
    for rid, r in sorted(doc["restores"].items(), key=lambda x: x[1]["created_utc"]):
        if r["account"] == ctx.cfg.account:
            print(f"restore {rid}\t{r['state']}\tsource={r['source_account']}\tfreshness={r['freshness'] or '-'}")
    return 0


def _register(pf, ctx) -> int:
    """Explicit registration (also the marker migration of an existing paired
    session): bridge and every user of the volumes stopped, no live instance,
    no marker; registry first (registering), then the marker under the session
    lock, then active."""
    _offline(pf, ctx)
    vids = account_volumes(pf, ctx)
    with registry_lock(pf, ctx):
        doc = load(pf, ctx)
        if live_instance(doc, ctx.cfg.account) is not None:
            raise RegistryError("this account already has a live session instance")
        for e in doc["instances"].values():
            if any((v["name"], v["dev"], v["ino"]) == (vids[k]["name"], vids[k]["dev"], vids[k]["ino"])
                   for k, v in e["volumes"].items()):
                raise RegistryError("these volumes were registered before (retired instance); a retired instance "
                                    "is never registered again")
        [(marker, entries)] = read_markers(pf, ctx, [vids["session"]["mountpoint"]])
        if marker != "absent":
            raise RegistryError("the session volume already has a marker; it is never replaced")
        if entries != "data":
            raise RegistryError("the session volume holds no session (pair first)")
        current = snapshot(pf, ctx)
        if current is None:
            raise RegistryError("the bridge container state is unclear")
        iid, ts = new_id(), now_utc()
        doc["instances"][iid] = {"account": ctx.cfg.account, "state": "registering", "volumes": vids,
                                 "generation": 0, "observed": current, "pending": None,
                                 "origin": {"kind": "registered"}, "created_utc": ts, "updated_utc": ts,
                                 "reason": "registration started"}
        revision = doc["revision"]
        save(pf, ctx, doc, revision)
        try:
            write_marker(pf, ctx, vids["session"], iid)
        except MarkerNotWritten as exc:
            # nothing was written: this run's own "registering" entry is withdrawn
            doc = load(pf, ctx)
            del doc["instances"][iid]
            save(pf, ctx, doc, doc["revision"])
            raise RegistryError(str(exc)) from None
        except RegistryError as exc:
            raise RegistryError(f"{exc}; the instance stays 'registering' (blocked) until it is retired "
                                "explicitly") from None
        doc = load(pf, ctx)
        e = doc["instances"][iid]
        e["state"], e["reason"], e["updated_utc"] = "active", "", now_utc()
        save(pf, ctx, doc, doc["revision"])
    print(f"registered: instance {iid} (active, generation 0)")
    return 0


def _retire(pf, ctx, iid: str) -> int:
    """Explicit retirement: no further start through the wrapper. Nothing is
    deleted, logged out or unlinked; marker and volumes stay."""
    if not INSTANCE_RE.fullmatch(iid):
        raise pf.UsageError("session --retire needs a 32-hex instance id (see session --status)")
    _offline(pf, ctx)
    with registry_lock(pf, ctx):
        doc = load(pf, ctx)
        e = doc["instances"].get(iid)
        if e is None or e["account"] != ctx.cfg.account:
            raise RegistryError("no such session instance of this account")
        if e["state"] == "retired":
            raise RegistryError("the session instance is already retired")
        observe(e, snapshot(pf, ctx))
        e["state"], e["reason"], e["updated_utc"] = "retired", f"retired explicitly at {now_utc()}", now_utc()
        save(pf, ctx, doc, doc["revision"])
    print(f"retired: instance {iid} (nothing deleted; volumes, marker and backups stay)")
    return 0


# --------------------------------------------------------------------------
# Backup proofs and deployment records (stage 07.7d)
# --------------------------------------------------------------------------
#
# A backup proof is written by the backup itself, under the registry lock,
# only after the archive stream and its manifest were validated, the backup was
# published and its signature verified. It binds the backup (id, directory,
# ciphertext and signature digests) to the account, the session instance, the
# registry generation and the bridge's start counter observed before the
# backup. It holds no keys, no identities and no database digests. An update
# accepts a backup as mandatory backup only through its proof, and only if the
# session was demonstrably not started since (S1/S8).
#
# The deployment record of an account holds the image pair the account was
# last updated to, the pair before it (for a manual rollback) and an update or
# rollback that is not finished. Both are created exclusively or replaced
# atomically and never repaired.

IMAGE_ID_RE = re.compile(r"sha256:[0-9a-f]{64}")
OPERATION_KINDS = frozenset({"update", "rollback"})
DEPLOYMENT_STATES = frozenset({"idle", "updating", "rollback_pending"})


def _write_new(dfd: int, name: str, data: bytes) -> None:
    """Exclusive creation: temporary file, fsync, link (never replaces), fsync."""
    tmp = f".{name}-{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.link(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
    finally:
        os.unlink(tmp, dir_fd=dfd)
    os.fsync(dfd)


def _replace(dfd: int, name: str, data: bytes) -> None:
    tmp = f".{name}-{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    os.fsync(dfd)


def _private_subdir(pf, ctx, *parts: str, create: bool) -> Optional[str]:
    """<registry dir>/<parts>: 0700 directories of the current user; None if
    missing and not created. The registry directory itself must exist."""
    path = registry_dir(pf, ctx)
    try:
        pf._check_private_dir(ctx.host, path, "the session registry directory")
    except pf.DeployError as exc:
        raise RegistryError(str(exc)) from None
    for part in parts:
        path = os.path.join(path, part)
        if not os.path.lexists(path):
            if not create:
                return None
            os.mkdir(path, 0o700)
            _fsync_dir(os.path.dirname(path))
        try:
            pf._check_private_dir(ctx.host, path, "a session registry directory")
        except pf.DeployError as exc:
            raise RegistryError(str(exc)) from None
    return path


def _open_dir(path: str) -> int:
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def _pair_ok(v) -> bool:
    return (isinstance(v, dict) and set(v) == {"bridge", "mcp"}
            and all(isinstance(x, str) and IMAGE_ID_RE.fullmatch(x) for x in v.values()))


def check_proof(p, account: Optional[str] = None) -> bool:
    keys = {"format", "format_version", "account", "instance_id", "generation", "session_generation",
            "backup_uuid", "backup_dir", "ciphertext_sha256", "ciphertext_size", "signature_sha256",
            "manifest_format_version", "include_downloads", "images", "created_utc"}
    return (isinstance(p, dict) and set(p) == keys and p["format"] == PROOF_FORMAT and p["format_version"] == 1
            and isinstance(p["account"], str) and ACCOUNT_RE.fullmatch(p["account"]) is not None
            and (account is None or p["account"] == account)
            and isinstance(p["instance_id"], str) and INSTANCE_RE.fullmatch(p["instance_id"]) is not None
            and _is_int(p["generation"]) and _is_int(p["session_generation"], 0, MAX_GENERATION - 1)
            and isinstance(p["backup_uuid"], str) and UUID_RE.fullmatch(p["backup_uuid"]) is not None
            and isinstance(p["backup_dir"], str) and PATH_RE.fullmatch(p["backup_dir"]) is not None
            and os.path.basename(p["backup_dir"]).endswith("-" + p["backup_uuid"])
            and isinstance(p["ciphertext_sha256"], str) and SHA256_RE.fullmatch(p["ciphertext_sha256"]) is not None
            and _is_int(p["ciphertext_size"], 1) and isinstance(p["signature_sha256"], str)
            and SHA256_RE.fullmatch(p["signature_sha256"]) is not None and p["manifest_format_version"] == 2
            and isinstance(p["include_downloads"], bool) and _pair_ok(p["images"])
            and isinstance(p["created_utc"], str) and TS_RE.fullmatch(p["created_utc"]) is not None)


def record_backup_proof(pf, ctx, proof: dict) -> None:
    """Under the account lock (the backup holds it); takes the registry lock."""
    if not check_proof(proof, ctx.cfg.account):
        raise RegistryError("the backup proof is invalid")
    data = json.dumps(proof, indent=1, sort_keys=True).encode("utf-8") + b"\n"
    with registry_lock(pf, ctx):
        doc = load(pf, ctx)
        e = doc["instances"].get(proof["instance_id"])
        if e is None or e["account"] != ctx.cfg.account or e["generation"] != proof["generation"]:
            raise RegistryError("the session generation changed during the backup; no proof was recorded")
        d = _private_subdir(pf, ctx, PROOFS_DIR, ctx.cfg.account, create=True)
        dfd = _open_dir(d)
        try:
            _write_new(dfd, proof["backup_uuid"] + ".json", data)
        finally:
            os.close(dfd)


def load_backup_proofs(pf, ctx) -> List[dict]:
    """Every proof of the account; any unexpected or invalid file refuses."""
    d = _private_subdir(pf, ctx, PROOFS_DIR, ctx.cfg.account, create=False) \
        if os.path.lexists(registry_dir(pf, ctx)) else None
    if d is None:
        return []
    names = sorted(os.listdir(d))
    if len(names) > MAX_PROOFS:
        raise RegistryError("too many backup proofs")
    proofs = []
    for name in names:
        if not re.fullmatch(r"[0-9a-f-]{36}\.json", name):
            raise RegistryError("the backup proof directory contains an unexpected file (leftover of an "
                                "interrupted write?); never removed automatically")
        try:
            p = strict_json(_read_file(pf, ctx, os.path.join(d, name)))
        except (UnicodeDecodeError, ValueError, RecursionError, FileNotFoundError):
            raise RegistryError("a backup proof is damaged") from None
        if not check_proof(p, ctx.cfg.account) or name != p["backup_uuid"] + ".json":
            raise RegistryError("a backup proof is invalid")
        proofs.append(p)
    return proofs


def _check_operation(o) -> bool:
    keys = {"id", "kind", "instance_id", "old_container", "target", "previous", "backup_uuid", "log_export",
            "started_utc"}
    return (isinstance(o, dict) and set(o) == keys and isinstance(o["id"], str) and INSTANCE_RE.fullmatch(o["id"])
            and o["kind"] in OPERATION_KINDS
            and isinstance(o["instance_id"], str) and INSTANCE_RE.fullmatch(o["instance_id"]) is not None
            and (o["old_container"] is None or (isinstance(o["old_container"], str)
                                                and SHA256_RE.fullmatch(o["old_container"]) is not None))
            and _pair_ok(o["target"]) and _pair_ok(o["previous"]) and _opt(o["backup_uuid"], UUID_RE)
            and (o["log_export"] is None or (isinstance(o["log_export"], str) and PATH_RE.fullmatch(o["log_export"])))
            and isinstance(o["started_utc"], str) and TS_RE.fullmatch(o["started_utc"]) is not None)


def check_deployment(d, account: str) -> bool:
    keys = {"format", "format_version", "account", "revision", "state", "operation", "current", "previous",
            "updated_utc"}
    return (isinstance(d, dict) and set(d) == keys and d["format"] == DEPLOYMENT_FORMAT and d["format_version"] == 1
            and d["account"] == account and _is_int(d["revision"]) and d["state"] in DEPLOYMENT_STATES
            and ((d["state"] == "idle") == (d["operation"] is None))
            and (d["operation"] is None or _check_operation(d["operation"]))
            and (d["operation"] is None or d["operation"]["kind"] == {"updating": "update",
                                                                      "rollback_pending": "rollback"}[d["state"]])
            and (d["current"] is None or _pair_ok(d["current"])) and (d["previous"] is None or _pair_ok(d["previous"]))
            and isinstance(d["updated_utc"], str) and TS_RE.fullmatch(d["updated_utc"]) is not None)


def load_deployment(pf, ctx) -> Optional[dict]:
    """The account's deployment record; None before its first update."""
    if not os.path.lexists(registry_dir(pf, ctx)):
        return None
    d = _private_subdir(pf, ctx, DEPLOYMENTS_DIR, create=False)
    if d is None:
        return None
    path = os.path.join(d, ctx.cfg.account + ".json")
    try:
        data = _read_file(pf, ctx, path)
    except FileNotFoundError:
        return None
    try:
        doc = strict_json(data)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise RegistryError("the deployment record is damaged; it is never repaired automatically") from None
    if not check_deployment(doc, ctx.cfg.account):
        raise RegistryError("the deployment record is invalid; it is never repaired automatically")
    return doc


def save_deployment(pf, ctx, doc: dict, expected_revision: Optional[int]) -> dict:
    """Under the registry lock; expected_revision None: the record must not exist yet."""
    doc = dict(doc, revision=0 if expected_revision is None else expected_revision + 1, updated_utc=now_utc())
    if not check_deployment(doc, ctx.cfg.account):
        raise RegistryError("the deployment record would be invalid; nothing was changed")
    current = load_deployment(pf, ctx)
    if (current is None) != (expected_revision is None) or (current is not None
                                                            and current["revision"] != expected_revision):
        raise RegistryError("the deployment record was changed concurrently; nothing was changed")
    d = _private_subdir(pf, ctx, DEPLOYMENTS_DIR, create=True)
    data = json.dumps(doc, indent=1, sort_keys=True).encode("utf-8") + b"\n"
    dfd = _open_dir(d)
    try:
        if expected_revision is None:
            _write_new(dfd, ctx.cfg.account + ".json", data)
        else:
            _replace(dfd, ctx.cfg.account + ".json", data)
    finally:
        os.close(dfd)
    return doc


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(helper_main(sys.argv[1:]))
