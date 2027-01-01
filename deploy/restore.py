"""Restore of an encrypted backup into new staging volumes and explicit
activation into quarantine (stage 07.7c; Python standard library only).

  deploy/compose.sh <account> restore --plan <backup-directory>
  deploy/compose.sh <account> restore --stage <backup-directory> --identity <age-identity-file>
  deploy/compose.sh <account> restore --activate <restore-id> [--compare-identity]
  deploy/compose.sh <account> restore --status <restore-id>

Loaded by preflight.py, which passes itself as `pf`. <account> is the target
account; its account file supplies the trusted signers
(BACKUP_ALLOWED_SIGNERS_FILE), the limits and the images. Flow (README,
Restore):
 --plan      read-only: outer structure, owner, modes, sizes and the SSH
             signature against the independently configured allowed signers;
             no private key, no volume, registry entry, marker or container.
 --stage     the ciphertext is copied once into an unnamed private file
             (O_TMPFILE), the signature is verified over exactly that copy and
             age decrypts exactly that copy. The plaintext only passes through
             pipes: age -> StreamValidator (this process) -> restore worker in a
             verified, isolated container -> three new staging volumes
             wa-<account>-rs-<id>-{session,messages,downloads}. The registry
             records the restore before anything is created; it becomes
             staged_validated only after every check. Nothing is deleted.
 --activate  separate, explicit: target configuration in quarantine, empty
             canonical volumes, no live or colliding instance (lineage), offline;
             the staging set is copied into the canonical volumes by the worker
             (O_EXCL, hashes, integrity, schema), the session marker is
             written, the new instance is "quarantined": start-bridge, pair and
             run-mcp refuse it. Nothing is connected or started.
Output names paths, ids and fixed reasons, never keys, tokens, identities,
chat ids or exception texts.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
WORKER_FILE = HERE / "restore_worker.py"
WORK_DIR = "restore-work"
CONTAINER_WORK = "/opt/wa-restore"
WORKER_PATH = f"{CONTAINER_WORK}/restore_worker.py"
WORKER_READER_PATH = f"{CONTAINER_WORK}/backup_reader.py"
STAGING_DIRS = {"session": "/data/staging/session", "messages": "/data/staging/messages",
                "downloads": "/data/staging/downloads"}
TARGET_DIRS = {"session": "/data/target/session", "messages": "/data/target/messages",
               "downloads": "/data/target/downloads"}
COMPARE_DIRS = ("/data/compare/a", "/data/compare/b")
NAME_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})")
IDENTITY_LINE_RE = re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{58}")
AGE_MAGIC = b"age-encryption.org/v1\n"
MAX_OUTPUT = 64 * 1024
QUARANTINE = {"SEND_MODE": "none", "SEND_ALLOWLIST": "", "CHAT_SYNC_MODE": "none", "CHAT_ALLOWLIST": "",
              "ALLOW_MONITOR_WRITE": "false", "MCP_TOOL_GROUPS": ""}
O_TMPFILE = getattr(os, "O_TMPFILE", 0)


class RestoreError(Exception):
    def __init__(self, message: str, code: int = 1):
        super().__init__(message)
        self.code = code


class Interrupted(RestoreError):
    pass


def _modules(pf):
    backup = pf._load_module("backup")
    return backup, backup.br, pf._load_module("registry")


# --------------------------------------------------------------------------
# Trusted inputs: allowed signers, restore identity, the backup directory
# --------------------------------------------------------------------------

def _outside(pf, ctx, path: str, what: str, forbidden: List[str]) -> None:
    try:
        pf.check_path_syntax(what, path)
        pf._check_no_symlink_ancestors(ctx.host, path, what)
    except pf.DeployError as exc:
        raise RestoreError(str(exc), 2) from None
    for d in forbidden:
        if pf._within(path, d):
            raise RestoreError(f"{what} must not lie inside a backup directory, the repository or an upload "
                               "directory (keys and trusted signers stay independent of the backups)", 2)


def _forbidden_dirs(pf, ctx, backup_path: Optional[str]) -> List[str]:
    dirs = [str(pf.REPO)]
    others = pf.load_other_accounts(ctx.host, ctx.paths, ctx.cfg.account)
    for cfg in (ctx.cfg, *others):
        dirs.append(cfg["UPLOAD_DIR"])
        if cfg["BACKUP_DIR"]:
            dirs.append(cfg["BACKUP_DIR"])
    if backup_path:
        dirs.append(os.path.dirname(os.path.dirname(backup_path)))  # the BACKUP_DIR it came from
    return dirs


def load_signers(pf, ctx, backup_path: Optional[str]) -> Tuple[int, List[str]]:
    backup, _, _ = _modules(pf)
    path = ctx.cfg["BACKUP_ALLOWED_SIGNERS_FILE"]
    if not path:
        raise RestoreError("restore needs BACKUP_ALLOWED_SIGNERS_FILE in the target account file (the trusted "
                           "signers, independent of the backups)", 2)
    _outside(pf, ctx, path, "BACKUP_ALLOWED_SIGNERS_FILE", _forbidden_dirs(pf, ctx, backup_path))
    try:
        backup._parent_dir_ok(ctx.host, path, "BACKUP_ALLOWED_SIGNERS_FILE")
        fd, data = backup.open_checked(ctx.host, path, "BACKUP_ALLOWED_SIGNERS_FILE", backup.MAX_PUBLIC_FILE_BYTES,
                                       private=False)
        try:
            return fd, backup.parse_allowed_signers(data)
        except BaseException:
            os.close(fd)
            raise
    except backup.BackupError as exc:
        raise RestoreError(str(exc), exc.code) from None


def open_identity(pf, ctx, path: str, backup_path: str) -> int:
    """The private age identity: a file of the current user, 0600/0400, one
    link, no symlink; only X25519 identities (no plugins). Its descriptor is
    handed to age; the key never leaves this host process and age."""
    backup, _, _ = _modules(pf)
    _outside(pf, ctx, path, "the restore identity", _forbidden_dirs(pf, ctx, backup_path))
    try:
        backup._parent_dir_ok(ctx.host, path, "the restore identity")
        fd, data = backup.open_checked(ctx.host, path, "the restore identity", backup.MAX_KEY_FILE_BYTES,
                                       private=True)
    except backup.BackupError as exc:
        raise RestoreError(str(exc), exc.code) from None
    try:
        text = data.decode("ascii")
        keys = [line.strip() for line in text.split("\n") if line.strip() and not line.strip().startswith("#")]
    except UnicodeDecodeError:
        keys = []
    del data
    if not 1 <= len(keys) <= 16 or not all(IDENTITY_LINE_RE.fullmatch(k) for k in keys):
        os.close(fd)
        raise RestoreError("the restore identity must contain only age X25519 identities (AGE-SECRET-KEY-1...)", 2)
    del keys, text
    return fd


@dataclass
class BackupFiles:
    path: str
    account_hint: str
    backup_uuid: str
    dir_fd: int
    enc_fd: int
    sig_fd: int
    enc_size: int

    def close(self) -> None:
        for fd in (self.enc_fd, self.sig_fd, self.dir_fd):
            if fd >= 0:
                os.close(fd)


def max_ciphertext(limits: Dict[str, int]) -> int:
    """age adds 16 bytes per 64 KiB chunk and a header (bounded here)."""
    return limits["tar"] + (limits["tar"] // 65536 + 1) * 16 + 64 * 1024


def open_backup(pf, ctx, path: str, limit: int) -> BackupFiles:
    """The published backup directory as written by backup.py: private, exactly
    the encrypted file and its signature; the name is checked for its form only
    (it is no trusted account identity)."""
    backup, _, _ = _modules(pf)
    host = ctx.host
    try:
        pf.check_path_syntax("backup directory", path)
        pf._check_no_symlink_ancestors(host, path, "backup directory")
    except pf.DeployError as exc:
        raise RestoreError(str(exc), 2) from None
    name, hint = os.path.basename(path), os.path.basename(os.path.dirname(path))
    if name.startswith(backup.STAGING_PREFIX):
        raise RestoreError("a .staging directory is never a published backup (incomplete; never restored)", 4)
    m = NAME_RE.fullmatch(name)
    if not m or not pf.ACCOUNT_RE.fullmatch(hint):
        raise RestoreError("the backup directory must be <BACKUP_DIR>/<account>/<UTC>-<uuid> as published by "
                           "backup", 2)
    try:
        dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise RestoreError("the backup directory cannot be opened (missing, symlink or permission)", 2) from None
    files = BackupFiles(path, hint, m.group(1), dir_fd, -1, -1, 0)
    try:
        st = os.fstat(dir_fd)
        if st.st_uid != host.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise RestoreError("the backup directory must be a private directory of the current user (0700)", 4)
        if sorted(os.listdir(dir_fd)) != sorted([backup.ENC_NAME, backup.SIG_NAME]):
            raise RestoreError(f"the backup directory must contain exactly {backup.ENC_NAME} and {backup.SIG_NAME} "
                               "(incomplete or unexpected entries)", 4)
        for attr, fname in (("enc_fd", backup.ENC_NAME), ("sig_fd", backup.SIG_NAME)):
            try:
                fd = backup._open_in(dir_fd, fname)
            except OSError:
                raise RestoreError(f"{fname} is not a regular file with exactly one link", 4) from None
            setattr(files, attr, fd)
            fst = os.fstat(fd)
            if fst.st_uid != host.getuid() or stat.S_IMODE(fst.st_mode) & 0o077:
                raise RestoreError(f"{fname} must be a private file of the current user", 4)
        size = os.fstat(files.enc_fd).st_size
        if not len(AGE_MAGIC) < size <= limit:
            raise RestoreError("the encrypted file is empty or larger than the restore limit (BACKUP_MAX_TAR_MIB)", 4)
        if os.pread(files.enc_fd, len(AGE_MAGIC), 0) != AGE_MAGIC:
            raise RestoreError("the encrypted file is not an age file", 4)
        files.enc_size = size
        sig_size = os.fstat(files.sig_fd).st_size
        sig = os.pread(files.sig_fd, backup.MAX_SIG_BYTES + 1, 0)
        if not 0 < sig_size <= backup.MAX_SIG_BYTES or len(sig) != sig_size \
                or not sig.startswith(b"-----BEGIN SSH SIGNATURE-----\n") \
                or not sig.rstrip(b"\n").endswith(b"-----END SSH SIGNATURE-----"):
            raise RestoreError("the signature file does not have the SSH signature format", 4)
        return files
    except BaseException:
        files.close()
        raise


def verify_signature(pf, ctx, signers_fd: int, data_fd: int, sig_fd: int) -> bool:
    backup, _, _ = _modules(pf)
    return backup.verify(pf, ctx.host, signers_fd, data_fd, sig_fd)


def work_dir(pf, ctx) -> int:
    """<config dir>/restore-work: private, local filesystem; only unnamed files."""
    backup, _, _ = _modules(pf)
    path = os.path.join(str(ctx.paths.config_dir), WORK_DIR)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    try:
        pf._check_private_dir(ctx.host, path, "the restore work directory")
    except pf.DeployError as exc:
        raise RestoreError(str(exc), 2) from None
    if backup.parse_mountinfo_fs(ctx.host.mountinfo(), path) not in backup.LOCAL_FILESYSTEMS:
        raise RestoreError("the restore work directory must be on a local filesystem", 2)
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def encrypted_copy(src_fd: int, size: int, wfd: int) -> Tuple[int, str]:
    """An unnamed private copy (O_TMPFILE) of the ciphertext: the signature is
    verified over these bytes and age decrypts these bytes, so a file replaced
    or changed after the check is never decrypted. Ciphertext only."""
    if not O_TMPFILE:
        raise RestoreError("O_TMPFILE is not available; no fallback", 1)
    try:
        fd = os.open(".", O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=wfd)
    except OSError:
        raise RestoreError("an unnamed private copy cannot be created in the restore work directory (O_TMPFILE); "
                           "no fallback", 1) from None
    try:
        h, offset = hashlib.sha256(), 0
        while True:
            data = os.pread(src_fd, 1 << 20, offset)
            if not data:
                break
            offset += len(data)
            if offset > size:
                raise RestoreError("the encrypted file grew while it was copied", 4)
            h.update(data)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
        if offset != size:
            raise RestoreError("the encrypted file changed while it was copied", 4)
        return fd, h.hexdigest()
    except OSError:
        os.close(fd)
        raise RestoreError("the encrypted copy could not be written (disk full?)", 1) from None
    except BaseException:
        os.close(fd)
        raise


# --------------------------------------------------------------------------
# Manifest (strict; never trusted beyond what is checked against the bytes)
# --------------------------------------------------------------------------

_MANIFEST_KEYS_1 = {"format", "format_version", "backup_uuid", "account", "created_utc", "created_europe_zurich",
                    "deployment", "images", "session", "messages", "components", "members", "limits", "status",
                    "session_freshness", "session_freshness_note"}
_COMPONENT_KEYS = {"session", "messages", "config", "downloads", "uploads", "bridge_token", "session_lock",
                   "journals", "temporary_downloads", "keys_logs_audit"}


def check_manifest(pf, data: bytes, members: List[dict]) -> dict:
    """The decrypted MANIFEST.json: strict JSON, known format versions and
    exactly the known keys; it must describe exactly the archived members.
    Returns the parts the restore uses."""
    _, br, registry = _modules(pf)
    bad = lambda what: RestoreError(f"MANIFEST.json is invalid: {what}", 4)  # noqa: E731
    try:
        m = registry.strict_json(data, max_depth=6)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise bad("not strict JSON (duplicate keys, non-finite numbers or too deep)") from None
    if not isinstance(m, dict) or m.get("format") != br.FORMAT or m.get("format_version") not in br.READABLE_FORMAT_VERSIONS:
        raise bad("unknown format or version")
    version = m["format_version"]
    expected = _MANIFEST_KEYS_1 | ({"session_registry"} if version >= 2 else set())
    if set(m) != expected:
        raise bad("unexpected or missing keys")
    if not (isinstance(m["backup_uuid"], str) and br.UUID_RE.fullmatch(m["backup_uuid"])
            and isinstance(m["account"], str) and br.ACCOUNT_RE.fullmatch(m["account"])
            and isinstance(m["created_utc"], str) and br.UTC_RE.fullmatch(m["created_utc"])
            and isinstance(m["created_europe_zurich"], str) and br.LOCAL_RE.fullmatch(m["created_europe_zurich"])):
        raise bad("identification fields")
    if m["session_freshness"] != br.SESSION_FRESHNESS or not isinstance(m["session_freshness_note"], str):
        raise bad("session freshness must be UNVERIFIED")
    d = m["deployment"]
    if not (isinstance(d, dict) and set(d) == {"revision", "dirty", "min_revision", "policy_version", "reader_sha256"}
            and d["policy_version"] == pf.POLICY_VERSION and br._valid_info(d)):
        raise bad("deployment information (or another policy version)")
    imgs = m["images"]
    if not (isinstance(imgs, dict) and set(imgs) == {"bridge", "mcp"} and br._valid_info(imgs)
            and all(isinstance(v, dict) and set(v) == {"id", "labels"} for v in imgs.values())):
        raise bad("image information")
    s, msg = m["session"], m["messages"]
    if not (isinstance(s, dict) and set(s) == {"integrity", "whatsmeow_version", "whatsmeow_compat", "device_count"}
            and s["integrity"] == "ok" and type(s["whatsmeow_version"]) is int and type(s["whatsmeow_compat"]) is int
            and s["device_count"] == 1):
        raise bad("session description")
    if not (isinstance(msg, dict) and set(msg) == {"integrity", "schema_sha256", "schema_version", "user_version"}
            and msg["integrity"] == "ok" and isinstance(msg["schema_sha256"], str)
            and br.SHA256_RE.fullmatch(msg["schema_sha256"]) and msg["schema_version"] == "UNVERSIONED"
            and type(msg["user_version"]) is int):
        raise bad("messages description")
    c = m["components"]
    if not (isinstance(c, dict) and set(c) == _COMPONENT_KEYS and all(isinstance(v, str) for v in c.values())):
        raise bad("components")
    lim = m["limits"]
    if not (isinstance(lim, dict) and set(lim) == set(br.LIMIT_KEYS)
            and all(type(v) is int and 0 < v < 2 ** 40 for v in lim.values())):
        raise bad("limits")
    st = m["status"]
    if not (isinstance(st, dict) and set(st) == {"offline", "session_lock", "journals", "integrity",
                                                 "unchanged_while_read", "complete"}
            and st["complete"] is True and st["unchanged_while_read"] is True and st["journals"] == "none present"
            and st["integrity"] == {"session": "ok", "messages": "ok"}):
        raise bad("status (complete, offline, journals, integrity)")
    listed = m["members"]
    if not isinstance(listed, list) or len(listed) > br.MAX_DOWNLOAD_FILES + 3:
        raise bad("member list")
    for item in listed:
        if not (isinstance(item, dict) and set(item) == {"path", "type", "size", "sha256", "mode", "mtime_ns"}
                and item["type"] == "file" and item["mode"] == "0600" and type(item["size"]) is int
                and type(item["mtime_ns"]) is int and isinstance(item["sha256"], str)
                and br.SHA256_RE.fullmatch(item["sha256"])):
            raise bad("member entry")
    archived = [(x["path"], x["size"], x["sha256"]) for x in members if x["path"] != br.MANIFEST_MEMBER]
    if [(x["path"], x["size"], x["sha256"]) for x in listed] != archived:
        raise bad("it does not describe exactly the archived bytes")
    downloads = any(x["path"].startswith(br.DOWNLOAD_PREFIX) for x in members)
    if downloads and c["downloads"] != "included":
        raise bad("downloads are archived but not listed as included")
    if version >= 2:
        if not br.valid_session_registry(m["session_registry"]):
            raise bad("session registry binding")
        origin = m["session_registry"]
    else:
        origin = {"status": "UNREGISTERED", "instance_id": None, "generation": None, "generation_status": "NONE"}
    return {"format_version": version, "backup_uuid": m["backup_uuid"], "account": m["account"],
            "session": s, "origin": origin}


def check_archived_config(pf, data: bytes, account: str) -> None:
    """The archived account file is reference only (nothing is adopted); it
    must still be a strictly valid account file of the source account
    (known keys, allowed characters) without token or key material in its
    bytes (heuristic, comments included; secrets disguised as free text are
    not detectable)."""
    _, br, _ = _modules(pf)
    try:
        text = data.decode("ascii")
        pf.parse_config_text(text, account)
    except (UnicodeDecodeError, pf.DeployError):
        raise RestoreError("the archived account file is not a valid account file of the source account", 4) from None
    if br.config_secret_problem(text):
        raise RestoreError("the archived account file looks like it contains a token or key", 4)


class _ConfigCapture:
    """Host-side StreamValidator sink: keeps only the archived account file (16 KiB max)."""

    def __init__(self, br):
        self.br = br
        self.name = ""
        self.config = bytearray()

    def begin(self, name, size):
        self.name = name

    def data(self, part):
        if self.name == self.br.CONFIG_MEMBER:
            self.config += part

    def end(self, member):
        self.name = ""


# --------------------------------------------------------------------------
# Volumes and the worker container
# --------------------------------------------------------------------------

def staging_name(cfg, rid: str, kind: str) -> str:
    return f"wa-{cfg.account}-rs-{rid[:12]}-{kind}"


def staging_labels(pf, cfg, rid: str, kind: str) -> Dict[str, str]:
    # never the account label: staging volumes are no volumes of the account
    return {f"{pf.LABEL}.restore-of": cfg.account, f"{pf.LABEL}.restore-id": rid, f"{pf.LABEL}.volume": kind,
            f"{pf.LABEL}.managed-by": "restore"}


def volume_names(pf, ctx) -> List[str]:
    rc, out = ctx.host.run([pf.runtime_cli(ctx.host, ctx.cfg), "volume", "ls", "--format", "{{.Name}}"], ctx.cfg)
    if rc != 0:
        raise RestoreError("volume inventory failed", 1)
    names = [n for n in out.split("\n") if n]
    if any(not pf._NAME_RE.fullmatch(n) for n in names):
        raise RestoreError("volume inventory returned an unexpected name", 1)
    return sorted(names)


def create_staging_volume(pf, ctx, rid: str, kind: str) -> dict:
    """A new volume that did not exist before; never adopted, never removed."""
    _, _, registry = _modules(pf)
    host, cfg = ctx.host, ctx.cfg
    name = staging_name(cfg, rid, kind)
    if name in volume_names(pf, ctx):
        raise RestoreError(f"volume {name} exists already; it is never adopted", 4)
    argv = [pf.runtime_cli(host, cfg), "volume", "create"]
    for key, value in sorted(staging_labels(pf, cfg, rid, kind).items()):
        argv += ["--label", f"{key}={value}"]
    rc, _ = host.run(argv + [name], cfg)
    if rc != 0:
        raise RestoreError(f"volume {name} could not be created", 1)
    try:
        vid = registry.volume_identity(pf, ctx, name, staging_labels(pf, cfg, rid, kind))
        st = host.lstat(vid["mountpoint"])
        if st.st_uid != host.getuid() or host.listdir(vid["mountpoint"]):
            raise RestoreError(f"new volume {name} is not an empty directory of container root", 4)
        pf.set_owner_in_namespace(host, cfg, vid["mountpoint"], "dir", 0o700)
    except (registry.RegistryError, pf.DeployError) as exc:
        raise RestoreError(f"new volume {name}: {exc}", 4) from None
    return vid


def worker_create_argv(pf, cli: str, cfg, image_id: str, role: str, mounts: List[Tuple[str, str, bool]],
                       command: List[str]) -> List[str]:
    backup, _, _ = _modules(pf)
    for path in (WORKER_FILE, backup.READER_FILE):
        if not pf._PATH_RE.fullmatch(str(path)):
            raise RestoreError("the repository path contains characters that cannot be mounted safely", 2)
    argv = [cli, "create", "--rm", "--interactive", "--network", "none", "--log-driver", "none",
            "--user", f"{pf.CONTAINER_UID}:{pf.CONTAINER_GID}", "--read-only", "--read-only-tmpfs=false",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", str(backup.READER_PIDS),
            "--memory", backup.READER_MEMORY, "--memory-swap", backup.READER_MEMORY, "--no-hosts",
            "--label", f"{pf.LABEL}.restore-of={cfg.account}", "--label", f"{pf.LABEL}.role={role}",
            "--entrypoint", backup.READER_PYTHON,
            "--mount", f"type=bind,src={WORKER_FILE},dst={WORKER_PATH},ro=true",
            "--mount", f"type=bind,src={backup.READER_FILE},dst={WORKER_READER_PATH},ro=true"]
    for name, dst, writable in mounts:
        argv += ["--mount", f"type=volume,src={name},dst={dst}" + ("" if writable else ",ro=true")]
    return argv + [image_id, "-I", "-B", WORKER_PATH, *command]


def expected_mounts(pf, mounts: List[Tuple[str, str, bool]]) -> set:
    backup, _, _ = _modules(pf)
    return {("bind", str(WORKER_FILE), WORKER_PATH, False), ("bind", str(backup.READER_FILE), WORKER_READER_PATH, False),
            *(("volume", name, dst, writable) for name, dst, writable in mounts)}


def _identities(pf, ctx, names: List[str]) -> Dict[str, dict]:
    _, _, registry = _modules(pf)
    try:
        return {n: registry.volume_identity(pf, ctx, n) for n in names}
    except registry.RegistryError as exc:
        raise RestoreError(str(exc), 4) from None


def _holders(pf, ctx, names: List[str], exclude: str = "") -> List[str]:
    found = []
    for name in names:
        for c in pf.list_containers(ctx.host, ctx.cfg, f"volume={name}"):
            if c.id != exclude and pf.holds_session(ctx.host, ctx.cfg, c):
                found.append(name)
    return found


def create_worker(pf, ctx, image_id: str, image_env, role: str, mounts: List[Tuple[str, str, bool]],
                  command: List[str], expected_ids: Dict[str, dict]) -> str:
    """Create the worker container and verify it before it may start: its
    configuration, that every mounted volume is exactly the expected one
    (podman create makes a missing volume itself), that no volume appeared,
    and that no other container holds a mounted volume. On any difference
    it is removed unstarted."""
    backup, _, _ = _modules(pf)
    host, cfg = ctx.host, ctx.cfg
    cli = pf.runtime_cli(host, cfg)
    names = [m[0] for m in mounts]
    before = volume_names(pf, ctx)
    if _identities(pf, ctx, names) != {n: expected_ids[n] for n in names}:
        raise RestoreError("a volume differs from the one recorded; nothing was started", 4)
    if _holders(pf, ctx, names):
        raise RestoreError("a volume for the restore is in use by a container; nothing was started", 4)
    argv = worker_create_argv(pf, cli, cfg, image_id, role, mounts, command)
    rc, out = host.run(argv, cfg, timeout=120)
    cid = out.strip().splitlines()[-1] if rc == 0 and out.strip() else ""
    if not backup._CID_RE.fullmatch(cid):
        raise RestoreError("the restore worker container could not be created", 1)
    ok = False
    try:
        item = pf.inspect_container(host, cfg, cid)
        problems = backup.reader_config_problems(pf, item or {}, argv, image_id, image_env, expected_mounts(pf, mounts))
        try:
            if volume_names(pf, ctx) != before or _identities(pf, ctx, names) != {n: expected_ids[n] for n in names}:
                problems.append("volumes")
            if _holders(pf, ctx, names, exclude=cid):
                problems.append("volume in use")
        except (RestoreError, pf.DeployError):
            problems.append("volumes")
        if problems:
            for p in problems:
                pf.eprint(f"error: the restore worker container differs in: {p}")
            raise RestoreError("the restore worker container does not have the expected configuration; it was "
                               "never started", 4)
        ok = True
        return cid
    finally:
        if not ok:
            rc, _ = host.run([cli, "rm", cid], cfg, timeout=60)
            if rc != 0:
                pf.eprint(f"error: the unstarted worker container {cid[:12]} could not be removed; remove it with: "
                          f"podman rm {cid[:12]}")


def _kill(proc: Optional[subprocess.Popen]) -> None:
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass


def run_worker(pf, ctx, cid: str, preamble: bytes, source=None) -> Tuple[int, str, str]:
    """Start the verified worker attached; send the preamble and, with source
    (age process, validator, first chunk), the decrypted stream. Returns
    (exit status, stdout, error code)."""
    backup, br, _ = _modules(pf)
    host, cfg = ctx.host, ctx.cfg
    cli = pf.runtime_cli(host, cfg)
    try:
        worker = subprocess.Popen(host.restore_worker_argv(cli, cid), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=host.tool_env(cfg), close_fds=True,
                                  start_new_session=True)
    except OSError:
        raise RestoreError("the restore worker container could not be started", 1) from None
    age = source[0] if source else None
    try:
        try:
            worker.stdin.write(preamble)
            if source:
                age, validator, first = source
                chunk = first
                while chunk:
                    worker.stdin.write(chunk)
                    chunk = os.read(age.stdout.fileno(), backup.CHUNK)
                    if chunk:
                        try:
                            validator.feed(chunk)
                        except br.StreamError as exc:
                            raise RestoreError(f"the decrypted archive stream was refused: {exc}", 4) from None
                if age.wait() != 0:
                    raise RestoreError("age failed while decrypting", 1)
            worker.stdin.close()
        except BrokenPipeError:
            pass  # the worker stopped early; its exit status and code tell why
        out = worker.stdout.read(MAX_OUTPUT + 1)
        err = worker.stderr.read(4096)
        rc = worker.wait()
    except BaseException:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        try:
            host.run([cli, "kill", "--signal", "KILL", cid], cfg, timeout=30)
        except pf.DeployError:
            pass
        for proc in (age, worker):
            _kill(proc)
        for proc in (age, worker):
            if proc is not None:
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    pass
        raise
    codes = re.findall(r"^worker: ([a-z_]+)$", err.decode("ascii", "replace"), re.MULTILINE)
    return rc, out.decode("ascii", "replace") if len(out) <= MAX_OUTPUT else "", codes[-1] if codes else ""


def _worker_result(pf, rc: int, out: str, code: str) -> dict:
    worker = pf._load_module("restore_worker")
    if rc != 0 or code:
        status, text = worker.WORKER_ERRORS.get(code, (1, f"the restore worker failed (exit status {rc})"))
        raise RestoreError(text, 4 if status == 4 else 1)
    try:
        result = json.loads(out)
    except ValueError:
        raise RestoreError("the restore worker returned an unexpected answer", 1) from None
    keys = {"integrity", "session_schema", "session_problem", "whatsmeow_version", "whatsmeow_compat",
            "messages_schema", "messages_problem", "members", "bytes", "downloads", "content_sha256"}
    if not isinstance(result, dict) or set(result) != keys or result["integrity"] != "ok" \
            or result["session_schema"] not in ("supported", "unsupported") \
            or result["messages_schema"] not in ("supported", "unsupported") \
            or not isinstance(result["content_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", result["content_sha256"]):
        raise RestoreError("the restore worker returned an unexpected answer", 1)
    return result


def image_env(pf, ctx, image_id: str):
    backup, _, _ = _modules(pf)
    try:
        return backup.image_info(pf, ctx, image_id)[1].get("Env")
    except backup.BackupError as exc:
        raise RestoreError(str(exc), 4) from None


# --------------------------------------------------------------------------
# Signals and timer
# --------------------------------------------------------------------------

class _Guarded:
    """SIGTERM/SIGINT/SIGHUP and a total timeout raise Interrupted; restored afterwards."""

    def __init__(self, timeout: int):
        self.timeout = timeout
        self.previous = {}

    def __enter__(self):
        def interrupted(signum, frame):
            raise Interrupted("interrupted by a signal")

        def timed_out(signum, frame):
            raise Interrupted(f"the restore took longer than BACKUP_TIMEOUT_SECONDS ({self.timeout} s) and was stopped")
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            self.previous[sig] = signal.signal(sig, interrupted)
        self.previous[signal.SIGALRM] = signal.signal(signal.SIGALRM, timed_out)
        signal.setitimer(signal.ITIMER_REAL, self.timeout)
        return self

    def __exit__(self, *exc):
        signal.setitimer(signal.ITIMER_REAL, 0)
        for sig, handler in self.previous.items():
            signal.signal(sig, handler)


# --------------------------------------------------------------------------
# restore --plan
# --------------------------------------------------------------------------

def run_plan(pf, ctx, path: str) -> int:
    """Read-only: no private key, no volume, registry entry, marker, lock or container."""
    backup, br, registry = _modules(pf)
    host, cfg = ctx.host, ctx.cfg
    lines: List[Tuple[str, str]] = []
    worst = 0

    def note(status: str, text: str, code: int = 0) -> None:
        nonlocal worst
        lines.append((status, text))
        if code and (worst == 0 or code == 4):
            worst = code

    limits = backup._limits(cfg)
    files, signers_fd = None, -1
    try:
        if cfg.runtime != "podman":
            raise RestoreError("restore supports RUNTIME=podman only; Docker Engine is accepted in stage 07.8", 2)
        signers_fd, signers = load_signers(pf, ctx, path)
        note("ok", f"BACKUP_ALLOWED_SIGNERS_FILE of {cfg.account}: {len(signers)} trusted key(s), namespace "
                   f"{backup.NAMESPACE} (never taken from a backup)")
        files = open_backup(pf, ctx, path, max_ciphertext(limits))
        note("ok", f"backup directory: private, exactly {backup.ENC_NAME} ({files.enc_size} bytes, age format) and "
                   f"{backup.SIG_NAME}")
        note("ok", f"directory names (not trusted): account {files.account_hint}, backup id {files.backup_uuid}")
        if verify_signature(pf, ctx, signers_fd, files.enc_fd, files.sig_fd):
            note("ok", "SSH signature: valid for the trusted signers in namespace whatsapp-mcp-backup (proves "
                       "neither freshness nor a correct session)")
        else:
            note("PROBLEM", "SSH signature: does not verify against the trusted signers (wrong key, namespace or "
                            "content); this backup is never restored", 4)
    except RestoreError as exc:
        note("PROBLEM", str(exc), exc.code)
    finally:
        if files:
            files.close()
        if signers_fd >= 0:
            os.close(signers_fd)
    try:
        problems, ids = pf.check_images(host, cfg)
        for p in problems:
            note("PROBLEM", p, 4)
        if not problems:
            note("ok", f"images verified; worker image {ids['MCP_IMAGE']}")
        doc = registry.load(pf, ctx)
        live = registry.live_instance(doc, cfg.account)
        note("ok", f"session registry readable (revision {doc['revision']}); target account "
                   + (f"has a live instance ({live[1]['state']}): activation would be refused" if live else
                      "has no live instance"))
        vols = pf.list_volumes(host, cfg)
        missing = [k for k, v in vols.items() if v is None]
        note("ok" if not missing else "note", "canonical target volumes: " + ("present (activation needs them "
             "empty)" if not missing else f"missing: {', '.join(missing)} (init-account.sh before activation)"))
        note("ok", f"staging would create 3 new volumes wa-{cfg.account}-rs-<id>-{{session,messages,downloads}} "
                   "and one worker container (network none, log driver none)")
    except (registry.RegistryError, pf.DeployError) as exc:
        note("PROBLEM", str(exc), 4 if isinstance(exc, registry.RegistryError) else 1)
    for item in ("decryption (no private key is read)", "manifest account, format and members",
                 "database integrity and schema", "session identity", "session generation and freshness",
                 "restorability"):
        note("NOT CHECKED", f"{item}: only by --stage")
    print(f"restore plan for target account {cfg.account} (read-only: nothing was created, locked, decrypted or "
          "started)")
    for status, text in lines:
        print(f"  {status:<12} {text}")
    return worst


# --------------------------------------------------------------------------
# restore --stage
# --------------------------------------------------------------------------

def _set_reason(pf, ctx, rid: str, reason: str) -> None:
    """Best effort: record why a staging stays incomplete (never deletes)."""
    _, _, registry = _modules(pf)
    try:
        with registry.registry_lock(pf, ctx):
            doc = registry.load(pf, ctx, check_markers=False)
            r = doc["restores"].get(rid)
            if r is not None and r["state"] == "staged_incomplete":
                r["reason"], r["updated_utc"] = reason[:300], registry.now_utc()
                registry.save(pf, ctx, doc, doc["revision"])
    except (registry.RegistryError, pf.DeployError, OSError):
        pf.eprint("error: the reason could not be recorded in the session registry")


def run_stage(pf, ctx, path: str, identity: str) -> int:
    backup, br, registry = _modules(pf)
    host, cfg = ctx.host, ctx.cfg
    if cfg.runtime != "podman":
        raise RestoreError("restore supports RUNTIME=podman only; Docker Engine is accepted in stage 07.8", 2)
    limits = backup._limits(cfg)
    state = {"rid": None, "created": False}
    fds: List[int] = []
    files = None
    age = None
    try:
        with _Guarded(int(cfg["BACKUP_TIMEOUT_SECONDS"])):
            signers_fd, _ = load_signers(pf, ctx, path)
            fds.append(signers_fd)
            files = open_backup(pf, ctx, path, max_ciphertext(limits))
            id_fd = open_identity(pf, ctx, identity, path)
            fds.append(id_fd)
            wfd = work_dir(pf, ctx)
            fds.append(wfd)
            copy_fd, cipher_sha = encrypted_copy(files.enc_fd, files.enc_size, wfd)
            fds.append(copy_fd)
            # S10: verified before any decryption, over exactly the bytes age reads
            if not verify_signature(pf, ctx, signers_fd, copy_fd, files.sig_fd):
                raise RestoreError("the SSH signature does not verify against BACKUP_ALLOWED_SIGNERS_FILE; nothing "
                                   "was decrypted", 4)
            with pf.AccountLock(ctx, busy="another lifecycle operation of this account is running; nothing was "
                                          "restored"):
                problems, ids = pf.check_images(host, cfg)
                if problems:
                    for p in problems:
                        pf.eprint(f"error: {p}")
                    raise RestoreError("restore refused: the images are not verified", 4)
                env = image_env(pf, ctx, ids["MCP_IMAGE"])
                registry.load(pf, ctx)  # fail closed before anything is decrypted or created
                os.lseek(copy_fd, 0, os.SEEK_SET)
                try:
                    age = subprocess.Popen([backup.crypto_tool(pf, host, "age"), "--decrypt", "-i",
                                            f"/dev/fd/{id_fd}"], stdin=copy_fd, stdout=subprocess.PIPE,
                                           stderr=subprocess.DEVNULL, env=backup._tool_env(), pass_fds=(id_fd,),
                                           close_fds=True, start_new_session=True)
                except OSError:
                    raise RestoreError("age could not be started", 1) from None
                capture = _ConfigCapture(br)
                validator = br.StreamValidator(limits, True, capture)
                first = os.read(age.stdout.fileno(), backup.CHUNK)
                if not first:
                    age.wait()
                    raise RestoreError("age could not decrypt the backup (wrong identity or damaged file); nothing "
                                       "was created", 4)
                try:
                    validator.feed(first)
                except br.StreamError as exc:
                    raise RestoreError(f"the decrypted archive stream was refused: {exc}; nothing was created", 4) \
                        from None
                rid = registry.new_id()
                with registry.registry_lock(pf, ctx):
                    doc = registry.load(pf, ctx)
                    ts = registry.now_utc()
                    doc["restores"][rid] = {
                        "account": cfg.account, "source_account": None, "state": "staged_incomplete",
                        "backup": {"path": path, "ciphertext_sha256": cipher_sha, "size": files.enc_size,
                                   "backup_uuid": None},
                        "volumes": {}, "result": None, "freshness": None, "origin_instance_id": None,
                        "instance_id": None, "created_utc": ts, "updated_utc": ts, "reason": "staging started"}
                    registry.save(pf, ctx, doc, doc["revision"])
                state["rid"] = rid
                vids = {}
                for kind in pf.VOLUME_KINDS:
                    vid = create_staging_volume(pf, ctx, rid, kind)
                    state["created"] = True
                    vids[kind] = vid
                    with registry.registry_lock(pf, ctx):
                        doc = registry.load(pf, ctx)
                        doc["restores"][rid]["volumes"][kind] = vid
                        doc["restores"][rid]["updated_utc"] = registry.now_utc()
                        registry.save(pf, ctx, doc, doc["revision"])
                mounts = [(vids[k]["name"], STAGING_DIRS[k], True) for k in pf.VOLUME_KINDS]
                cid = create_worker(pf, ctx, ids["MCP_IMAGE"], env, "restore-writer", mounts,
                                    ["write", *(STAGING_DIRS[k] for k in pf.VOLUME_KINDS), str(pf.CONTAINER_UID),
                                     str(pf.CONTAINER_GID)], {v["name"]: v for v in vids.values()})
                preamble = (json.dumps({"limits": limits}, sort_keys=True) + "\n").encode("ascii")
                rc, out, code = run_worker(pf, ctx, cid, preamble, (age, validator, first))
                result = _worker_result(pf, rc, out, code)
                try:
                    validator.finish()
                except br.StreamError as exc:
                    raise RestoreError(f"the decrypted archive stream was refused: {exc}", 4) from None
                info = check_manifest(pf, bytes(validator.manifest_bytes), validator.members)
                worker = pf._load_module("restore_worker")
                if result["content_sha256"] != worker.content_digest(validator.members):
                    raise RestoreError("the restored files differ from the validated stream", 4)
                if info["backup_uuid"] != files.backup_uuid or info["account"] != files.account_hint:
                    raise RestoreError("the manifest does not match the backup directory name (account or id)", 4)
                if (result["whatsmeow_version"], result["whatsmeow_compat"]) != \
                        (info["session"]["whatsmeow_version"], info["session"]["whatsmeow_compat"]):
                    raise RestoreError("the restored session schema differs from the manifest", 4)
                check_archived_config(pf, bytes(capture.config), info["account"])
                if _identities(pf, ctx, [v["name"] for v in vids.values()]) != {v["name"]: v for v in vids.values()}:
                    raise RestoreError("a staging volume changed during the restore", 4)
                origin = info["origin"]
                with registry.registry_lock(pf, ctx):
                    doc = registry.load(pf, ctx)
                    r = doc["restores"][rid]
                    if r["state"] != "staged_incomplete" or r["volumes"] != vids:
                        raise RestoreError("the restore entry changed concurrently", 4)
                    freshness = "UNKNOWN"
                    known = doc["instances"].get(origin["instance_id"] or "")
                    if known is not None and origin["generation"] is not None \
                            and known["generation"] > origin["generation"]:
                        freshness = "OUTDATED"
                    r.update({"source_account": info["account"], "state": "staged_validated",
                              "backup": dict(r["backup"], backup_uuid=info["backup_uuid"]),
                              "result": {"members": result["members"], "bytes": result["bytes"],
                                         "downloads": result["downloads"],
                                         "content_sha256": result["content_sha256"],
                                         "session_schema": result["session_schema"],
                                         "messages_schema": result["messages_schema"], "integrity": "ok",
                                         "manifest_format_version": info["format_version"],
                                         "origin_status": origin["status"],
                                         "manifest_generation": origin["generation"]},
                              "freshness": freshness, "origin_instance_id": origin["instance_id"],
                              "updated_utc": registry.now_utc(), "reason": ""})
                    registry.save(pf, ctx, doc, doc["revision"])
    except BaseException as exc:
        if age is not None:
            _kill(age)
            try:
                age.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
        if state["rid"] is not None and isinstance(exc, (RestoreError, pf.DeployError, registry.RegistryError,
                                                         OSError)):
            reason = str(exc) if isinstance(exc, (RestoreError, pf.DeployError, registry.RegistryError)) \
                else "unexpected error"
            _set_reason(pf, ctx, state["rid"], reason)
            pf.eprint(f"error: {reason}")
            pf.eprint(f"error: restore {state['rid']} stays staged_incomplete: it is never activated, and its "
                      "volumes are never deleted automatically (see restore --status)")
            return 5 if state["created"] else (exc.code if isinstance(exc, RestoreError) else 1)
        raise
    finally:
        for fd in fds:
            os.close(fd)
        if files:
            files.close()
    print(rid)
    pf.eprint(f"ok: restore {rid} staged_validated into wa-{cfg.account}-rs-{rid[:12]}-{{session,messages,downloads}}")
    pf.eprint(f"ok: {result['members']} members, {result['downloads']} download(s), {result['bytes']} bytes; hashes, "
              "manifest, integrity checked; account file of the backup: reference only, nothing adopted")
    pf.eprint(f"ok: schema: session {result['session_schema']}, messages {result['messages_schema']}"
              + ("" if result["session_schema"] == result["messages_schema"] == "supported" else
                 f" ({result['session_problem'] or result['messages_problem']}; activation is refused)"))
    pf.eprint(f"ok: source account {info['account']}; origin {origin['status'].lower()}; freshness {freshness} "
              "(never current; S1 partial, S8)")
    return 0


# --------------------------------------------------------------------------
# restore --activate
# --------------------------------------------------------------------------

def quarantine_problems(cfg) -> List[str]:
    return [f"{key} must be {'empty' if not value else value} for a restored session (quarantine)"
            for key, value in QUARANTINE.items() if cfg[key] != value]


def identity_verdicts(pf, ctx, image_id: str, env, staged: dict, candidates: List[Tuple[str, dict]]) -> List[str]:
    """One isolated compare container per candidate session volume."""
    verdicts = []
    for account, vid in candidates:
        mounts = [(staged["name"], COMPARE_DIRS[0], False), (vid["name"], COMPARE_DIRS[1], False)]
        try:
            cid = create_worker(pf, ctx, image_id, env, "restore-compare", mounts,
                                ["compare", *COMPARE_DIRS, str(pf.CONTAINER_UID), str(pf.CONTAINER_GID)],
                                {staged["name"]: staged, vid["name"]: vid})
            rc, out, code = run_worker(pf, ctx, cid, b"")
            verdict = out.strip() if rc == 0 and not code and out.strip() in ("SAME", "DIFFERENT", "UNTESTED") \
                else "UNTESTED"
        except RestoreError:
            verdict = "UNTESTED"
        verdicts.append(verdict)
        pf.eprint(f"identity comparison with the session of account {account}: {verdict}")
    return verdicts


def run_activate(pf, ctx, rid: str, compare_identity: bool) -> int:
    backup, br, registry = _modules(pf)
    host, cfg = ctx.host, ctx.cfg
    if not registry.RESTORE_RE.fullmatch(rid):
        raise pf.UsageError("restore --activate needs a 32-hex restore id (see restore --status)")
    if cfg.runtime != "podman":
        raise RestoreError("restore supports RUNTIME=podman only", 2)
    doc = registry.load(pf, ctx)
    r = doc["restores"].get(rid)
    if r is None or r["account"] != cfg.account:
        raise RestoreError("no such restore for this account", 4)
    source = r["source_account"]
    others = {c.account: c for c in pf.load_other_accounts(host, ctx.paths, cfg.account)}
    lock_names = sorted({cfg.account, *([source] if source in others else [])})
    locks = []
    iid = None
    try:
        for name in lock_names:
            locks.append(pf.AccountLock(ctx, None if name == cfg.account else name,
                                        busy=f"another lifecycle operation of account {name} is running; nothing "
                                             "was activated"))
        with _Guarded(int(cfg["BACKUP_TIMEOUT_SECONDS"])):
            problems = quarantine_problems(cfg)
            mapping = pf.id_mapping(host, cfg)
            problem = pf.token_file_problem(host, cfg, mapping)
            if problem:
                problems.append(problem)
            problems += pf.token_uniqueness_problems(ctx, list(others.values()),
                                                     [n.name for n in pf.list_networks(host, cfg)])
            image_problems, ids = pf.check_images(host, cfg)
            problems += image_problems
            vols = pf.list_volumes(host, cfg)
            for kind, vol in vols.items():
                if vol is None:
                    problems.append(f"volume {cfg.volume_name(kind)} is missing (run init-account.sh first)")
                else:
                    p = pf.dir_owner_problem(host, vol.mountpoint, mapping, f"volume {vol.name}")
                    if p:
                        problems.append(p)
            problems += backup.offline_problems(pf, ctx)
            if source in others:
                problems += [p.replace("nothing was backed up", "nothing was activated")
                             for p in backup.offline_problems(pf, pf.Context(host, ctx.paths, others[source]))]
            if problems:
                for p in problems:
                    pf.eprint(f"error: {p}")
                raise RestoreError(f"activation refused: {len(problems)} problem(s); nothing was changed", 4)
            targets = registry.account_volumes(pf, ctx)
            entries = registry.read_markers(pf, ctx, [targets[k]["mountpoint"] for k in pf.VOLUME_KINDS])
            if any(e != ("absent", "empty") for e in entries):
                raise RestoreError("the canonical volumes of the target account are not empty; a restore never "
                                   "overwrites anything (old volumes are never removed automatically)", 4)
            staged = r["volumes"]
            if _identities(pf, ctx, [v["name"] for v in staged.values()]) != {v["name"]: v for v in staged.values()}:
                raise RestoreError("a staging volume differs from the one recorded; refused", 4)
            if _holders(pf, ctx, [v["name"] for v in staged.values()]):
                raise RestoreError("a staging volume is in use by a container; refused", 4)
            source_unregistered = False
            if source in others:
                sctx = pf.Context(host, ctx.paths, others[source])
                svol = pf.list_volumes(host, others[source]).get("session")
                if svol is not None:
                    [(marker, filled)] = registry.read_markers(pf, sctx, [svol.mountpoint])
                    source_unregistered = marker == "absent" and filled == "data"
            env = image_env(pf, ctx, ids["MCP_IMAGE"])
            if compare_identity:
                candidates = []
                for name, other in sorted(others.items()):
                    ovol = pf.list_volumes(host, other).get("session")
                    if ovol is None:
                        continue
                    octx = pf.Context(host, ctx.paths, other)
                    [(marker, filled)] = registry.read_markers(pf, octx, [ovol.mountpoint])
                    vid = registry.volume_identity(pf, octx, ovol.name)
                    retired = any(e["state"] == "retired" and e["volumes"]["session"] == vid
                                  for e in doc["instances"].values())
                    if filled == "data" and not retired:
                        candidates.append((name, vid))
                verdicts = identity_verdicts(pf, ctx, ids["MCP_IMAGE"], env, staged["session"], candidates)
                if any(v != "DIFFERENT" for v in verdicts):
                    raise RestoreError("the identity comparison found the same session or could not rule it out "
                                       "(UNTESTED never counts as DIFFERENT); nothing was activated", 4)
            with registry.registry_lock(pf, ctx):
                doc = registry.load(pf, ctx)
                r = doc["restores"].get(rid)
                if r is None or r["state"] != "staged_validated" or r["result"] is None:
                    raise RestoreError(f"the restore is {r['state'] if r else 'missing'}; only staged_validated "
                                       "restores can be activated", 4)
                res = r["result"]
                if res["session_schema"] != "supported" or res["messages_schema"] != "supported":
                    raise RestoreError("the restored databases have an unsupported schema (S5: never migrated); "
                                       "activation is refused", 4)
                if registry.live_instance(doc, cfg.account) is not None:
                    raise RestoreError("the target account already has a live session instance (retire it "
                                       "explicitly first)", 4)
                for e in doc["instances"].values():
                    if any((v["name"], v["dev"], v["ino"]) == (targets[k]["name"], targets[k]["dev"], targets[k]["ino"])
                           for k, v in e["volumes"].items()):
                        raise RestoreError("the target volumes were registered before; they are never reused", 4)
                conflicts = registry.lineage_conflicts(doc, source, r["origin_instance_id"])
                if conflicts:
                    raise RestoreError("a session instance that may hold the same session is not retired: "
                                       + ", ".join(i[:12] for i in conflicts)
                                       + " (retire it explicitly with 'session --retire'; never two connectable "
                                       "copies)", 4)
                if source_unregistered:
                    raise RestoreError(f"account {source} holds an unregistered session that may be the original; "
                                       "register and retire it explicitly first", 4)
                if res["origin_status"] != "REGISTERED" or r["origin_instance_id"] is None:
                    raise RestoreError("the backup was taken from an unregistered session (or in manifest format 1): "
                                       "its original cannot be traced, so it is never activated (a new pairing "
                                       "is preferred)", 4)
                current = registry.snapshot(pf, ctx)
                if current is None or current["bridge"] is not None:
                    raise RestoreError("the target account has a bridge container or an unclear container state", 4)
                iid, ts = registry.new_id(), registry.now_utc()
                doc["instances"][iid] = {
                    "account": cfg.account, "state": "activating", "volumes": targets, "generation": 0,
                    "observed": current, "pending": None,
                    "origin": {"kind": "restore", "restore_id": rid, "backup_uuid": r["backup"]["backup_uuid"],
                               "origin_instance_id": r["origin_instance_id"], "source_account": source},
                    "created_utc": ts, "updated_utc": ts, "reason": "activation started"}
                registry.save(pf, ctx, doc, doc["revision"])
            mounts = [(staged[k]["name"], STAGING_DIRS[k], False) for k in pf.VOLUME_KINDS] + \
                     [(targets[k]["name"], TARGET_DIRS[k], True) for k in pf.VOLUME_KINDS]
            expected = {v["name"]: v for v in (*staged.values(), *targets.values())}
            cid = create_worker(pf, ctx, ids["MCP_IMAGE"], env, "restore-activate", mounts,
                                ["copy", *(STAGING_DIRS[k] for k in pf.VOLUME_KINDS),
                                 *(TARGET_DIRS[k] for k in pf.VOLUME_KINDS), str(pf.CONTAINER_UID),
                                 str(pf.CONTAINER_GID)], expected)
            preamble = (json.dumps({"content_sha256": res["content_sha256"]}) + "\n").encode("ascii")
            rc, out, code = run_worker(pf, ctx, cid, preamble)
            result = _worker_result(pf, rc, out, code)
            if result["content_sha256"] != res["content_sha256"]:
                raise RestoreError("the activated files differ from the staged files", 4)
            try:
                registry.write_marker(pf, ctx, targets["session"], iid)
            except registry.RegistryError as exc:
                raise RestoreError(str(exc), 4) from None
            with registry.registry_lock(pf, ctx):
                doc = registry.load(pf, ctx)
                e, r = doc["instances"][iid], doc["restores"][rid]
                if e["state"] != "activating" or r["state"] != "staged_validated":
                    raise RestoreError("the registry changed concurrently during the activation", 4)
                ts = registry.now_utc()
                e.update({"state": "quarantined", "updated_utc": ts,
                          "reason": "restored session in quarantine: no connection, no sending, no MCP tools "
                                    "until a separate release (not implemented; re-pairing is the safe path)"})
                r.update({"state": "activated", "instance_id": iid, "updated_utc": ts})
                registry.save(pf, ctx, doc, doc["revision"])
    except BaseException as exc:
        if iid is not None and isinstance(exc, (RestoreError, pf.DeployError, registry.RegistryError, OSError)):
            pf.eprint(f"error: {exc if not isinstance(exc, OSError) else 'unexpected error'}")
            pf.eprint(f"error: instance {iid} stays 'activating' (blocked: never started); nothing is deleted or "
                      "rolled back automatically; retire it explicitly (session --retire) after checking")
            return 5
        raise
    finally:
        for lock in reversed(locks):
            lock.release()
    print(iid)
    pf.eprint(f"ok: restore {rid} activated into the canonical volumes of {cfg.account}: instance {iid} is "
              "QUARANTINED")
    pf.eprint("ok: nothing was started or connected; start-bridge, pair and run-mcp refuse quarantined instances; "
              "the staging volumes stay (never deleted automatically)")
    return 0


# --------------------------------------------------------------------------
# restore --status
# --------------------------------------------------------------------------

def run_status(pf, ctx, rid: str) -> int:
    _, _, registry = _modules(pf)
    if not registry.RESTORE_RE.fullmatch(rid):
        raise pf.UsageError("restore --status needs a 32-hex restore id")
    doc = registry.load(pf, ctx, check_markers=False)
    r = doc["restores"].get(rid)
    if r is None or r["account"] != ctx.cfg.account:
        raise RestoreError("no such restore for this account", 4)
    print(f"restore {rid}: {r['state']}")
    print(f"  backup: {r['backup']['path']} ({r['backup']['size']} bytes, encrypted sha256 "
          f"{r['backup']['ciphertext_sha256']})")
    print(f"  source account: {r['source_account'] or 'NOT CHECKED'}; freshness: {r['freshness'] or 'UNKNOWN'} "
          "(never current)")
    for kind in ("session", "messages", "downloads"):
        v = r["volumes"].get(kind)
        print(f"  staging volume {kind}: {v['name'] if v else 'not created'}")
    if r["result"]:
        res = r["result"]
        print(f"  result: {res['members']} members, {res['downloads']} download(s), {res['bytes']} bytes; integrity "
              f"{res['integrity']}; schema session {res['session_schema']}, messages {res['messages_schema']}; "
              f"manifest {res['manifest_format_version']}; origin {res['origin_status']}")
    if r["instance_id"]:
        e = doc["instances"].get(r["instance_id"])
        print(f"  activated as instance {r['instance_id']} ({e['state'] if e else 'missing'})")
    if r["reason"]:
        print(f"  reason: {r['reason']}")
    return 0


def run(pf, ctx, action: str, value: str, identity: Optional[str] = None, compare_identity: bool = False) -> int:
    _, _, registry = _modules(pf)
    try:
        if action == "--plan":
            return run_plan(pf, ctx, value)
        if action == "--stage":
            return run_stage(pf, ctx, value, identity or "")
        if action == "--activate":
            return run_activate(pf, ctx, value, compare_identity)
        if action == "--status":
            return run_status(pf, ctx, value)
    except RestoreError as exc:
        pf.eprint(f"error: {exc}")
        return exc.code
    except registry.RegistryError as exc:
        pf.eprint(f"error: {exc}")
        return 4
    raise pf.UsageError("restore: --plan DIR | --stage DIR --identity FILE | --activate ID | --status ID")
