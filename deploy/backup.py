"""Encrypted offline backup of one account (stage 07.7b; Python standard library only).

  deploy/compose.sh <account> backup [--plan] [--include-downloads]

Loaded by preflight.py, which passes itself as `pf`. Flow (README, Backup):
 1. The backup configuration is checked: BACKUP_DIR (private, local
    filesystem, no overlap), the age X25519 recipients, the allowed signers;
    the signing key only by its metadata with --plan.
 2. Under the account lock: volumes, images and the offline state (no
    container holds any of the account's volumes) are checked.
 3. A reader container is created from the verified MCP image (network none,
    log driver none, read-only root and volumes, UID/GID 10001, no
    capabilities, only deploy/backup_reader.py mounted besides the volumes).
    Its actual engine configuration is compared with the expected one; on any
    difference it is removed unstarted.
    The session registry binding (registry.backup_binding) is recorded: an
    unregistered account without a session marker, or its active or
    quarantined instance with a matching marker and the observed generation.
 4. The reader holds the session lock and streams the TAR through this
    process (backup_reader.StreamValidator) into age. The private staging
    directory is created only with the first byte of a valid stream.
 5. fsync, Ed25519 SSH signature (namespace whatsapp-mcp-backup), verification
    against the allowed signers, fsync, renameat2(RENAME_NOREPLACE) of the
    staging directory, fsync of the parent, final verification.
Nothing is ever deleted, overwritten or retried; leftovers are reported.
Plaintext never touches the disk. Output names paths, components and fixed
reasons, never keys, tokens, recipients, chat ids or exception texts.
"""

from __future__ import annotations

import base64
import ctypes
import errno
import hashlib
import json
import os
import re
import select
import signal
import stat
import struct
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo

HERE = Path(__file__).resolve().parent
READER_FILE = HERE / "backup_reader.py"

EXIT_OK, EXIT_FAILED, EXIT_INVALID, EXIT_UNCONFIRMED, EXIT_REFUSED, EXIT_STAGING = 0, 1, 2, 3, 4, 5
NAMESPACE = "whatsapp-mcp-backup"
SIGNER_IDENTITY = "whatsapp-mcp-backup"
ENC_NAME = "backup.tar.age"
SIG_NAME = "backup.tar.age.sig"
STAGING_PREFIX = ".staging-"
DEFAULT_BACKUP_DIR = (".local", "state", "whatsapp-mcp-backups")
LOCAL_FILESYSTEMS = frozenset({"ext4", "xfs", "btrfs"})
MAX_KEY_FILE_BYTES = 16 * 1024
MAX_PUBLIC_FILE_BYTES = 64 * 1024
MAX_RECIPIENTS = 16
MAX_SIG_BYTES = 4096
RENAME_NOREPLACE = 1
CHUNK = 1 << 20
MIB = 1 << 20
TOOL_TIMEOUT = 120
READER_PATH = "/opt/wa-backup/backup_reader.py"
READER_PYTHON = "/usr/local/bin/python3"
CONTAINER_DIRS = {"session": "/data/session", "messages": "/data/messages", "downloads": "/data/media/downloads"}
READER_PIDS = 32
READER_MEMORY = "512m"
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_RECIPIENT_RE = re.compile(r"age1[%s]{58}" % _BECH32)
_SIGNER_RE = re.compile(r'%s namespaces="%s" ssh-ed25519 ([A-Za-z0-9+/]+={0,2})(?: [ -~]{0,200})?'
                        % (re.escape(SIGNER_IDENTITY), re.escape(NAMESPACE)))
_CID_RE = re.compile(r"[0-9a-f]{64}")
IMAGE_LABELS = ("org.opencontainers.image.title", "org.opencontainers.image.revision",
                "org.opencontainers.image.version", "org.opencontainers.image.created",
                "ch.klf.whatsapp-mcp.build-kind", "ch.klf.whatsapp-mcp.context-sha256",
                "ch.klf.whatsapp-mcp.policy-version")


def _reader_module():
    import importlib.util
    loaded = sys.modules.get("backup_reader")
    if loaded is not None and Path(getattr(loaded, "__file__", "")).resolve() == READER_FILE:
        return loaded
    spec = importlib.util.spec_from_file_location("backup_reader", READER_FILE)
    module = importlib.util.module_from_spec(spec)
    sys.modules["backup_reader"] = module
    spec.loader.exec_module(module)
    return module


br = _reader_module()


class BackupError(Exception):
    """Fixed reason; exit code EXIT_*."""

    def __init__(self, message: str, code: int = EXIT_FAILED):
        super().__init__(message)
        self.code = code


class Interrupted(BackupError):
    pass


def eprint(*parts: object) -> None:
    print(*parts, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# Configuration and key files
# --------------------------------------------------------------------------

@dataclass
class Settings:
    backup_dir: str
    account_dir: str
    recipient_file: str
    signing_key: str
    allowed_signers: str
    limits: Dict[str, int]
    timeout: int
    backup_dir_exists: bool
    account_dir_exists: bool
    fs_type: str
    recipients: List[str] = field(default_factory=list)
    signers: List[str] = field(default_factory=list)


def _limits(cfg) -> Dict[str, int]:
    return {"session": int(cfg["BACKUP_MAX_SESSION_MIB"]) * MIB, "messages": int(cfg["BACKUP_MAX_MESSAGES_MIB"]) * MIB,
            "downloads": int(cfg["BACKUP_MAX_DOWNLOADS_MIB"]) * MIB,
            "media_file": int(cfg["BACKUP_MAX_MEDIA_FILE_MIB"]) * MIB, "tar": int(cfg["BACKUP_MAX_TAR_MIB"]) * MIB}


def parse_mountinfo_fs(text: str, path: str) -> str:
    """Filesystem type of the mount that contains path (longest mount point prefix)."""
    best, fs = "", ""
    for line in text.splitlines():
        parts = line.split(" ")
        try:
            sep = parts.index("-")
        except ValueError:
            continue
        if sep < 5 or len(parts) < sep + 2:
            continue
        mount = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), parts[4])
        if (path == mount or path.startswith(mount.rstrip("/") + "/")) and len(mount) >= len(best):
            best, fs = mount, parts[sep + 1]
    return fs


def _parent_dir_ok(host, path: str, what: str) -> None:
    parent = os.path.dirname(path)
    try:
        st = host.lstat(parent)
    except OSError:
        raise BackupError(f"{what}: the parent directory does not exist", EXIT_INVALID) from None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != host.getuid() or stat.S_IMODE(st.st_mode) & 0o022:
        raise BackupError(f"{what}: the parent directory must be owned by you and not writable by group or others",
                          EXIT_INVALID)


def open_checked(host, path: str, what: str, max_bytes: int, private: bool) -> Tuple[int, bytes]:
    """Open a key file without following links; regular, one link, owned by the
    current user, not writable by others (private: no group/other bits at all)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise BackupError(f"{what} does not exist", EXIT_INVALID) from None
    except OSError:
        raise BackupError(f"{what} cannot be opened (symlink or permission)", EXIT_INVALID) from None
    try:
        st = os.fstat(fd)
        bad = 0o077 if private else 0o022
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise BackupError(f"{what} must be a regular file with exactly one link", EXIT_INVALID)
        if st.st_uid != host.getuid():
            raise BackupError(f"{what} must be owned by the current user", EXIT_INVALID)
        if stat.S_IMODE(st.st_mode) & bad:
            raise BackupError(f"{what} must not be {'accessible' if private else 'writable'} by group or others",
                              EXIT_INVALID)
        if not 0 < st.st_size <= max_bytes:
            raise BackupError(f"{what} must contain 1 to {max_bytes} bytes", EXIT_INVALID)
        data = os.pread(fd, max_bytes + 1, 0)
        if len(data) != st.st_size:
            raise BackupError(f"{what} changed while it was read", EXIT_INVALID)
        return fd, data
    except BaseException:
        os.close(fd)
        raise


def key_file_metadata(host, path: str, what: str, private: bool) -> None:
    st = host.lstat(path) if os.path.lexists(path) else None
    if st is None:
        raise BackupError(f"{what} does not exist", EXIT_INVALID)
    bad = 0o077 if private else 0o022
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != host.getuid() \
            or stat.S_IMODE(st.st_mode) & bad:
        raise BackupError(f"{what} must be a regular file of the current user with one link and mode "
                          f"{'0600 or 0400' if private else '0644 or stricter'}", EXIT_INVALID)


def parse_recipients(data: bytes) -> List[str]:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise BackupError("BACKUP_RECIPIENT_FILE must be ASCII", EXIT_INVALID) from None
    if "AGE-SECRET-KEY-" in text.upper():
        raise BackupError("BACKUP_RECIPIENT_FILE contains a private age key; the restore key must never be stored "
                          "on the backup host", EXIT_REFUSED)
    recipients = []
    for number, line in enumerate(text.split("\n"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not _RECIPIENT_RE.fullmatch(line):
            raise BackupError(f"BACKUP_RECIPIENT_FILE line {number}: only age X25519 recipients (age1...) are "
                              "allowed (no plugins, SSH keys or passphrases)", EXIT_INVALID)
        if line in recipients:
            raise BackupError(f"BACKUP_RECIPIENT_FILE line {number}: duplicate recipient", EXIT_INVALID)
        recipients.append(line)
    if not 1 <= len(recipients) <= MAX_RECIPIENTS:
        raise BackupError(f"BACKUP_RECIPIENT_FILE must contain 1 to {MAX_RECIPIENTS} recipients", EXIT_INVALID)
    return recipients


def _ssh_string(blob: bytes, offset: int) -> Tuple[bytes, int]:
    if offset + 4 > len(blob):
        raise ValueError("short")
    (n,) = struct.unpack(">I", blob[offset:offset + 4])
    if offset + 4 + n > len(blob):
        raise ValueError("short")
    return blob[offset + 4:offset + 4 + n], offset + 4 + n


def _ed25519_public(blob: bytes) -> bool:
    try:
        kind, off = _ssh_string(blob, 0)
        key, off = _ssh_string(blob, off)
    except ValueError:
        return False
    return kind == b"ssh-ed25519" and len(key) == 32 and off == len(blob)


def parse_allowed_signers(data: bytes) -> List[str]:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise BackupError("BACKUP_ALLOWED_SIGNERS_FILE must be ASCII", EXIT_INVALID) from None
    keys = []
    for number, line in enumerate(text.split("\n"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _SIGNER_RE.fullmatch(line)
        try:
            blob = base64.b64decode(m.group(1), validate=True) if m else b""
        except ValueError:
            blob = b""
        if not _ed25519_public(blob):
            raise BackupError(f"BACKUP_ALLOWED_SIGNERS_FILE line {number}: expected '{SIGNER_IDENTITY} "
                              f"namespaces=\"{NAMESPACE}\" ssh-ed25519 <key>'", EXIT_INVALID)
        keys.append(base64.b64encode(blob).decode("ascii"))
    if not 1 <= len(keys) <= MAX_RECIPIENTS:
        raise BackupError(f"BACKUP_ALLOWED_SIGNERS_FILE must contain 1 to {MAX_RECIPIENTS} signer keys", EXIT_INVALID)
    return keys


def signing_public_key(data: bytes) -> str:
    """Public key (base64 blob) of an unencrypted OpenSSH Ed25519 private key;
    refuses encrypted keys (they would need a passphrase prompt) and other types."""
    problem = BackupError("BACKUP_SIGNING_KEY must be an unencrypted OpenSSH Ed25519 private key "
                          "(ssh-keygen -t ed25519 -N '')", EXIT_INVALID)
    try:
        lines = data.decode("ascii").strip().split("\n")
    except UnicodeDecodeError:
        raise problem from None
    if len(lines) < 3 or lines[0] != "-----BEGIN OPENSSH PRIVATE KEY-----" \
            or lines[-1] != "-----END OPENSSH PRIVATE KEY-----":
        raise problem
    try:
        blob = base64.b64decode("".join(lines[1:-1]), validate=True)
        magic = b"openssh-key-v1\0"
        if not blob.startswith(magic):
            raise ValueError("magic")
        cipher, off = _ssh_string(blob, len(magic))
        kdf, off = _ssh_string(blob, off)
        kdf_options, off = _ssh_string(blob, off)
        (count,) = struct.unpack(">I", blob[off:off + 4])
        public, off = _ssh_string(blob, off + 4)
    except (ValueError, struct.error):
        raise problem from None
    if (cipher, kdf, kdf_options, count) != (b"none", b"none", b"", 1) or not _ed25519_public(public):
        raise problem
    return base64.b64encode(public).decode("ascii")


def protected_dirs(pf, ctx, others) -> List[str]:
    """Directories the backup directory must not overlap and key files must not lie in."""
    home = str(ctx.paths.home)
    data_home = ctx.host.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")
    dirs = [str(ctx.paths.config_dir), str(pf.REPO), os.path.join(home, ".local", "share", "containers"),
            os.path.join(data_home, "containers"), os.path.join(home, ".ssh"), os.path.join(home, ".gnupg"),
            *pf._SYSTEM_TREES]
    for cfg in (ctx.cfg, *others):
        dirs += [cfg["UPLOAD_DIR"], os.path.dirname(cfg["TOKEN_FILE"])]
    return dirs


def load_settings(pf, ctx, others, read_public: bool = True) -> Settings:
    host, cfg = ctx.host, ctx.cfg
    if cfg.runtime != "podman":
        raise BackupError("backup supports RUNTIME=podman only; Docker Engine is accepted in stage 07.8",
                          EXIT_INVALID)
    for key in ("BACKUP_RECIPIENT_FILE", "BACKUP_SIGNING_KEY", "BACKUP_ALLOWED_SIGNERS_FILE"):
        if not cfg[key]:
            raise BackupError(f"backup is not configured: {key} is missing in the account file", EXIT_INVALID)
    home = str(ctx.paths.home)
    backup_dir = cfg["BACKUP_DIR"] or os.path.join(home, *DEFAULT_BACKUP_DIR)
    try:
        pf.check_path_syntax("BACKUP_DIR", backup_dir)
    except pf.DeployError as exc:
        raise BackupError(str(exc), EXIT_INVALID) from None
    protected = protected_dirs(pf, ctx, others)
    if backup_dir in (*pf._NOT_ITSELF, home) or any(pf._overlaps(backup_dir, d) for d in protected):
        raise BackupError("BACKUP_DIR must not be or overlap a system, home, configuration, repository, container "
                          "storage, upload, token or SSH directory", EXIT_INVALID)
    files = {"BACKUP_RECIPIENT_FILE": cfg["BACKUP_RECIPIENT_FILE"], "BACKUP_SIGNING_KEY": cfg["BACKUP_SIGNING_KEY"],
             "BACKUP_ALLOWED_SIGNERS_FILE": cfg["BACKUP_ALLOWED_SIGNERS_FILE"]}
    for key, path in files.items():
        if pf._within(path, backup_dir) or any(pf._within(path, d) for d in
                                               (str(pf.REPO), *(c["UPLOAD_DIR"] for c in (cfg, *others)))):
            raise BackupError(f"{key} must not lie inside BACKUP_DIR, the repository or an upload directory "
                              "(keep keys and trusted signers independent of the backups)", EXIT_INVALID)
        try:
            pf._check_no_symlink_ancestors(host, path, key)
        except pf.DeployError as exc:
            raise BackupError(str(exc), EXIT_INVALID) from None
        _parent_dir_ok(host, path, key)
    try:
        pf._check_no_symlink_ancestors(host, backup_dir, "BACKUP_DIR")
    except pf.DeployError as exc:
        raise BackupError(str(exc), EXIT_INVALID) from None
    exists = os.path.lexists(backup_dir)
    if exists:
        try:
            pf._check_private_dir(host, backup_dir, "BACKUP_DIR")
        except pf.DeployError as exc:
            raise BackupError(str(exc), EXIT_INVALID) from None
    else:
        _parent_dir_ok(host, backup_dir, "BACKUP_DIR")
    account_dir = os.path.join(backup_dir, cfg.account)
    account_exists = exists and os.path.lexists(account_dir)
    if account_exists:
        try:
            pf._check_private_dir(host, account_dir, "the account directory in BACKUP_DIR")
        except pf.DeployError as exc:
            raise BackupError(str(exc), EXIT_INVALID) from None
    fs_type = parse_mountinfo_fs(host.mountinfo(), backup_dir if exists else os.path.dirname(backup_dir))
    if fs_type not in LOCAL_FILESYSTEMS:
        raise BackupError(f"BACKUP_DIR must be on a local filesystem with atomic rename ({', '.join(sorted(LOCAL_FILESYSTEMS))}); "
                          "network and FUSE filesystems are refused", EXIT_INVALID)
    settings = Settings(backup_dir, account_dir, files["BACKUP_RECIPIENT_FILE"], files["BACKUP_SIGNING_KEY"],
                        files["BACKUP_ALLOWED_SIGNERS_FILE"], _limits(cfg), int(cfg["BACKUP_TIMEOUT_SECONDS"]),
                        exists, account_exists, fs_type)
    key_file_metadata(host, settings.signing_key, "BACKUP_SIGNING_KEY", private=True)
    if read_public:
        for path, what, parse, target in ((settings.recipient_file, "BACKUP_RECIPIENT_FILE", parse_recipients,
                                           settings.recipients),
                                          (settings.allowed_signers, "BACKUP_ALLOWED_SIGNERS_FILE",
                                           parse_allowed_signers, settings.signers)):
            fd, data = open_checked(host, path, what, MAX_PUBLIC_FILE_BYTES, private=False)
            os.close(fd)
            target.extend(parse(data))
    return settings


def config_bytes(pf, ctx) -> bytes:
    """The account file as stored (16 KiB max), parsed again: it must be the
    configuration this run uses and must not look like it contains a secret."""
    text = pf.read_private_file(ctx.host, ctx.paths.account_file(ctx.cfg.account), "account file",
                                pf.MAX_CONFIG_BYTES)
    if pf.parse_config_text(text, ctx.cfg.account).values != ctx.cfg.values:
        raise BackupError("the account file changed during the backup", EXIT_REFUSED)
    if br.config_secret_problem(text):
        raise BackupError("the account file looks like it contains a token or key (also checked in comments); "
                          "nothing was backed up", EXIT_REFUSED)
    return text.encode("ascii")


# --------------------------------------------------------------------------
# Offline state, volumes, images
# --------------------------------------------------------------------------

def offline_problems(pf, ctx, exclude: str = "") -> List[str]:
    """Every container of this engine that mounts one of the account's volumes
    and may hold it (running, created, restarting, or stopped but restartable);
    exclude: this run's own reader container, not started yet."""
    host, cfg = ctx.host, ctx.cfg
    problems = []
    try:
        pf.bridge_containers(host, cfg)
    except pf.DeployError as exc:
        problems.append(str(exc).replace("nothing was started", "nothing was backed up"))
    for kind in pf.VOLUME_KINDS:
        for c in pf.list_containers(host, cfg, f"volume={cfg.volume_name(kind)}"):
            if c.id != exclude and pf.holds_session(host, cfg, c):
                role = c.service or c.labels.get(f"{pf.LABEL}.role") or "unknown"
                role = role if re.fullmatch(r"[a-z0-9-]{1,32}", role) else "unknown"
                problems.append(f"volume {cfg.volume_name(kind)} is in use by a container ({role}); stop it first "
                                "(the backup never stops anything)")
    return problems


def volume_problems(pf, ctx, mapping, include_downloads: bool) -> Tuple[List[str], Dict[str, object]]:
    vols = pf.list_volumes(ctx.host, ctx.cfg)
    problems = []
    for kind in pf.VOLUME_KINDS:
        vol = vols.get(kind)
        if vol is None:
            problems.append(f"volume {ctx.cfg.volume_name(kind)} is missing (run init-account.sh)")
            continue
        problem = pf.dir_owner_problem(ctx.host, vol.mountpoint, mapping, f"volume {vol.name}")
        if problem:
            problems.append(problem)
    return problems, vols


def image_info(pf, ctx, image_id: str) -> Tuple[Dict[str, str], dict]:
    host, cfg = ctx.host, ctx.cfg
    rc, out = host.run([pf.runtime_cli(host, cfg), "image", "inspect", image_id], cfg)
    data = pf._json(out, "image inspect") if rc == 0 else None
    if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict) \
            or pf.normalize_image_id(data[0].get("Id")) != image_id:
        raise BackupError("the verified image cannot be inspected again", EXIT_REFUSED)
    item = data[0]
    labels = pf._labels(item.get("Labels") or (item.get("Config") or {}).get("Labels"))
    return {k: labels[k] for k in IMAGE_LABELS if isinstance(labels.get(k), str)}, (item.get("Config") or {})


def deployment_info(pf, host) -> Dict[str, object]:
    git = host.tool("git")
    rc, out = host.run([git, "-C", str(pf.REPO), "rev-parse", "HEAD"])
    revision = out.strip() if rc == 0 and re.fullmatch(r"[0-9a-f]{40}", out.strip()) else "UNKNOWN"
    rc, out = host.run([git, "-C", str(pf.REPO), "status", "--porcelain"])
    dirty: object = bool(out.strip()) if rc == 0 and revision != "UNKNOWN" else "UNKNOWN"
    return {"revision": revision, "dirty": dirty, "min_revision": pf.MIN_REVISION,
            "policy_version": pf.POLICY_VERSION, "reader_sha256": hashlib.sha256(READER_FILE.read_bytes()).hexdigest()}


# --------------------------------------------------------------------------
# Reader container
# --------------------------------------------------------------------------

def reader_create_argv(pf, cli: str, cfg, image_id: str, include_downloads: bool) -> List[str]:
    if not pf._PATH_RE.fullmatch(str(READER_FILE)):
        raise BackupError("the repository path contains characters that cannot be mounted safely", EXIT_INVALID)
    argv = [cli, "create", "--rm", "--interactive", "--network", "none", "--log-driver", "none",
            "--user", f"{pf.CONTAINER_UID}:{pf.CONTAINER_GID}", "--read-only", "--read-only-tmpfs=false",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", str(READER_PIDS),
            "--memory", READER_MEMORY, "--memory-swap", READER_MEMORY, "--no-hosts",
            # not the account label: the reader is no Compose container of the account
            "--label", f"{pf.LABEL}.backup-of={cfg.account}", "--label", f"{pf.LABEL}.role=backup-reader",
            "--entrypoint", READER_PYTHON,
            "--mount", f"type=bind,src={READER_FILE},dst={READER_PATH},ro=true"]
    kinds = ("session", "messages", "downloads") if include_downloads else ("session", "messages")
    for kind in kinds:
        argv += ["--mount", f"type=volume,src={cfg.volume_name(kind)},dst={CONTAINER_DIRS[kind]},ro=true"]
    argv += [image_id, "-I", "-B", READER_PATH, "stream", CONTAINER_DIRS["session"], CONTAINER_DIRS["messages"],
             CONTAINER_DIRS["downloads"] if include_downloads else "-", str(pf.CONTAINER_UID), str(pf.CONTAINER_GID)]
    return argv


def reader_config_problems(pf, item: dict, argv: List[str], image_id: str, image_env: object,
                           expected_mounts: set) -> List[str]:
    """Differences between the created container and the expected configuration
    (field names only); missing or unexpected data counts as a difference."""
    problems: List[str] = []
    config = item.get("Config") if isinstance(item.get("Config"), dict) else {}
    hc = item.get("HostConfig") if isinstance(item.get("HostConfig"), dict) else {}
    state = item.get("State") if isinstance(item.get("State"), dict) else {}

    def differs(name: str, ok: bool) -> None:
        if not ok:
            problems.append(name)

    differs("create command", config.get("CreateCommand") == argv)
    differs("state", str(state.get("Status", "")).lower() == "created" and state.get("Running") is False)
    differs("image", pf.normalize_image_id(item.get("Image")) == image_id)
    differs("user", config.get("User") == f"{pf.CONTAINER_UID}:{pf.CONTAINER_GID}")
    differs("tty", config.get("Tty") is False)
    differs("stdin", config.get("OpenStdin") is True)
    differs("entrypoint", pf._as_list(config.get("Entrypoint")) == [READER_PYTHON])
    differs("command", pf._as_list(config.get("Cmd")) == argv[argv.index(image_id) + 1:])
    env, base = pf._env_map(config.get("Env")), pf._env_map(image_env)
    differs("environment", env is not None and base is not None and
            all(env.get(k) == v for k, v in base.items()) and set(env) - set(base) <= pf._ENGINE_ENV)
    differs("read-only root", hc.get("ReadonlyRootfs") is True)
    differs("network", hc.get("NetworkMode") == "none")
    differs("privileged", hc.get("Privileged") is False)
    log = hc.get("LogConfig") if isinstance(hc.get("LogConfig"), dict) else {}
    differs("log driver", log.get("Type") == "none")
    cap_add, cap_drop = pf._as_list(hc.get("CapAdd")), pf._as_list(hc.get("CapDrop"))
    differs("capabilities", cap_add == [] and cap_drop is not None and
            ("ALL" in cap_drop or {c.upper().removeprefix("CAP_") for c in cap_drop} >= pf._PODMAN_DEFAULT_CAPS))
    differs("no-new-privileges", any(o.startswith("no-new-privileges") and not o.endswith(":false")
                                     for o in (pf._as_list(hc.get("SecurityOpt")) or [])))
    differs("ports", not hc.get("PortBindings") and not hc.get("PublishAllPorts"))
    differs("devices", not hc.get("Devices"))
    differs("tmpfs", not hc.get("Tmpfs"))
    differs("auto remove", hc.get("AutoRemove") is True)
    policy = hc.get("RestartPolicy") if isinstance(hc.get("RestartPolicy"), dict) else {}
    differs("restart policy", policy.get("Name") in ("", "no"))
    differs("pids limit", hc.get("PidsLimit") == READER_PIDS)
    mounts = item.get("Mounts")
    found = set()
    if isinstance(mounts, list):
        for m in mounts:
            if not isinstance(m, dict):
                found.add(("invalid",))
                continue
            source = m.get("Name") if m.get("Type") == "volume" else m.get("Source")
            found.add((m.get("Type"), source, m.get("Destination"), m.get("RW")))
    differs("mounts", isinstance(mounts, list) and len(mounts) == len(expected_mounts) and found == expected_mounts)
    return problems


def expected_reader_mounts(cfg, include_downloads: bool) -> set:
    kinds = ("session", "messages", "downloads") if include_downloads else ("session", "messages")
    return {("bind", str(READER_FILE), READER_PATH, False),
            *(("volume", cfg.volume_name(k), CONTAINER_DIRS[k], False) for k in kinds)}


# --------------------------------------------------------------------------
# Pipeline
# --------------------------------------------------------------------------

@dataclass
class Run:
    """Resources of one run; nothing in here is ever deleted automatically."""
    staging_name: str
    final_name: str
    account_fd: int = -1
    staging_fd: int = -1
    out_fd: int = -1
    staging_created: bool = False
    published: bool = False


def _tool_env() -> Dict[str, str]:
    # no HOME, no SSH_AUTH_SOCK (no agent fallback), no askpass, no plugins in PATH beyond the system
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "SSH_ASKPASS_REQUIRE": "never"}


def crypto_tool(pf, host, name: str) -> str:
    """The real tool (also under the synthetic test host); WA_DEPLOY_<NAME>_CLI overrides it."""
    return pf.Host.tool(host, name)


def _kill_group(proc: Optional[subprocess.Popen]) -> None:
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass


def stream_to_age(pf, ctx, cli: str, cid: str, run_input: bytes, age_argv: List[str], open_output,
                  validator) -> Tuple[int, str]:
    """reader -> validator -> age -> staging file. Returns (reader exit status,
    reader error code or ""). Raises on an invalid stream, age failure,
    timeout or signal after killing its children and the container."""
    host, cfg = ctx.host, ctx.cfg
    try:
        reader = subprocess.Popen(host.backup_reader_argv(cli, cid), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=host.tool_env(cfg), close_fds=True,
                                  start_new_session=True)
    except OSError:
        raise BackupError("the reader container could not be started") from None
    age: Optional[subprocess.Popen] = None
    err = bytearray()
    try:
        try:
            reader.stdin.write(run_input)
            reader.stdin.close()
        except BrokenPipeError:
            pass
        fds = {reader.stdout.fileno(): "out", reader.stderr.fileno(): "err"}
        while fds:
            ready, _, _ = select.select(list(fds), [], [])
            for fd in ready:
                chunk = os.read(fd, CHUNK)
                if fds[fd] == "err":
                    if chunk:
                        err += chunk[:max(0, 4096 - len(err))]
                    else:
                        del fds[fd]
                    continue
                if not chunk:
                    del fds[fd]
                    continue
                try:
                    validator.feed(chunk)
                except br.StreamError as exc:
                    raise BackupError(f"the archive stream was refused: {exc}") from None
                if age is None:
                    out_fd = open_output()
                    try:
                        age = subprocess.Popen(age_argv, stdin=subprocess.PIPE, stdout=out_fd,
                                               stderr=subprocess.DEVNULL, env=_tool_env(), close_fds=True,
                                               start_new_session=True)
                    except OSError:
                        raise BackupError("age could not be started") from None
                try:
                    age.stdin.write(chunk)
                except BrokenPipeError:
                    raise BackupError("age stopped while encrypting") from None
        rc = reader.wait()
        if age is not None:
            try:
                age.stdin.close()
            except BrokenPipeError:
                raise BackupError("age stopped while encrypting") from None
            if age.wait() != 0:
                raise BackupError("age failed (exit status %d)" % age.returncode)
    except BaseException:
        # no further timer or signal may interrupt the cleanup (restored by run())
        signal.setitimer(signal.ITIMER_REAL, 0)
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        _stop_reader(pf, ctx, cli, cid)
        for proc in (age, reader):
            _kill_group(proc)
        for proc in (age, reader):
            if proc is not None:
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    pass
        raise
    codes = re.findall(r"^reader: ([a-z_]+)$", err.decode("ascii", "replace"), re.MULTILINE)
    return rc, (codes[-1] if codes else "")


def _stop_reader(pf, ctx, cli: str, cid: str) -> None:
    """Kill this run's own reader container (it is removed by --rm afterwards)."""
    try:
        ctx.host.run([cli, "kill", "--signal", "KILL", cid], ctx.cfg, timeout=30)
    except pf.DeployError:
        pass


def _renameat2(src_dir: int, src: str, dst_dir: int, dst: str) -> None:
    fn = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if fn is None:
        raise OSError(errno.ENOSYS, "renameat2")
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(src_dir, os.fsencode(src), dst_dir, os.fsencode(dst), RENAME_NOREPLACE) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def _hash_fd(fd: int) -> Tuple[int, str]:
    h, offset = hashlib.sha256(), 0
    while True:
        data = os.pread(fd, CHUNK, offset)
        if not data:
            return offset, h.hexdigest()
        h.update(data)
        offset += len(data)


def _open_in(dir_fd: int, name: str, expect: Optional[os.stat_result] = None) -> int:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or \
            (expect is not None and (st.st_dev, st.st_ino) != (expect.st_dev, expect.st_ino)):
        os.close(fd)
        raise OSError(errno.EINVAL, "unexpected file")
    return fd


def sign(pf, host, key_fd: int, data_fd: int) -> bytes:
    os.lseek(data_fd, 0, os.SEEK_SET)
    try:
        r = subprocess.run([crypto_tool(pf, host, "ssh-keygen"), "-Y", "sign", "-f", f"/dev/fd/{key_fd}",
                            "-n", NAMESPACE], stdin=data_fd, capture_output=True, pass_fds=(key_fd,),
                           env=_tool_env(), timeout=TOOL_TIMEOUT, start_new_session=True, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise BackupError("ssh-keygen could not sign the backup") from None
    sig = r.stdout
    if r.returncode != 0 or not 0 < len(sig) <= MAX_SIG_BYTES or not sig.startswith(b"-----BEGIN SSH SIGNATURE-----\n") \
            or not sig.rstrip(b"\n").endswith(b"-----END SSH SIGNATURE-----"):
        raise BackupError("ssh-keygen could not sign the backup")
    return sig


def verify(pf, host, signers_fd: int, data_fd: int, sig_fd: int) -> bool:
    os.lseek(data_fd, 0, os.SEEK_SET)
    try:
        r = subprocess.run([crypto_tool(pf, host, "ssh-keygen"), "-Y", "verify", "-f", f"/dev/fd/{signers_fd}",
                            "-I", SIGNER_IDENTITY, "-n", NAMESPACE, "-s", f"/dev/fd/{sig_fd}"],
                           stdin=data_fd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           pass_fds=(signers_fd, sig_fd), env=_tool_env(), timeout=TOOL_TIMEOUT,
                           start_new_session=True, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def publish(pf, host, run: Run, key_fd: int, signers_fd: int) -> Tuple[int, str]:
    """Sign, verify and publish the staging directory; returns (size, sha256) of
    the encrypted file. Before the rename every error leaves the staging
    directory (exit 5); afterwards it is published but unconfirmed (exit 3)."""
    try:
        os.fsync(run.out_fd)
        enc_st = os.fstat(run.out_fd)
        data_fd = _open_in(run.staging_fd, ENC_NAME, enc_st)
    except OSError:
        raise BackupError("the encrypted file could not be written completely") from None
    try:
        size, digest = _hash_fd(data_fd)
        if size == 0 or size != enc_st.st_size:
            raise BackupError("the encrypted file is incomplete")
        sig = sign(pf, host, key_fd, data_fd)
        try:
            sig_fd = os.open(SIG_NAME, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                             dir_fd=run.staging_fd)
        except OSError:
            raise BackupError("the signature file could not be created") from None
        try:
            if os.write(sig_fd, sig) != len(sig):
                raise BackupError("the signature file could not be written")
            os.fsync(sig_fd)
            if not verify(pf, host, signers_fd, data_fd, sig_fd):
                raise BackupError("the new signature does not verify against BACKUP_ALLOWED_SIGNERS_FILE")
            sig_st = os.fstat(sig_fd)
        finally:
            os.close(sig_fd)
        try:
            os.fsync(run.staging_fd)
        except OSError:
            raise BackupError("the staging directory could not be synced") from None
        try:
            _renameat2(run.account_fd, run.staging_name, run.account_fd, run.final_name)
        except OSError as exc:
            if exc.errno in (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP):
                raise BackupError("the filesystem does not support renameat2(RENAME_NOREPLACE); nothing was "
                                  "published (no fallback)") from None
            if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
                raise BackupError("a backup directory with the same name exists; nothing was overwritten") from None
            raise BackupError("the staging directory could not be published") from None
        run.published = True
        try:
            os.fsync(run.account_fd)
        except OSError:
            raise BackupError("published, but the directory could not be synced", EXIT_UNCONFIRMED) from None
        final_check(pf, host, run, enc_st, sig_st, size, digest, signers_fd)
        return size, digest
    finally:
        os.close(data_fd)


def final_check(pf, host, run: Run, enc_st, sig_st, size: int, digest: str, signers_fd: int) -> None:
    unconfirmed = BackupError("published, but the final verification failed", EXIT_UNCONFIRMED)
    fds = []
    try:
        dfd = os.open(run.final_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                      dir_fd=run.account_fd)
        fds.append(dfd)
        st = os.fstat(dfd)
        staged = os.fstat(run.staging_fd)
        if (st.st_dev, st.st_ino) != (staged.st_dev, staged.st_ino) or sorted(os.listdir(dfd)) != [ENC_NAME, SIG_NAME]:
            raise unconfirmed
        data_fd = _open_in(dfd, ENC_NAME, enc_st)
        fds.append(data_fd)
        sig_fd = _open_in(dfd, SIG_NAME, sig_st)
        fds.append(sig_fd)
        if _hash_fd(data_fd) != (size, digest) or not verify(pf, host, signers_fd, data_fd, sig_fd):
            raise unconfirmed
    except OSError:
        raise unconfirmed from None
    finally:
        for fd in fds:
            os.close(fd)


# --------------------------------------------------------------------------
# Operation
# --------------------------------------------------------------------------

def run_plan(pf, ctx, include_downloads: bool) -> int:
    """Read-only: no file, directory, lock, key use or container."""
    host, cfg = ctx.host, ctx.cfg
    lines: List[Tuple[str, str]] = []
    worst = EXIT_OK
    others = pf.load_other_accounts(host, ctx.paths, cfg.account)

    def note(status: str, text: str, code: int = EXIT_OK) -> None:
        nonlocal worst
        lines.append((status, text))
        if code and (worst == EXIT_OK or code == EXIT_INVALID):
            worst = code

    try:
        s = load_settings(pf, ctx, others)
        note("ok", f"BACKUP_DIR {s.backup_dir} ({'exists' if s.backup_dir_exists else 'would be created, 0700'}; "
                   f"filesystem {s.fs_type}; account directory "
                   f"{'exists' if s.account_dir_exists else 'would be created, 0700'})")
        note("ok", f"BACKUP_RECIPIENT_FILE: {len(s.recipients)} age X25519 recipient(s)")
        note("ok", f"BACKUP_ALLOWED_SIGNERS_FILE: {len(s.signers)} key(s) for {SIGNER_IDENTITY}, namespace {NAMESPACE}")
        note("ok", "BACKUP_SIGNING_KEY: file metadata (content NOT CHECKED: read only by the backup itself)")
        note("ok", "limits: session %(session)d MiB, messages %(messages)d MiB, downloads %(downloads)d MiB, "
                   "media file %(media_file)d MiB, TAR stream %(tar)d MiB" % {k: v // MIB for k, v in s.limits.items()}
             + f", timeout {s.timeout} s")
    except BackupError as exc:
        note("PROBLEM", str(exc), exc.code)
    try:
        mapping = pf.id_mapping(host, cfg)
        problems, _ = volume_problems(pf, ctx, mapping, include_downloads)
        for p in problems:
            note("PROBLEM", p, EXIT_REFUSED)
        if not problems:
            note("ok", "volumes session, messages, downloads exist, labelled for this account, UID 10001, 0700")
        image_problems, ids = pf.check_images(host, cfg)
        for p in image_problems:
            note("PROBLEM", p, EXIT_REFUSED)
        if not image_problems:
            note("ok", f"images verified; reader image {ids['MCP_IMAGE']}")
        problems = offline_problems(pf, ctx)
        for p in problems:
            note("PROBLEM", p, EXIT_REFUSED)
        if not problems:
            note("ok", "offline: no container holds the account's volumes (checked again under the account lock)")
    except pf.DeployError as exc:
        note("PROBLEM", str(exc), EXIT_FAILED)
    for item in ("account lock", "session registry binding", "session lock (taken by the reader)", "journal/WAL/SHM files",
                 "database integrity", "device count", "schema versions", "file sizes and the exact archive size",
                 "account file secret check", "signing key content"):
        note("NOT CHECKED", f"{item}: only during the backup itself")
    components = "session, messages, config" + (", downloads (completed files)" if include_downloads else "")
    print(f"backup plan for account {cfg.account} (read-only: nothing was created, locked, read from a volume "
          "or started)")
    for status, text in lines:
        print(f"  {status:<12} {text}")
    print(f"  components: {components}; never: uploads, token, keys, session.lock, journals, temporary files")
    print("  no integrity, exact size or freshness is claimed; a backup records session_freshness=UNVERIFIED")
    return worst


def run(pf, ctx, plan: bool = False, include_downloads: bool = False) -> int:
    if plan:
        try:
            return run_plan(pf, ctx, include_downloads)
        except (BackupError, pf.DeployError) as exc:
            eprint(f"error: {exc}")
            return exc.code if isinstance(exc, BackupError) else exc.exit_code
    previous = {}

    def interrupted(signum, frame):
        raise Interrupted("interrupted by a signal")

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        previous[sig] = signal.signal(sig, interrupted)
    state: Dict[str, object] = {}
    try:
        return _run(pf, ctx, include_downloads, state)
    except Exception as exc:
        if isinstance(exc, BackupError):
            code, text = exc.code, str(exc)
        elif isinstance(exc, pf.DeployError):
            code, text = exc.exit_code, str(exc)
        else:  # never a traceback or exception text: it could contain paths or values
            code, text = EXIT_FAILED, f"unexpected error ({type(exc).__name__})"
        run_state: Optional[Run] = state.get("run")
        if run_state is not None and run_state.published and code != EXIT_UNCONFIRMED:
            code = EXIT_UNCONFIRMED
        eprint(f"error: {text}")
        if code == EXIT_UNCONFIRMED and run_state is not None:
            eprint(f"error: published but not confirmed: {os.path.join(state['account_dir'], run_state.final_name)}; "
                   "check it before relying on it (see README, Backup)")
        elif run_state is not None and run_state.staging_created:
            code = EXIT_STAGING
            eprint("error: nothing was published; the staging directory is left in place and never deleted "
                   f"automatically: {os.path.join(state['account_dir'], run_state.staging_name)}")
        return code
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        for key in ("key_fd", "signers_fd"):
            if isinstance(state.get(key), int):
                os.close(state[key])
        run_state = state.get("run")
        if run_state is not None:
            for fd in (run_state.out_fd, run_state.staging_fd, run_state.account_fd):
                if fd >= 0:
                    os.close(fd)


def _run(pf, ctx, include_downloads: bool, state: Dict[str, object]) -> int:
    host, cfg = ctx.host, ctx.cfg
    others = pf.load_other_accounts(host, ctx.paths, cfg.account)
    s = load_settings(pf, ctx, others)
    state["account_dir"] = s.account_dir

    def timed_out(signum, frame):
        raise Interrupted(f"the backup took longer than BACKUP_TIMEOUT_SECONDS ({s.timeout} s) and was stopped")

    signal.signal(signal.SIGALRM, timed_out)
    signal.setitimer(signal.ITIMER_REAL, s.timeout)

    # key material: opened once, checked, and used through these descriptors only
    state["key_fd"], key_data = open_checked(host, s.signing_key, "BACKUP_SIGNING_KEY", MAX_KEY_FILE_BYTES,
                                             private=True)
    public = signing_public_key(key_data)
    del key_data
    state["signers_fd"], signers_data = open_checked(host, s.allowed_signers, "BACKUP_ALLOWED_SIGNERS_FILE",
                                                     MAX_PUBLIC_FILE_BYTES, private=False)
    if public not in parse_allowed_signers(signers_data):
        raise BackupError("the public key of BACKUP_SIGNING_KEY is not in BACKUP_ALLOWED_SIGNERS_FILE", EXIT_INVALID)
    fd, recipients_data = open_checked(host, s.recipient_file, "BACKUP_RECIPIENT_FILE", MAX_PUBLIC_FILE_BYTES,
                                       private=False)
    os.close(fd)
    recipients = parse_recipients(recipients_data)
    age_argv = [crypto_tool(pf, host, "age"), "--encrypt"]
    for r in recipients:
        age_argv += ["--recipient", r]

    try:
        lock = pf.AccountLock(ctx, busy="another lifecycle operation of this account is running; nothing was backed up")
    except pf.DeployError as exc:
        raise BackupError(str(exc), EXIT_REFUSED) from None
    with lock:
        mapping = pf.id_mapping(host, cfg)
        problems, vols = volume_problems(pf, ctx, mapping, include_downloads)
        image_problems, ids = pf.check_images(host, cfg)
        problems += image_problems + offline_problems(pf, ctx)
        if problems:
            for p in problems:
                eprint(f"error: {p}")
            raise BackupError(f"backup refused: {len(problems)} problem(s); nothing was created or started",
                              EXIT_REFUSED)
        observed: Dict[str, object] = {}
        try:
            binding = pf._load_module("registry").backup_binding(pf, ctx, observed)
        except pf.DeployError as exc:
            raise BackupError(str(exc), EXIT_REFUSED) from None
        config = config_bytes(pf, ctx)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        backup_uuid = str(uuid.uuid4())
        bridge_labels, _ = image_info(pf, ctx, ids["BRIDGE_IMAGE"])
        mcp_labels, mcp_config = image_info(pf, ctx, ids["MCP_IMAGE"])
        run_input = {
            "format_version": br.FORMAT_VERSION, "backup_uuid": backup_uuid, "account": cfg.account,
            "created_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "created_europe_zurich": now.astimezone(ZoneInfo("Europe/Zurich")).isoformat(),
            "include_downloads": include_downloads, "limits": s.limits,
            "config_b64": base64.b64encode(config).decode("ascii"),
            "deployment": deployment_info(pf, host),
            "images": {"bridge": {"id": ids["BRIDGE_IMAGE"], "labels": bridge_labels},
                       "mcp": {"id": ids["MCP_IMAGE"], "labels": mcp_labels}},
            "offline": True,
            "session_registry": binding,
        }
        raw_input = json.dumps(run_input, sort_keys=True).encode("utf-8")
        if len(raw_input) > br.MAX_INPUT_BYTES:
            raise BackupError("the run description is too large")
        job = Run(f"{STAGING_PREFIX}{backup_uuid}", f"{now.strftime('%Y%m%dT%H%M%SZ')}-{backup_uuid}")
        state["run"] = job
        prepare_dirs(host, s, job)

        cli = pf.runtime_cli(host, cfg)
        argv = reader_create_argv(pf, cli, cfg, ids["MCP_IMAGE"], include_downloads)
        rc, out = host.run(argv, cfg, timeout=120)
        cid = out.strip().splitlines()[-1] if rc == 0 and out.strip() else ""
        if not _CID_RE.fullmatch(cid):
            raise BackupError("the reader container could not be created", EXIT_FAILED)
        started = False
        try:
            item = pf.inspect_container(host, cfg, cid)
            problems = reader_config_problems(pf, item or {}, argv, ids["MCP_IMAGE"], mcp_config.get("Env"),
                                              expected_reader_mounts(cfg, include_downloads))
            # podman create makes a missing volume itself: only the verified volumes are accepted
            try:
                vols_after = pf.list_volumes(host, cfg)
            except pf.DeployError:
                vols_after = {}
            for kind in (("session", "messages", "downloads") if include_downloads else ("session", "messages")):
                if vols_after.get(kind) is None or vols.get(kind) is None or \
                        vols_after[kind].mountpoint != vols[kind].mountpoint:
                    problems.append(f"volume {cfg.volume_name(kind)}")
            offline = offline_problems(pf, ctx, exclude=cid)
            for p in offline:
                eprint(f"error: {p}")
            if problems or offline:
                for p in problems:
                    eprint(f"error: the reader container differs in: {p}")
                raise BackupError("the reader container does not have the expected configuration; it was never "
                                  "started", EXIT_REFUSED)
            validator = br.StreamValidator(s.limits, include_downloads)

            def open_output() -> int:
                os.mkdir(job.staging_name, 0o700, dir_fd=job.account_fd)
                job.staging_created = True
                job.staging_fd = os.open(job.staging_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                         dir_fd=job.account_fd)
                st = os.fstat(job.staging_fd)
                if st.st_uid != host.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
                    raise BackupError("the staging directory does not have the expected owner and mode")
                job.out_fd = os.open(ENC_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                     0o600, dir_fd=job.staging_fd)
                return job.out_fd

            started = True
            reader_rc, reader_code = stream_to_age(pf, ctx, cli, cid, raw_input, age_argv, open_output, validator)
        finally:
            if not started:
                rc, _ = host.run([cli, "rm", cid], cfg, timeout=60)
                if rc != 0:
                    eprint(f"error: the unstarted reader container {cid[:12]} could not be removed; remove it "
                           f"with: podman rm {cid[:12]} (it blocks start-bridge while it exists)")
        if reader_rc != 0 or reader_code:
            code, text = br.READER_ERRORS.get(reader_code, (EXIT_FAILED, f"the reader failed (exit status {reader_rc})"))
            raise BackupError(f"{text}; nothing was published", EXIT_REFUSED if code == 4 else EXIT_FAILED)
        try:
            manifest = validator.finish()
            br.check_manifest(manifest, validator.members, {
                "backup_uuid": backup_uuid, "account": cfg.account, "created_utc": run_input["created_utc"],
                "deployment": run_input["deployment"], "images": run_input["images"], "limits": s.limits,
                "session_registry": binding})
        except br.StreamError as exc:
            raise BackupError(f"the archive stream was refused: {exc}") from None
        config_member = [m for m in validator.members if m["path"] == br.CONFIG_MEMBER]
        if [m["sha256"] for m in config_member] != [hashlib.sha256(config).hexdigest()]:
            raise BackupError("the archived account file differs from the one sent to the reader")
        if not job.staging_created:
            raise BackupError("no encrypted data was written")
        size, digest = publish(pf, host, job, state["key_fd"], state["signers_fd"])
        if binding["status"] == "REGISTERED":
            record_proof(pf, ctx, job, s, binding, observed, backup_uuid, run_input, size, digest, include_downloads)
    final = os.path.join(s.account_dir, job.final_name)
    print(final)
    eprint(f"ok: backup published: {final}")
    eprint(f"ok: {ENC_NAME}: {size} bytes, sha256 {digest}; {SIG_NAME}: verified ({SIGNER_IDENTITY}, "
           f"namespace {NAMESPACE})")
    generation = (f"instance {binding['instance_id'][:12]}, generation {binding['generation']} "
                  f"({binding['generation_status']})" if binding["status"] == "REGISTERED" else "unregistered session")
    eprint(f"ok: members: {len(validator.members)}; registry: {generation}; session_freshness=UNVERIFIED "
           "(never demonstrably current, S8)")
    leftover = pf.list_containers(host, cfg, f"id={cid}")
    if leftover:
        eprint(f"warning: the finished reader container {cid[:12]} still exists (state {leftover[0].state}); "
               "check 'podman ps -a'")
    return EXIT_OK


def record_proof(pf, ctx, job: Run, s: Settings, binding: dict, observed: dict, backup_uuid: str, run_input: dict,
                 size: int, digest: str, include_downloads: bool) -> None:
    """The local proof an update needs (registry, stage 07.7d): only after the
    stream, the manifest and the published signature were verified. Without it
    the backup is published and valid, but never counts as mandatory backup."""
    registry = pf._load_module("registry")
    try:
        dfd = os.open(job.final_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                      dir_fd=job.account_fd)
        try:
            sig_fd = _open_in(dfd, SIG_NAME)
            try:
                _, sig_digest = _hash_fd(sig_fd)
            finally:
                os.close(sig_fd)
        finally:
            os.close(dfd)
        snap = observed.get("observed")
        proof = {"format": registry.PROOF_FORMAT, "format_version": 1, "account": ctx.cfg.account,
                 "instance_id": binding["instance_id"], "generation": binding["generation"],
                 "session_generation": snap["session_generation"] if isinstance(snap, dict) else -1,
                 "backup_uuid": backup_uuid, "backup_dir": os.path.join(s.account_dir, job.final_name),
                 "ciphertext_sha256": digest, "ciphertext_size": size, "signature_sha256": sig_digest,
                 "manifest_format_version": br.FORMAT_VERSION, "include_downloads": include_downloads,
                 "images": {"bridge": run_input["images"]["bridge"]["id"], "mcp": run_input["images"]["mcp"]["id"]},
                 "created_utc": run_input["created_utc"]}
        registry.record_backup_proof(pf, ctx, proof)
    except (OSError, KeyError, TypeError, registry.RegistryError, pf.DeployError) as exc:
        reason = str(exc) if isinstance(exc, (registry.RegistryError, pf.DeployError)) else type(exc).__name__
        raise BackupError(f"the backup was published and verified, but its update proof could not be recorded "
                          f"({reason}); it never counts as mandatory backup", EXIT_UNCONFIRMED) from None


def prepare_dirs(host, s: Settings, run: Run) -> None:
    """BACKUP_DIR and its account directory: created 0700 when missing, never changed otherwise."""
    for path in (s.backup_dir, s.account_dir):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        except OSError:
            raise BackupError("the backup directory could not be created", EXIT_INVALID) from None
    run.account_fd = os.open(s.account_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    for fd_path in (s.backup_dir, s.account_dir):
        st = host.lstat(fd_path)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != host.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise BackupError("the backup directory must be a private directory of the current user (0700)",
                              EXIT_INVALID)
    acc = os.fstat(run.account_fd)
    path_st = host.lstat(s.account_dir)
    if (acc.st_dev, acc.st_ino) != (path_st.st_dev, path_st.st_ino):
        raise BackupError("the account directory in BACKUP_DIR changed", EXIT_REFUSED)
