#!/usr/bin/env python3
"""Deployment preflight and Compose wrapper core (Python standard library only).

Called by deploy/compose.sh and deploy/init-account.sh; not meant to be used
directly. One WhatsApp account = one Compose project "wa-<account>" with its
own configuration file, networks, volumes, upload directory and token file.

  preflight.py compose <account> <operation>   operations: see OPERATIONS
  preflight.py init <account> [--plan]          explicit account initialisation
  preflight.py import-upload <account> <file>   copy one file into the account's upload directory
  preflight.py backup <account> [--plan] [--include-downloads]   encrypted offline backup (backup.py)
  preflight.py restore <account> --plan DIR | --stage DIR --identity FILE | --activate ID [--compare-identity]
                                 | --status ID                      restore (restore.py)
  preflight.py session <account> --status | --register | --retire ID   session registry (registry.py)

Rules:
- The account file is parsed strictly (KEY=VALUE, known keys, restricted
  characters); it is never sourced by a shell or evaluated.
- Compose gets a clean environment with exactly the validated WA_* values,
  an explicit engine endpoint and an empty private DOCKER_CONFIG; no .env
  file, no build, no pull, no arbitrary Compose arguments.
- Every inventory (networks, routes, volumes, containers, images) is read-only;
  a failed or ambiguous inventory denies. Resources are created only by the
  init command (backend network, volumes, the upload directory) and by Compose
  itself (egress network, containers). Nothing is ever deleted, pruned or
  adopted.
- Compose starts the images by the ID verified here, never by the tag.
- Output never contains token contents, recipients or chat allowlists.

The wrapper is not a security boundary against a user who can talk to the
container engine directly (see README, "Compose deployment").
"""

from __future__ import annotations

import fcntl
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parent


def _load_module(name: str):
    """deploy/<name>.py, loaded by path: with python -I the script directory
    is not on sys.path, and no other module of that name is used."""
    path = HERE / f"{name}.py"
    loaded = sys.modules.get(name)
    if loaded is not None and Path(getattr(loaded, "__file__", "")).resolve() == path:
        return loaded
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


upload_import = _load_module("upload_import")
token_check = _load_module("token_check")
COMPOSE_FILE = HERE / "compose.yaml"
SECRET_BIND_FILE = HERE / "compose.secret-bind.yaml"

CONTAINER_UID = 10001
CONTAINER_GID = 10001
BRIDGE_PORT = 8080
# Must match policySemanticsVersion (Go) and POLICY_VERSION (Python).
POLICY_VERSION = 2
# Oldest source state that may be deployed with this Compose file (stage
# 07.4f): terminal detection by TCGETS, the bridge-side session lock and
# WHATSAPP_MAX_OPEN_FILES in bridge and MCP server (4d4bf63). Older images
# are refused, which also excludes every bridge without the server-side send
# policy (before 8ac88a2) and without the controlled MCP lifecycle (754122c).
# Only moves forward.
MIN_REVISION = "4d4bf6368956c96b449db39f76478e2d0c1fcfbd"
LABEL = "ch.klf.whatsapp-mcp"
# Schema compatibility rule (stage 07.7d): both images carry the label of the
# database schemas their bridge writes; it must equal this checkout's definition.
# A label is metadata: the bridge's own schema guard stays binding at every start.
SCHEMA_COMPAT_FILE = REPO / "testdata" / "schema_compat.json"
SCHEMA_LABEL = LABEL + ".schema-compat"
VOLUME_KINDS = ("session", "messages", "downloads")
IMAGE_TITLES = {"BRIDGE_IMAGE": "whatsapp-bridge", "MCP_IMAGE": "whatsapp-mcp-server"}
# /28 by default: gateway + bridge + up to 12 concurrent MCP one-off
# containers. /29 leaves only 4 MCP addresses; prefixes shorter than /24 only
# raise the chance of colliding with other networks.
PREFIX_MIN, PREFIX_MAX = 24, 28
PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
OPERATIONS = ("config", "validate", "status", "start-bridge", "stop-bridge", "run-mcp", "pair")
# Container states that may not hold the session open; exited and stopped
# containers are checked further (restart policy, see holds_session). Any other
# or unknown state counts (created and restarting containers are about to run).
STOPPED_STATES = frozenset({"exited", "stopped"})
DEAD_STATES = frozenset({"dead"})
ENGINE_OPERATIONS = ("status", "start-bridge", "stop-bridge", "run-mcp", "pair")
IMAGE_OPERATIONS = ("start-bridge", "run-mcp", "pair")
# Docker Engine before 26.0.0 (25.0.5, 23.0.11) forwards DNS queries of
# containers on internal networks to external resolvers (CVE-2024-29018).
DOCKER_MIN_ENGINE = (26, 0, 0)
MAX_CONFIG_BYTES = 16 * 1024
MAX_TOKEN_FILE_BYTES = 1024
COMPOSE_MIN_VERSION = (2, 24, 4)  # "!reset" in compose.secret-bind.yaml
DEFAULT_COMPOSE_BIN = "~/.local/opt/docker-compose-v5.8.1/docker-compose"
TOOL_PATH = "/usr/local/bin:/usr/bin:/bin"

ACCOUNT_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?")
_IPV4_RE = re.compile(r"(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}")
_SUBNET_RE = re.compile(_IPV4_RE.pattern + r"/[1-9][0-9]?")
_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+)+")
_IMAGE_RE = re.compile(
    r"(?P<repo>[a-z0-9][a-z0-9._-]*(?::[0-9]{1,5})?(?:/[a-z0-9][a-z0-9._-]*)+)"
    r"(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?(?:@(?P<digest>sha256:[0-9a-f]{64}))?")
_IMAGE_ID_RE = re.compile(r"sha256:[0-9a-f]{64}")
_LIST_RE = re.compile(r"[0-9A-Za-z@.:_+-]+(?:,[0-9A-Za-z@.:_+-]+)*")
_ENDPOINT_RE = re.compile(r"unix://(?:/[A-Za-z0-9._-]+)+")
_KEY_LINE_RE = re.compile(r"([A-Z][A-Z0-9_]*)=(.*)")
_SAFE_VALUE_RE = re.compile(r"[A-Za-z0-9@%+,./:=_-]*")
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
# How long an operation waits for the short global token lock (held only while
# token files are read and compared, or while init sets the owner of one).
TOKEN_LOCK_WAIT = 15.0

# Paths an upload directory must never be or contain
_SYSTEM_TREES = ("/proc", "/sys", "/dev", "/run", "/boot", "/etc", "/bin", "/sbin", "/usr",
                 "/lib", "/lib32", "/lib64", "/libx32", "/var/lib/docker", "/var/lib/containers")
_NOT_ITSELF = ("/", "/home", "/root", "/tmp", "/var", "/var/tmp", "/srv", "/opt", "/mnt", "/media")


class DeployError(Exception):
    """A check failed; the message names keys and resources, never secret values."""

    exit_code = 1


class UsageError(DeployError):
    exit_code = 2


def eprint(*parts: object) -> None:
    print(*parts, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# Account configuration
# --------------------------------------------------------------------------

def check_account_id(value: str) -> str:
    if not isinstance(value, str) or not ACCOUNT_RE.fullmatch(value):
        raise UsageError("account id must be 1-32 characters: a-z, 0-9 and inner hyphens")
    return value


def parse_ipv4(key: str, value: str) -> ipaddress.IPv4Address:
    """Canonical dotted decimal only (no leading zeros, octal, hex or short forms)."""
    if not _IPV4_RE.fullmatch(value):
        raise DeployError(f"{key}: must be a canonical IPv4 address")
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise DeployError(f"{key}: must be a canonical IPv4 address") from None
    if str(address) != value:
        raise DeployError(f"{key}: must be a canonical IPv4 address")
    return address


def parse_subnet(key: str, value: str) -> ipaddress.IPv4Network:
    if not _SUBNET_RE.fullmatch(value):
        raise DeployError(f"{key}: must be a canonical IPv4 subnet A.B.C.D/P")
    address, prefix = value.split("/")
    parse_ipv4(key, address)
    if not PREFIX_MIN <= int(prefix) <= PREFIX_MAX:
        raise DeployError(f"{key}: prefix must be /{PREFIX_MIN} to /{PREFIX_MAX} (default /28)")
    try:
        network = ipaddress.IPv4Network(value, strict=True)
    except ValueError:
        raise DeployError(f"{key}: host bits must be zero") from None
    if str(network) != value:
        raise DeployError(f"{key}: must be a canonical IPv4 subnet A.B.C.D/P")
    if not any(network.subnet_of(private) for private in PRIVATE_NETWORKS):
        raise DeployError(f"{key}: must lie completely inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16")
    return network


def gateway_of(network: ipaddress.IPv4Network) -> ipaddress.IPv4Address:
    """The address Docker and Podman give the network's gateway by default."""
    return network.network_address + 1


def check_path_syntax(key: str, value: str) -> str:
    if not _PATH_RE.fullmatch(value) or os.path.normpath(value) != value or len(value) > 1024:
        raise DeployError(f"{key}: must be a normalised absolute path of A-Z a-z 0-9 . _ - components")
    if any(part in (".", "..") for part in value.split("/")):
        raise DeployError(f"{key}: must not contain . or .. components")
    return value


def check_image_ref(key: str, value: str) -> str:
    m = _IMAGE_RE.fullmatch(value)
    if not m or len(value) > 512:
        raise DeployError(f"{key}: must be an image reference repository[:tag][@sha256:digest]")
    if not m.group("tag") and not m.group("digest"):
        raise DeployError(f"{key}: needs an explicit tag or digest (no implicit latest)")
    if m.group("tag") == "latest":
        raise DeployError(f"{key}: the tag latest is not allowed")
    return value


def _choice(*allowed: str) -> Callable[[str, str], str]:
    def check(key: str, value: str) -> str:
        if value not in allowed:
            raise DeployError(f"{key}: must be one of: {', '.join(allowed)}")
        return value
    return check


def _list_value(key: str, value: str) -> str:
    if value and (not _LIST_RE.fullmatch(value) or len(value) > 8192):
        raise DeployError(f"{key}: must be a comma-separated list without spaces")
    return value


def _tool_groups(key: str, value: str) -> str:
    if not value:
        return value
    groups = value.split(",")
    if len(set(groups)) != len(groups) or not set(groups) <= {"read", "send", "media", "admin"}:
        raise DeployError(f"{key}: must be a comma-separated subset of read, send, media, admin")
    return value


def _send_mode(key: str, value: str) -> str:
    if value == "all":
        raise DeployError(f"{key}: all is only allowed with a loopback bridge; use allowlist")
    return _choice("none", "allowlist")(key, value)


def _image_id(key: str, value: str) -> str:
    if value and not _IMAGE_ID_RE.fullmatch(value):
        raise DeployError(f"{key}: must be sha256:<64 hex digits>")
    return value


def _max_open_files(key: str, value: str) -> str:
    # Same range as WHATSAPP_MAX_OPEN_FILES in the bridge and the MCP server
    if not re.fullmatch(r"[1-9][0-9]{0,5}", value) or not 256 <= int(value) <= 65536:
        raise DeployError(f"{key}: must be an integer between 256 and 65536")
    return value


def _endpoint(key: str, value: str) -> str:
    if value and (not _ENDPOINT_RE.fullmatch(value) or os.path.normpath(value[len("unix://"):]) != value[len("unix://"):]):
        raise DeployError(f"{key}: must be unix:///<absolute socket path>")
    return value


def _optional_path(key: str, value: str) -> str:
    return check_path_syntax(key, value) if value else value


def _int_range(low: int, high: int) -> Callable[[str, str], str]:
    def check(key: str, value: str) -> str:
        if not re.fullmatch(r"[1-9][0-9]{0,5}", value) or not low <= int(value) <= high:
            raise DeployError(f"{key}: must be an integer between {low} and {high}")
        return value
    return check


# key: (required, default, validator)
SCHEMA: Dict[str, Tuple[bool, str, Callable[[str, str], str]]] = {
    "ACCOUNT_ID": (True, "", lambda k, v: check_account_id(v)),
    "RUNTIME": (True, "", _choice("podman", "docker")),
    "DOCKER_ENDPOINT": (False, "", _endpoint),
    "BRIDGE_IMAGE": (True, "", check_image_ref),
    "MCP_IMAGE": (True, "", check_image_ref),
    "BRIDGE_IMAGE_ID": (False, "", _image_id),
    "MCP_IMAGE_ID": (False, "", _image_id),
    "ALLOW_DEV_IMAGES": (False, "false", _choice("true", "false")),
    "BACKEND_SUBNET": (True, "", lambda k, v: str(parse_subnet(k, v))),
    "EGRESS_SUBNET": (True, "", lambda k, v: str(parse_subnet(k, v))),
    "BRIDGE_IP": (True, "", lambda k, v: str(parse_ipv4(k, v))),
    "UPLOAD_DIR": (True, "", check_path_syntax),
    "TOKEN_FILE": (True, "", check_path_syntax),
    "SECRET_MOUNT": (False, "compose-secret", _choice("compose-secret", "bind")),
    "SEND_MODE": (False, "none", _send_mode),
    "SEND_ALLOWLIST": (False, "", _list_value),
    "CHAT_SYNC_MODE": (False, "none", _choice("none", "allowlist", "all")),
    "CHAT_ALLOWLIST": (False, "", _list_value),
    "ALLOW_MONITOR_WRITE": (False, "false", _choice("true", "false")),
    "MCP_TOOL_GROUPS": (False, "", _tool_groups),
    "LOG_LEVEL": (False, "INFO", _choice("DEBUG", "INFO", "WARN", "ERROR")),
    "LOG_FORMAT": (False, "text", _choice("text", "json")),
    "MAX_OPEN_FILES": (False, "1024", _max_open_files),
    # Encrypted offline backup (deploy/backup.py); optional: without them only
    # the backup operation refuses. Limits in MiB with fixed upper bounds.
    "BACKUP_DIR": (False, "", _optional_path),
    "BACKUP_RECIPIENT_FILE": (False, "", _optional_path),
    "BACKUP_SIGNING_KEY": (False, "", _optional_path),
    "BACKUP_ALLOWED_SIGNERS_FILE": (False, "", _optional_path),
    "BACKUP_MAX_SESSION_MIB": (False, "256", _int_range(1, 1024)),
    "BACKUP_MAX_MESSAGES_MIB": (False, "1024", _int_range(1, 4096)),
    "BACKUP_MAX_DOWNLOADS_MIB": (False, "2048", _int_range(1, 16384)),
    "BACKUP_MAX_MEDIA_FILE_MIB": (False, "64", _int_range(1, 1024)),
    "BACKUP_MAX_TAR_MIB": (False, "4096", _int_range(1, 32768)),
    "BACKUP_TIMEOUT_SECONDS": (False, "600", _int_range(60, 7200)),
}
# Never printed (recipients, chats)
CONFIDENTIAL_KEYS = frozenset({"SEND_ALLOWLIST", "CHAT_ALLOWLIST"})


@dataclass(frozen=True)
class AccountConfig:
    values: Dict[str, str]

    def __getitem__(self, key: str) -> str:
        return self.values[key]

    @property
    def account(self) -> str:
        return self.values["ACCOUNT_ID"]

    @property
    def project(self) -> str:
        return f"wa-{self.account}"

    @property
    def runtime(self) -> str:
        return self.values["RUNTIME"]

    @property
    def backend(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(self.values["BACKEND_SUBNET"])

    @property
    def egress(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(self.values["EGRESS_SUBNET"])

    @property
    def bridge_ip(self) -> ipaddress.IPv4Address:
        return ipaddress.IPv4Address(self.values["BRIDGE_IP"])

    def network_name(self, kind: str) -> str:
        return f"wa-{self.account}-{kind}"

    def volume_name(self, kind: str) -> str:
        return f"wa-{self.account}-{kind}"


def parse_config_text(text: str, account: str) -> AccountConfig:
    """Strict KEY=VALUE parser; nothing is expanded, quoted or executed."""
    values: Dict[str, str] = {}
    for number, line in enumerate(text.split("\n"), 1):
        if line.endswith("\r"):
            raise DeployError(f"line {number}: CR line endings are not allowed")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _KEY_LINE_RE.fullmatch(line)
        if not m:
            raise DeployError(f"line {number}: expected KEY=VALUE without spaces, quotes or export")
        key, value = m.groups()
        if key not in SCHEMA:
            raise DeployError(f"line {number}: unknown key {key}")
        if key in values:
            raise DeployError(f"line {number}: duplicate key {key}")
        if not _SAFE_VALUE_RE.fullmatch(value):
            raise DeployError(f"line {number}: {key} contains characters that are not allowed "
                              "(no spaces, quotes, $, `, \\, ;, |, &, <, >, parentheses or wildcards)")
        values[key] = value
    for key, (required, default, check) in SCHEMA.items():
        if key not in values or values[key] == "":
            if required:
                raise DeployError(f"{key} is required")
            values[key] = default
        values[key] = check(key, values[key])
    if values["ACCOUNT_ID"] != account:
        raise DeployError("ACCOUNT_ID does not match the account name of the file")
    cfg = AccountConfig(values)
    _check_config_consistency(cfg)
    return cfg


def _check_config_consistency(cfg: AccountConfig) -> None:
    v = cfg.values
    if v["RUNTIME"] == "podman" and v["DOCKER_ENDPOINT"]:
        raise DeployError("DOCKER_ENDPOINT is only used with RUNTIME=docker (podman uses the user's rootless socket)")
    if v["RUNTIME"] == "docker" and not v["DOCKER_ENDPOINT"]:
        raise DeployError("DOCKER_ENDPOINT is required with RUNTIME=docker (no implicit Docker context)")
    if v["SEND_ALLOWLIST"] and v["SEND_MODE"] != "allowlist":
        raise DeployError("SEND_ALLOWLIST is only allowed with SEND_MODE=allowlist")
    if v["CHAT_ALLOWLIST"] and v["CHAT_SYNC_MODE"] != "allowlist":
        raise DeployError("CHAT_ALLOWLIST is only allowed with CHAT_SYNC_MODE=allowlist")
    backend, egress, ip = cfg.backend, cfg.egress, cfg.bridge_ip
    if backend.overlaps(egress):
        raise DeployError("BACKEND_SUBNET and EGRESS_SUBNET overlap")
    if ip not in backend:
        raise DeployError("BRIDGE_IP must lie inside BACKEND_SUBNET")
    if ip == backend.network_address:
        raise DeployError("BRIDGE_IP must not be the network address of BACKEND_SUBNET")
    if ip == backend.broadcast_address:
        raise DeployError("BRIDGE_IP must not be the broadcast address of BACKEND_SUBNET")
    if ip == gateway_of(backend):
        raise DeployError("BRIDGE_IP must not be the gateway address (first host) of BACKEND_SUBNET")
    for key in ("BRIDGE_IMAGE", "MCP_IMAGE"):
        if _IMAGE_RE.fullmatch(v[key]).group("repo").rsplit("/", 1)[-1] != IMAGE_TITLES[key]:
            raise DeployError(f"{key}: repository name must end in /{IMAGE_TITLES[key]}")
    upload, token = v["UPLOAD_DIR"], v["TOKEN_FILE"]
    if _overlaps(upload, token) or _overlaps(upload, os.path.dirname(token)):
        raise DeployError("UPLOAD_DIR must not contain or be inside the directory of TOKEN_FILE")


def _within(path: str, parent: str) -> bool:
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def _overlaps(a: str, b: str) -> bool:
    return _within(a, b) or _within(b, a)


# --------------------------------------------------------------------------
# Host access (injectable for tests)
# --------------------------------------------------------------------------

@dataclass
class Paths:
    config_dir: Path
    home: Path

    @property
    def accounts_dir(self) -> Path:
        return self.config_dir / "accounts"

    @property
    def run_dir(self) -> Path:
        return self.config_dir / "run"

    def account_file(self, account: str) -> Path:
        return self.accounts_dir / f"{account}.conf"

    @property
    def reserved_file(self) -> Path:
        return self.config_dir / "reserved-networks.conf"


class Host:
    """Real host: commands without a shell and with a minimal environment."""

    def __init__(self, environ: Optional[Dict[str, str]] = None):
        self.environ = dict(os.environ if environ is None else environ)

    def getuid(self) -> int:
        return os.getuid()

    def getgid(self) -> int:
        return os.getgid()

    def lstat(self, path: str) -> os.stat_result:
        return os.lstat(path)

    def listdir(self, path: str) -> List[str]:
        return os.listdir(path)

    def tool_env(self, cfg: Optional[AccountConfig] = None) -> Dict[str, str]:
        env = {"PATH": TOOL_PATH, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
        for key in ("HOME", "XDG_RUNTIME_DIR"):
            if self.environ.get(key):
                env[key] = self.environ[key]
        if cfg is not None and cfg.runtime == "docker":
            env["DOCKER_HOST"] = cfg["DOCKER_ENDPOINT"]
        return env

    def run(self, argv: Sequence[str], cfg: Optional[AccountConfig] = None, timeout: float = 60,
            env: Optional[Dict[str, str]] = None) -> Tuple[int, str]:
        try:
            r = subprocess.run(list(argv), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                               timeout=timeout, env=self.tool_env(cfg) if env is None else env, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise DeployError(f"{os.path.basename(argv[0])} could not be run ({type(exc).__name__})") from None
        return r.returncode, r.stdout

    def exec(self, argv: Sequence[str], env: Dict[str, str], keep_fds: Iterable[int] = ()) -> None:
        for fd in keep_fds:
            os.set_inheritable(fd, True)
        os.execve(argv[0], list(argv), env)

    def run_helper(self, argv: Sequence[str], stdin_fd: int, cfg: Optional[AccountConfig] = None,
                   timeout: float = 600) -> Tuple[int, str]:
        """Run the upload import helper with the opened source as its stdin.

        The helper runs in its own process group, and SIGTERM, SIGINT and SIGHUP
        of the wrapper go to the whole group: `podman unshare` does not forward
        signals (it exits and leaves its child running), so they must reach the
        helper directly. The wrapper then waits for the helper's answer (it
        holds the stdout pipe), after its temporary file was removed."""
        try:
            proc = subprocess.Popen(list(argv), stdin=stdin_fd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    env=self.tool_env(cfg), close_fds=True, start_new_session=True)
        except OSError:
            raise DeployError(f"{os.path.basename(argv[0])} could not be run") from None

        def forward(signum, frame):
            try:
                os.killpg(proc.pid, signum)
            except OSError:
                pass
        forwarded = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
        previous = {sig: signal.signal(sig, forward) for sig in forwarded}
        try:
            try:
                out, _ = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                forward(signal.SIGTERM, None)
                out, _ = proc.communicate(timeout=60)
                # a helper that had already published answers with its outcome
                if out.decode("ascii", "replace").strip() in ("", "interrupted"):
                    raise DeployError("the import took too long and was stopped; nothing was imported") from None
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
        return proc.returncode, out.decode("ascii", "replace")

    def tool(self, name: str) -> str:
        override = self.environ.get(f"WA_DEPLOY_{name.upper()}_CLI")
        path = override or shutil.which(name, path=TOOL_PATH)
        if not path or not os.path.isabs(path) or not os.access(path, os.X_OK):
            raise DeployError(f"{name} is not installed (or WA_DEPLOY_{name.upper()}_CLI is invalid)")
        return path

    def isatty(self) -> bool:
        return os.isatty(0) and os.isatty(1)

    def container_logs(self, argv: Sequence[str], cfg: Optional[AccountConfig], limit: int,
                       timeout: float = 120) -> Optional[bytes]:
        """stdout and stderr of `<engine> logs` (the bridge logs to stderr); None on
        failure or above limit bytes."""
        try:
            r = subprocess.run(list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=timeout, env=self.tool_env(cfg), check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return r.stdout if r.returncode == 0 and len(r.stdout) <= limit else None

    def mountinfo(self) -> str:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as f:
            return f.read(1 << 20)

    def backup_reader_argv(self, cli: str, cid: str) -> List[str]:
        """Starts the created backup reader container attached (stdin and stdout)."""
        return [cli, "start", "--attach", "--interactive", cid]

    def restore_worker_argv(self, cli: str, cid: str) -> List[str]:
        """Starts the created restore worker container attached (stdin and stdout)."""
        return [cli, "start", "--attach", "--interactive", cid]


def resolve_paths(host: Host) -> Paths:
    env = host.environ
    home = env.get("HOME") or ""
    if not os.path.isabs(home):
        raise DeployError("HOME must be set to an absolute path")
    config_dir = env.get("WA_DEPLOY_CONFIG_DIR") or os.path.join(
        env.get("XDG_CONFIG_HOME") or os.path.join(home, ".config"), "whatsapp-mcp-deploy")
    if not os.path.isabs(config_dir):
        raise DeployError("WA_DEPLOY_CONFIG_DIR must be an absolute path")
    return Paths(Path(os.path.normpath(config_dir)), Path(os.path.normpath(home)))


def _check_private_dir(host: Host, path: str, what: str) -> None:
    try:
        st = host.lstat(path)
    except FileNotFoundError:
        raise DeployError(f"{what} does not exist") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise DeployError(f"{what} must be a directory, not a symlink")
    if st.st_uid != host.getuid():
        raise DeployError(f"{what} must be owned by the current user")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise DeployError(f"{what} must not be accessible to group or others (chmod 700)")


def _check_no_symlink_ancestors(host: Host, path: str, what: str) -> None:
    current = "/"
    for part in path.strip("/").split("/")[:-1]:
        current = os.path.join(current, part)
        try:
            st = host.lstat(current)
        except FileNotFoundError:
            raise DeployError(f"{what}: a parent directory does not exist") from None
        if stat.S_ISLNK(st.st_mode):
            raise DeployError(f"{what}: no path component may be a symlink")
        if not stat.S_ISDIR(st.st_mode):
            raise DeployError(f"{what}: a parent path component is not a directory")


def read_private_file(host: Host, path: Path, what: str, max_bytes: int) -> str:
    _check_private_dir(host, str(path.parent), f"directory of {what}")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise DeployError(f"{what} does not exist") from None
    except OSError:
        raise DeployError(f"{what} cannot be opened (symlink or permission)") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise DeployError(f"{what} must be a regular file with one hard link")
        if st.st_uid != host.getuid():
            raise DeployError(f"{what} must be owned by the current user")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise DeployError(f"{what} must not be accessible to group or others (chmod 600)")
        if st.st_size > max_bytes:
            raise DeployError(f"{what} is larger than {max_bytes} bytes")
        data = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        raise DeployError(f"{what} must be ASCII") from None


def load_account(host: Host, paths: Paths, account: str) -> AccountConfig:
    check_account_id(account)
    _check_private_dir(host, str(paths.config_dir), "WA_DEPLOY_CONFIG_DIR")
    text = read_private_file(host, paths.account_file(account), f"account file of {account}", MAX_CONFIG_BYTES)
    try:
        return parse_config_text(text, account)
    except DeployError as exc:
        raise DeployError(f"account {account}: {exc}") from None


def load_other_accounts(host: Host, paths: Paths, account: str) -> List[AccountConfig]:
    """Every other account file; an unreadable or invalid one denies (fail closed)."""
    others = []
    for name in sorted(host.listdir(str(paths.accounts_dir))):
        if not name.endswith(".conf"):
            continue
        other = name[: -len(".conf")]
        if other == account:
            continue
        if not ACCOUNT_RE.fullmatch(other):
            raise DeployError("the accounts directory contains a file with an invalid account name")
        others.append(load_account(host, paths, other))
    return others


def load_reserved_networks(host: Host, paths: Paths) -> List[ipaddress.IPv4Network]:
    """Optional list of networks to keep free (e.g. VPN ranges that are not always routed)."""
    try:
        host.lstat(str(paths.reserved_file))
    except FileNotFoundError:
        return []
    text = read_private_file(host, paths.reserved_file, "reserved-networks.conf", MAX_CONFIG_BYTES)
    nets = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            net = ipaddress.IPv4Network(line, strict=True)
        except ValueError:
            raise DeployError(f"reserved-networks.conf line {number}: not a canonical IPv4 network") from None
        if str(net) != line:
            raise DeployError(f"reserved-networks.conf line {number}: not a canonical IPv4 network")
        nets.append(net)
    return nets


# --------------------------------------------------------------------------
# Runtime inventory (read-only)
# --------------------------------------------------------------------------

@dataclass
class Network:
    name: str
    subnets: List[ipaddress.IPv4Network]
    labels: Dict[str, str]
    internal: bool
    gateways: List[Optional[ipaddress.IPv4Address]] = field(default_factory=list)  # per IPv4 subnet
    dns_enabled: Optional[bool] = None  # None: not reported (Docker) or not a boolean
    ipv6: Optional[bool] = None
    driver: str = ""
    options: Dict[str, str] = field(default_factory=dict)


@dataclass
class Route:
    dst: ipaddress.IPv4Network
    dev: str


@dataclass
class Inventory:
    networks: List[Network] = field(default_factory=list)
    routes: List[Route] = field(default_factory=list)
    accounts: List[AccountConfig] = field(default_factory=list)
    reserved: List[ipaddress.IPv4Network] = field(default_factory=list)


def runtime_cli(host: Host, cfg: AccountConfig) -> str:
    cli = host.tool(cfg.runtime)
    if cfg.runtime == "docker":
        rc, out = host.run([cli, "--version"], cfg)
        if rc != 0 or "podman" in out.lower():
            raise DeployError("docker is the podman wrapper or not working; use RUNTIME=podman")
    return cli


def _json(text: str, what: str):
    try:
        return json.loads(text)
    except ValueError:
        raise DeployError(f"{what}: unexpected output (inventory failed)") from None


def _labels(raw) -> Dict[str, str]:
    if raw is None:
        return {}
    if isinstance(raw, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in raw.items()):
        return dict(raw)
    if isinstance(raw, str):  # docker ps: "k=v,k=v"
        return dict(item.split("=", 1) for item in raw.split(",") if "=" in item) if raw else {}
    raise DeployError("unexpected label format (inventory failed)")


def list_networks(host: Host, cfg: AccountConfig) -> List[Network]:
    cli = runtime_cli(host, cfg)
    rc, out = host.run([cli, "network", "ls", "--format", "{{.Name}}"], cfg)
    if rc != 0:
        raise DeployError("network inventory failed")
    names = [n for n in out.split("\n") if n]
    if any(not _NAME_RE.fullmatch(n) for n in names):
        raise DeployError("network inventory returned an unexpected name")
    if not names:
        return []
    rc, out = host.run([cli, "network", "inspect", *names], cfg)
    if rc != 0:
        raise DeployError("network inspect failed")
    data = _json(out, "network inspect")
    if not isinstance(data, list) or len(data) != len(names):
        raise DeployError("network inspect: unexpected output (inventory failed)")
    nets = []
    for item in data:
        if not isinstance(item, dict):
            raise DeployError("network inspect: unexpected output (inventory failed)")
        if "subnets" in item or "name" in item:  # podman
            name, entries = item.get("name"), item.get("subnets") or []
            subnet_key, gateway_key = "subnet", "gateway"
            labels, internal = _labels(item.get("labels")), bool(item.get("internal"))
            dns, ipv6 = item.get("dns_enabled"), item.get("ipv6_enabled")
            driver, options = item.get("driver"), item.get("options")
        else:  # docker: its embedded DNS cannot be switched off (see docker_engine_problem)
            name, entries = item.get("Name"), (item.get("IPAM") or {}).get("Config") or []
            subnet_key, gateway_key = "Subnet", "Gateway"
            labels, internal = _labels(item.get("Labels")), bool(item.get("Internal"))
            dns, ipv6 = None, item.get("EnableIPv6")
            driver, options = item.get("Driver"), item.get("Options")
        if not isinstance(name, str) or not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            raise DeployError("network inspect: unexpected output (inventory failed)")
        subnets, gateways = [], []
        for entry in entries:
            try:
                net = ipaddress.ip_network(entry.get(subnet_key), strict=False)
            except (TypeError, ValueError):
                raise DeployError("network inspect: unexpected subnet (inventory failed)") from None
            if net.version == 4:
                subnets.append(net)
                try:
                    gateways.append(ipaddress.IPv4Address(entry.get(gateway_key)))
                except (TypeError, ValueError):
                    gateways.append(None)
        nets.append(Network(name, subnets, labels, internal, gateways,
                            dns if isinstance(dns, bool) else None, ipv6 if isinstance(ipv6, bool) else None,
                            driver if isinstance(driver, str) else "", _labels(options)))
    return nets


def list_routes(host: Host) -> List[Route]:
    rc, out = host.run([host.tool("ip"), "-j", "-4", "route", "show", "table", "all"])
    if rc != 0:
        raise DeployError("host route inventory failed")
    data = _json(out, "ip route")
    if not isinstance(data, list):
        raise DeployError("ip route: unexpected output (inventory failed)")
    routes = []
    for item in data:
        dst = item.get("dst") if isinstance(item, dict) else None
        if not isinstance(dst, str):
            raise DeployError("ip route: unexpected output (inventory failed)")
        if dst == "default":
            continue
        try:
            net = ipaddress.IPv4Network(dst, strict=False)
        except ValueError:
            raise DeployError("ip route: unexpected destination (inventory failed)") from None
        if net.prefixlen == 0:
            continue  # a default route is not a conflict
        routes.append(Route(net, str(item.get("dev") or "")))
    return routes


def backend_labels(cfg: AccountConfig) -> Dict[str, str]:
    return {f"{LABEL}.account": cfg.account, f"{LABEL}.network": "backend", f"{LABEL}.managed-by": "init-account"}


def backend_mismatches(net: Network, cfg: AccountConfig) -> List[str]:
    """Properties in which an existing network named like the backend differs from the one init creates.

    The backend is internal and, with Podman, has no DNS service: Compose cannot
    switch off aardvark-dns, which resolves external names for every container on
    the network (stage 07.4d). Docker's embedded DNS cannot be switched off; see
    docker_engine_problem."""
    wrong = []
    if net.labels != backend_labels(cfg):
        wrong.append("labels")
    if net.driver != "bridge":
        wrong.append("driver")
    if net.subnets != [cfg.backend]:
        wrong.append("subnet")
    if net.gateways != [gateway_of(cfg.backend)]:
        wrong.append("gateway")
    if net.internal is not True:
        wrong.append("internal flag")
    if net.ipv6 is not False:
        wrong.append("IPv6")
    if cfg.runtime == "podman":
        if net.dns_enabled is not False:
            wrong.append("DNS")
        if net.options != {"isolate": "true"}:
            wrong.append("options")
    return wrong


def egress_ok(net: Network, cfg: AccountConfig) -> bool:
    expected = {"com.docker.compose.project": cfg.project, f"{LABEL}.account": cfg.account,
                f"{LABEL}.network": "egress"}
    return (all(net.labels.get(k) == v for k, v in expected.items()) and net.subnets == [cfg.egress]
            and not net.internal)


def network_problems(cfg: AccountConfig, inv: Inventory) -> List[str]:
    ours = {"BACKEND_SUBNET": cfg.backend, "EGRESS_SUBNET": cfg.egress}
    problems, own_subnets = [], []
    for net in inv.networks:
        if net.name == cfg.network_name("backend"):
            wrong = backend_mismatches(net, cfg)
            if wrong:
                problems.append(f"runtime network {net.name} exists but does not match this account "
                                f"({', '.join(wrong)}); it is never adopted, changed or removed")
            else:
                own_subnets.extend(net.subnets)
            continue
        if net.name == cfg.network_name("egress"):
            if egress_ok(net, cfg):
                own_subnets.extend(net.subnets)
            else:
                problems.append(f"runtime network {net.name} exists but does not match this account "
                                "(labels, subnet or internal flag); it is never adopted")
            continue
        if net.labels.get(f"{LABEL}.account") == cfg.account:
            problems.append(f"runtime network {net.name} carries this account's label under an unexpected name")
        for key, subnet in ours.items():
            for other in net.subnets:
                if other.overlaps(subnet):
                    problems.append(f"{key} overlaps runtime network {net.name} ({other})")
    for route in inv.routes:
        if route.dst in own_subnets:
            continue  # the route of this account's own, verified network
        for key, subnet in ours.items():
            if route.dst.overlaps(subnet):
                problems.append(f"{key} overlaps host route {route.dst}")
    for other in inv.accounts:
        for key, subnet in ours.items():
            for okey in ("BACKEND_SUBNET", "EGRESS_SUBNET"):
                if subnet.overlaps(ipaddress.IPv4Network(other[okey])):
                    problems.append(f"{key} overlaps {okey} of account {other.account}")
    for net in inv.reserved:
        for key, subnet in ours.items():
            if subnet.overlaps(net):
                problems.append(f"{key} overlaps reserved network {net}")
    return problems


def backend_missing(cfg: AccountConfig, inv: Inventory) -> bool:
    return not any(net.name == cfg.network_name("backend") for net in inv.networks)


def docker_engine_problem(host: Host, cfg: AccountConfig) -> Optional[str]:
    """Docker only: an engine that no longer forwards DNS queries from internal networks."""
    if cfg.runtime != "docker":
        return None
    rc, out = host.run([runtime_cli(host, cfg), "version", "--format", "{{.Server.Version}}"], cfg)
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:[-+~][0-9A-Za-z.+~-]*)?", out.strip()) if rc == 0 else None
    if not m:
        return "the Docker Engine version cannot be determined"
    if tuple(int(x) for x in m.groups()) < DOCKER_MIN_ENGINE:
        return ("Docker Engine older than %d.%d.%d forwards DNS queries from internal networks "
                "(CVE-2024-29018)" % DOCKER_MIN_ENGINE)
    return None


def upload_problems(cfg: AccountConfig, paths: Paths, others: List[AccountConfig]) -> List[str]:
    upload = cfg["UPLOAD_DIR"]
    problems = []
    home = str(paths.home)
    if upload in _NOT_ITSELF or _within(home, upload):
        problems.append("UPLOAD_DIR must not be /, a general system directory, HOME or a parent of HOME")
    if any(_within(upload, tree) for tree in _SYSTEM_TREES):
        problems.append("UPLOAD_DIR must not be inside a system directory")
    for what, path in (("the repository", str(REPO)), ("the deployment configuration directory", str(paths.config_dir)),
                       ("the container storage", os.path.join(home, ".local", "share", "containers"))):
        if _overlaps(upload, path):
            problems.append(f"UPLOAD_DIR must not overlap {what}")
    token_dir = os.path.dirname(cfg["TOKEN_FILE"])
    if token_dir in _NOT_ITSELF or _within(home, token_dir) or any(_within(token_dir, t) for t in _SYSTEM_TREES):
        problems.append("TOKEN_FILE must be in a dedicated directory, not in /, HOME, a parent of HOME "
                        "or a system directory")
    for what, path in (("the repository", str(REPO)), ("the deployment configuration directory", str(paths.config_dir)),
                       ("the container storage", os.path.join(home, ".local", "share", "containers"))):
        if _overlaps(token_dir, path):
            problems.append(f"TOKEN_FILE must not be inside or contain {what}")
    for other in others:
        if _overlaps(upload, other["UPLOAD_DIR"]):
            problems.append(f"UPLOAD_DIR overlaps the upload directory of account {other.account}")
        if other["TOKEN_FILE"] == cfg["TOKEN_FILE"]:
            problems.append(f"TOKEN_FILE is also used by account {other.account}")
    return problems


# --------------------------------------------------------------------------
# UID/GID mapping, volumes, files
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Mapping:
    uid: int        # host UID of container UID 10001
    gid: int
    root_uid: int   # host UID of container root
    root_gid: int
    verified: bool  # False: Docker, assumed identity mapping (no userns-remap)


def parse_id_map(text: str) -> List[Tuple[int, int, int]]:
    entries = []
    for line in text.strip().splitlines():
        parts = line.split()
        if len(parts) != 3 or not all(p.isdigit() for p in parts):
            raise DeployError("unexpected user namespace map")
        entries.append((int(parts[0]), int(parts[1]), int(parts[2])))
    if not entries:
        raise DeployError("empty user namespace map")
    return entries


def map_id(entries: List[Tuple[int, int, int]], cid: int) -> Optional[int]:
    for inside, outside, count in entries:
        if inside <= cid < inside + count:
            return outside + cid - inside
    return None


def id_mapping(host: Host, cfg: AccountConfig) -> Mapping:
    if cfg.runtime == "docker":
        return Mapping(CONTAINER_UID, CONTAINER_GID, 0, 0, False)
    if host.getuid() == 0:
        raise DeployError("RUNTIME=podman must be rootless; do not run the wrapper as root")
    cli = runtime_cli(host, cfg)
    maps = []
    for name in ("uid_map", "gid_map"):
        rc, out = host.run([cli, "unshare", "cat", f"/proc/self/{name}"], cfg)
        if rc != 0:
            raise DeployError("rootless podman user namespace cannot be inspected")
        maps.append(parse_id_map(out))
    uid, gid = map_id(maps[0], CONTAINER_UID), map_id(maps[1], CONTAINER_GID)
    root_uid, root_gid = map_id(maps[0], 0), map_id(maps[1], 0)
    if uid is None or gid is None:
        raise DeployError("container UID/GID 10001 is not mapped in the rootless user namespace (check /etc/subuid)")
    if root_uid != host.getuid() or root_gid != host.getgid():
        raise DeployError("unexpected rootless mapping: container root is not the current user")
    if uid == host.getuid():
        raise DeployError("unexpected rootless mapping: container UID 10001 is the current user")
    return Mapping(uid, gid, root_uid, root_gid, True)


@dataclass
class Volume:
    name: str
    labels: Dict[str, str]
    mountpoint: str


def list_volumes(host: Host, cfg: AccountConfig) -> Dict[str, Optional[Volume]]:
    """This account's volumes by kind (None: missing); foreign or unclear ones deny."""
    cli = runtime_cli(host, cfg)
    rc, out = host.run([cli, "volume", "ls", "--format", "{{.Name}}"], cfg)
    if rc != 0:
        raise DeployError("volume inventory failed")
    names = [n for n in out.split("\n") if n]
    if any(not _NAME_RE.fullmatch(n) for n in names):
        raise DeployError("volume inventory returned an unexpected name")
    result: Dict[str, Optional[Volume]] = {}
    for kind in VOLUME_KINDS:
        name = cfg.volume_name(kind)
        if name not in names:
            result[kind] = None
            continue
        rc, out = host.run([cli, "volume", "inspect", name], cfg)
        data = _json(out, "volume inspect") if rc == 0 else None
        if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
            raise DeployError(f"volume {name} cannot be inspected")
        item = data[0]
        labels = _labels(item.get("Labels"))
        expected = {f"{LABEL}.account": cfg.account, f"{LABEL}.volume": kind, f"{LABEL}.managed-by": "init-account"}
        if any(labels.get(k) != v for k, v in expected.items()):
            raise DeployError(f"volume {name} exists but was not created for this account by init-account; "
                              "it is never adopted or changed")
        mountpoint = item.get("Mountpoint")
        if not isinstance(mountpoint, str) or not os.path.isabs(mountpoint) \
                or os.path.normpath(mountpoint) != mountpoint or not mountpoint.endswith(f"/{name}/_data"):
            raise DeployError(f"volume {name} has an unexpected mountpoint")
        result[kind] = Volume(name, labels, mountpoint)
    return result


def dir_owner_problem(host: Host, path: str, mapping: Mapping, what: str) -> Optional[str]:
    try:
        st = host.lstat(path)
    except FileNotFoundError:
        return f"{what} does not exist"
    except PermissionError:
        return None if not mapping.verified else f"{what} cannot be inspected"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return f"{what} must be a directory, not a symlink"
    if (st.st_uid, st.st_gid) != (mapping.uid, mapping.gid):
        return f"{what} must be owned by container UID/GID 10001 (mapped)"
    if stat.S_IMODE(st.st_mode) != 0o700:
        return f"{what} must have mode 0700"
    return None


def token_file_problem(host: Host, cfg: AccountConfig, mapping: Mapping) -> Optional[str]:
    """Metadata of the provisioned token file (its content is checked by init and the bridge)."""
    path = cfg["TOKEN_FILE"]
    try:
        _check_no_symlink_ancestors(host, path, "TOKEN_FILE")
        _check_private_dir(host, os.path.dirname(path), "directory of TOKEN_FILE")
    except DeployError as exc:
        return str(exc)
    try:
        st = host.lstat(path)
    except FileNotFoundError:
        return "TOKEN_FILE does not exist"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return "TOKEN_FILE must be a regular file, not a symlink"
    if st.st_nlink != 1:
        return "TOKEN_FILE must not have additional hard links"
    if not 0 < st.st_size <= MAX_TOKEN_FILE_BYTES:
        return f"TOKEN_FILE must contain 1 to {MAX_TOKEN_FILE_BYTES} bytes"
    if (st.st_uid, st.st_gid) != (mapping.uid, mapping.gid):
        return "TOKEN_FILE must be owned by container UID/GID 10001 (mapped); run init-account.sh"
    if stat.S_IMODE(st.st_mode) != 0o400:
        return "TOKEN_FILE must have mode 0400"
    return None


def upload_dir_problem(host: Host, cfg: AccountConfig, mapping: Mapping) -> Optional[str]:
    path = cfg["UPLOAD_DIR"]
    try:
        _check_no_symlink_ancestors(host, path, "UPLOAD_DIR")
    except DeployError as exc:
        return str(exc)
    return dir_owner_problem(host, path, mapping, "UPLOAD_DIR")


def check_token_text(raw: str) -> None:
    """The bridge's token rules (config.go validateToken); never echoes the token."""
    problem = token_check.token_problem(raw[:-1] if raw.endswith("\n") else raw)
    if problem:
        raise DeployError(f"TOKEN_FILE: {problem}")


# --------------------------------------------------------------------------
# Token uniqueness across the accounts of this configuration directory
# --------------------------------------------------------------------------

def token_lock(ctx: Context) -> "AccountLock":
    """Short host-wide lock around reading and comparing token files (and the
    owner change of a token file by init). Lock order: _init, then the account
    lock, then this one; nothing else is acquired while it is held, and it is
    never inherited by Compose. "_tokens" cannot be an account id."""
    return AccountLock(ctx, "_tokens", "the token check of another operation is still running; try again",
                       wait=TOKEN_LOCK_WAIT)


def _token_verdict(ctx: Context, accounts: List[AccountConfig]) -> Tuple[List[str], List[Tuple[int, int]]]:
    """Statuses and duplicate pairs of the accounts' token files; tokens never leave
    token_check (helper process under podman unshare, or this process with docker)."""
    host, cfg = ctx.host, ctx.cfg
    paths = [a["TOKEN_FILE"] for a in accounts]
    if cfg.runtime == "docker":
        # no user namespace: only files this user may read can be compared
        return token_check.compare(paths, (host.getuid(), CONTAINER_UID))
    rc, out = host.run([runtime_cli(host, cfg), "unshare", "/usr/bin/python3", "-I", "-B",
                        str(HERE / "token_check.py"), "helper", "0", str(CONTAINER_UID), "--", *paths], cfg)
    if rc != 0:
        raise DeployError("the token check could not be run (podman unshare); token uniqueness cannot be verified")
    try:
        return token_check.parse_verdict(out, len(paths))
    except ValueError:
        raise DeployError("the token check returned an unexpected answer; token uniqueness cannot be verified") \
            from None


def account_initialised(host: Host, cfg: AccountConfig, other: AccountConfig, network_names: List[str]) -> bool:
    """True if any resource init-account creates for the other account exists
    (backend network, a volume, the upload directory); unclear inventories deny."""
    if other.network_name("backend") in network_names:
        return True
    rc, out = host.run([runtime_cli(host, cfg), "volume", "ls", "--format", "{{.Name}}"], cfg)
    if rc != 0:
        raise DeployError("volume inventory failed")
    names = [n for n in out.split("\n") if n]
    if any(other.volume_name(kind) in names for kind in VOLUME_KINDS):
        return True
    try:
        host.lstat(other["UPLOAD_DIR"])
    except FileNotFoundError:
        return False
    except OSError:
        pass  # cannot be inspected: treated as initialised (deny)
    return True


def token_uniqueness_problems(ctx: Context, others: List[AccountConfig], network_names: List[str],
                              locked: bool = False) -> List[str]:
    """Every account of this configuration directory needs its own effective token.
    Problems name only account ids and a fixed reason. A token file that cannot be
    verified denies, except the missing token file of an account that was clearly
    never initialised. locked=True: the caller holds token_lock."""
    cfg = ctx.cfg
    accounts = [cfg, *others]
    if len(accounts) < 2:
        return []
    if any(other.runtime != cfg.runtime for other in others):
        return ["accounts with another RUNTIME share this configuration directory; token uniqueness cannot be "
                "verified"]
    if locked:
        statuses, pairs = _token_verdict(ctx, accounts)
    else:
        with token_lock(ctx):
            statuses, pairs = _token_verdict(ctx, accounts)
    problems = []
    for index, (account, status) in enumerate(zip(accounts, statuses)):
        if status == "ok" or (index == 0 and status == "missing"):  # own missing file: token_file_problem
            continue
        who = "TOKEN_FILE of this account" if index == 0 else f"the token file of account {account.account}"
        if status == "missing":
            if not account_initialised(ctx.host, cfg, account, network_names):
                continue  # never initialised: no token to compare yet
            problems.append(f"{who} does not exist although the account is initialised; token uniqueness "
                            "cannot be verified")
        elif status == "unreadable" and cfg.runtime == "docker":
            problems.append(f"{who} cannot be read by this user; with RUNTIME=docker token uniqueness can only be "
                            "verified by a user who can read every account's token file (see README)")
        else:
            problems.append(f"{who} {token_check.STATUSES[status]}; token uniqueness cannot be verified")
    for i, j in pairs:
        if i == 0:
            problems.append(f"TOKEN_FILE contains the same token as the token file of account {accounts[j].account}; "
                            "every account needs its own token (openssl rand -hex 32)")
        else:
            problems.append(f"accounts {accounts[i].account} and {accounts[j].account} use the same token; "
                            "every account needs its own token (openssl rand -hex 32)")
    return problems


# --------------------------------------------------------------------------
# Images
# --------------------------------------------------------------------------

def normalize_image_id(raw: object) -> Optional[str]:
    """sha256:<64 hex> from an inspect Id/Image field (Podman omits the prefix); None if unexpected."""
    if not isinstance(raw, str):
        return None
    value = raw if raw.startswith("sha256:") else "sha256:" + raw
    return value if _IMAGE_ID_RE.fullmatch(value) else None


def image_problems(host: Host, cfg: AccountConfig) -> List[str]:
    return check_images(host, cfg)[0]


def schema_compat_label() -> str:
    """The schema label of this checkout (testdata/schema_compat.json); raises DeployError."""
    try:
        with open(SCHEMA_COMPAT_FILE, "rb") as f:
            doc = json.loads(f.read(65536).decode("utf-8"))
        label = doc["label"] if doc.get("format") == "whatsapp-mcp-schema-compat" and doc.get("rule_version") == 1 \
            else None
    except (OSError, ValueError, UnicodeDecodeError, AttributeError, KeyError):
        label = None
    if not isinstance(label, str) or not re.fullmatch(r"1:whatsmeow-[0-9]{1,4}-[0-9]{1,4}:messages-[0-9a-f]{64}", label):
        raise DeployError("testdata/schema_compat.json is missing or invalid")
    return label


def check_images(host: Host, cfg: AccountConfig) -> Tuple[List[str], Dict[str, str]]:
    """Problems and the verified image IDs. Labels and ID come from the same inspect
    answer; Compose is then given the ID, so a tag moved afterwards is never used."""
    cli = runtime_cli(host, cfg)
    problems, found, ids = [], {}, {}
    for key in ("BRIDGE_IMAGE", "MCP_IMAGE"):
        rc, out = host.run([cli, "image", "inspect", cfg[key]], cfg)
        if rc != 0:
            problems.append(f"{key} is not present locally (never pulled or built automatically)")
            continue
        data = _json(out, "image inspect")
        if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
            problems.append(f"{key}: unexpected image inspect output")
            continue
        item = data[0]
        labels = _labels(item.get("Labels") or (item.get("Config") or {}).get("Labels"))
        image_id = normalize_image_id(item.get("Id"))
        if image_id is None:
            problems.append(f"{key}: unexpected image ID in inspect output")
            continue
        found[key] = labels
        ids[key] = image_id
        if labels.get("org.opencontainers.image.title") != IMAGE_TITLES[key]:
            problems.append(f"{key} is not a {IMAGE_TITLES[key]} image")
        if (item.get("Os"), item.get("Architecture")) != ("linux", "amd64"):
            problems.append(f"{key} is not built for linux/amd64")
        kind = labels.get(f"{LABEL}.build-kind")
        if kind not in ("release", "dev"):
            problems.append(f"{key} has no build-kind label (not built by build-images.sh)")
        elif kind == "dev" and cfg["ALLOW_DEV_IMAGES"] != "true":
            problems.append(f"{key} is a development image (set ALLOW_DEV_IMAGES=true only for local tests)")
        if labels.get(f"{LABEL}.policy-version") != str(POLICY_VERSION):
            problems.append(f"{key} has no matching policy-version label ({POLICY_VERSION})")
        if labels.get(SCHEMA_LABEL) != schema_compat_label():
            problems.append(f"{key} has no schema-compat label of this checkout (built before stage 07.7d or for "
                            "another database schema)")
        pinned = cfg[f"{key}_ID"]
        if pinned and pinned != image_id:
            problems.append(f"{key} does not have the pinned image ID {key}_ID")
    if len(found) == 2:
        b, m = found["BRIDGE_IMAGE"], found["MCP_IMAGE"]
        for label in ("org.opencontainers.image.revision", f"{LABEL}.context-sha256", f"{LABEL}.build-kind"):
            if not b.get(label) or b.get(label) != m.get(label):
                problems.append(f"bridge and MCP images do not come from the same source state ({label})")
        revision = b.get("org.opencontainers.image.revision", "")
        commit = revision[:-len("-dirty")] if revision.endswith("-dirty") else revision
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            problems.append("image revision label is not a commit id")
        else:
            rc, _ = host.run([host.tool("git"), "-C", str(REPO), "merge-base", "--is-ancestor", MIN_REVISION, commit])
            if rc == 1:
                problems.append("images are older than the minimum released source state (or unrelated to it)")
            elif rc != 0:
                problems.append("image revision cannot be verified against the local repository")
    return problems, ({} if problems else ids)


# --------------------------------------------------------------------------
# Containers
# --------------------------------------------------------------------------

@dataclass
class Container:
    id: str
    service: str
    project: str
    state: str
    labels: Dict[str, str] = field(default_factory=dict)


def list_containers(host: Host, cfg: AccountConfig, filter_arg: str) -> List[Container]:
    cli = runtime_cli(host, cfg)
    if cfg.runtime == "podman":
        rc, out = host.run([cli, "ps", "-a", "--filter", filter_arg, "--format", "json"], cfg)
        data = _json(out, "ps") if rc == 0 else None
    else:
        rc, out = host.run([cli, "ps", "-a", "--no-trunc", "--filter", filter_arg, "--format", "{{json .}}"], cfg)
        data = [_json(line, "ps") for line in out.splitlines() if line.strip()] if rc == 0 else None
    if not isinstance(data, list):
        raise DeployError("container inventory failed")
    result = []
    for item in data:
        if not isinstance(item, dict):
            raise DeployError("container inventory: unexpected output")
        labels = _labels(item.get("Labels"))
        state = item.get("State")
        cid = item.get("Id") or item.get("ID")
        if not isinstance(state, str) or not isinstance(cid, str):
            raise DeployError("container inventory: unexpected output")
        result.append(Container(cid, labels.get("com.docker.compose.service", ""),
                                labels.get("com.docker.compose.project", ""), state.lower(), labels))
    return result


def inspect_container(host: Host, cfg: AccountConfig, cid: str) -> Optional[dict]:
    rc, out = host.run([runtime_cli(host, cfg), "inspect", "--type", "container", cid], cfg)
    data = _json(out, "inspect") if rc == 0 else None
    if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
        return None
    return data[0]


def holds_session(host: Host, cfg: AccountConfig, c: Container) -> bool:
    """Whether a container that mounts the session volume may have it open now or soon.

    Podman reports a container with a restart policy as exited (or stopped)
    between two restarts and never as restarting (stage 07.4d). An exited
    container therefore counts unless it cannot be restarted automatically: no
    restart policy, or stopped explicitly (Podman: State.StoppedByUser, set by
    "podman stop" and by stopping a running container through Compose; Docker:
    not restarting). "always" always counts: Docker restarts it with the daemon,
    podman-restart.service at boot, even after an explicit stop. Unknown states
    and unexpected inspect output count (fail closed)."""
    if c.state in DEAD_STATES:
        return False
    if c.state not in STOPPED_STATES:
        return True
    item = inspect_container(host, cfg, c.id)
    state = item.get("State") if item else None
    host_config = item.get("HostConfig") if item else None
    if not isinstance(state, dict) or not isinstance(host_config, dict):
        return True
    status = state.get("Status")
    if not isinstance(status, str) or status.lower() not in STOPPED_STATES or state.get("Running") is not False:
        return True
    policy = host_config.get("RestartPolicy")
    name = policy.get("Name") if isinstance(policy, dict) else None
    if not isinstance(name, str):
        return True
    if name in ("", "no"):
        return False
    if name == "always":
        return True
    if cfg.runtime == "podman":
        return state.get("StoppedByUser") is not True
    return state.get("Restarting") is not False


def session_users(host: Host, cfg: AccountConfig) -> List[Container]:
    """Every container of this engine that mounts the session volume and may hold it, from any project."""
    return [c for c in list_containers(host, cfg, f"volume={cfg.volume_name('session')}")
            if holds_session(host, cfg, c)]


def container_state(host: Host, cfg: AccountConfig, cid: str) -> Tuple[str, Optional[str]]:
    """Health status and image ID of a container."""
    item = inspect_container(host, cfg, cid)
    if item is None:
        raise DeployError("bridge container cannot be inspected")
    state = item.get("State") or {}
    health = state.get("Health") or state.get("Healthcheck") or {}
    return str(health.get("Status") or "none"), normalize_image_id(item.get("Image"))


def container_health(host: Host, cfg: AccountConfig, cid: str) -> str:
    return container_state(host, cfg, cid)[0]


# --------------------------------------------------------------------------
# Bridge lifecycle (start-bridge never stops, replaces or recreates a container)
# --------------------------------------------------------------------------

# Rootless Podman lists the dropped default capabilities instead of "ALL".
_PODMAN_DEFAULT_CAPS = frozenset({"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "NET_BIND_SERVICE",
                                  "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"})
_STATE_RE = re.compile(r"[a-z]{1,20}")
# Variables Podman and Docker add to every container
_ENGINE_ENV = frozenset({"HOME", "HOSTNAME", "container"})
_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def bridge_containers(host: Host, cfg: AccountConfig) -> List[Container]:
    """Every container of the account's Compose project or with its account label;
    returns the bridge containers. Unclear assignments deny: every container must
    carry both the project and the account label, and a bridge needs consistent
    service, role and one-off labels."""
    found: Dict[str, Container] = {}
    for filter_arg in (f"label=com.docker.compose.project={cfg.project}", f"label={LABEL}.account={cfg.account}"):
        for c in list_containers(host, cfg, filter_arg):
            found[c.id] = c
    bridges = []
    for c in found.values():
        if c.project != cfg.project or c.labels.get(f"{LABEL}.account") != cfg.account:
            raise DeployError("a container has an unclear account assignment (project and account labels "
                              "disagree); nothing was started")
        role = c.labels.get(f"{LABEL}.role")
        if c.service != "bridge" and role != "bridge":
            continue
        if (c.service, role, c.labels.get("com.docker.compose.oneoff")) != ("bridge", "bridge", "False"):
            raise DeployError("a bridge container has contradictory labels; nothing was started")
        bridges.append(c)
    return bridges


def _as_list(value: object) -> Optional[List[str]]:
    if value is None:
        return []
    if isinstance(value, str):  # Podman joins the entrypoint with spaces
        return value.split(" ") if value else []
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return value
    return None


def _options(value: str) -> set:
    return set(value.split(","))


def _env_map(entries: object) -> Optional[Dict[str, str]]:
    if entries is None:
        return {}
    if not isinstance(entries, list):
        return None
    result = {}
    for entry in entries:
        key, sep, value = str(entry).partition("=")
        if not sep or key in result:
            return None
        result[key] = value
    return result


def _seconds(duration: object) -> Optional[int]:
    """Compose duration ("30s", "1m30s") in whole seconds."""
    parts = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", str(duration))
    if not parts or not any(parts.groups()):
        return None
    h, m, s = (int(g or 0) for g in parts.groups())
    return h * 3600 + m * 60 + s


def bridge_config_problems(item: dict, resolved: dict, image_id: str, image_config: dict) -> List[str]:
    """Differences between an existing bridge container and the bridge service as
    Compose resolves it now (verified image ID; image_config is the image's Config).
    Names fields, never values. Unexpected or missing inspect data counts as a
    difference (fail closed)."""
    problems: List[str] = []
    service = resolved["services"]["bridge"]
    config = item.get("Config") if isinstance(item.get("Config"), dict) else {}
    hc = item.get("HostConfig") if isinstance(item.get("HostConfig"), dict) else {}

    def differs(field_name: str, ok: bool) -> None:
        if not ok:
            problems.append(f"the existing bridge container differs in: {field_name}")

    differs("image", normalize_image_id(item.get("Image")) == image_id)
    labels = config.get("Labels") if isinstance(config.get("Labels"), dict) else {}
    differs("labels", all(labels.get(k) == v for k, v in (service.get("labels") or {}).items()))
    differs("user", config.get("User") == service.get("user"))
    # the complete environment: the image's, overridden by the service's, plus only
    # the variables the engine adds itself (values not compared)
    env, image_env = _env_map(config.get("Env")), _env_map(image_config.get("Env"))
    if env is None or image_env is None:
        problems.append("the existing bridge container differs in: environment (unreadable)")
        env, image_env = env or {}, image_env or {}
    expected_env = dict(image_env)
    expected_env.update({k: "" if v is None else str(v) for k, v in (service.get("environment") or {}).items()})
    for key in sorted(set(expected_env) | set(env)):
        if key in _ENGINE_ENV and key not in expected_env:
            continue
        name = key if _ENV_NAME_RE.fullmatch(key) else "(unexpected variable name)"
        differs(f"environment {name}", env.get(key) == expected_env.get(key))
    entrypoint = service.get("entrypoint")
    differs("entrypoint", _as_list(config.get("Entrypoint")) == _as_list(
        image_config.get("Entrypoint") if entrypoint is None else entrypoint))
    want_signal = service.get("stop_signal")
    if want_signal:  # Podman reports the number, Docker the name
        known = signal.Signals.__members__.get(want_signal)
        differs("stop signal", known is not None and str(config.get("StopSignal")) in {want_signal, str(known.value)})
    grace = _seconds(service["stop_grace_period"]) if service.get("stop_grace_period") else None
    differs("stop grace period", grace is not None and config.get("StopTimeout") == grace)
    differs("command", _as_list(config.get("Cmd")) == _as_list(service.get("command")))
    health = config.get("Healthcheck") if isinstance(config.get("Healthcheck"), dict) else {}
    differs("healthcheck", health.get("Test") == (service.get("healthcheck") or {}).get("test"))

    differs("read-only root filesystem", hc.get("ReadonlyRootfs") is True and service.get("read_only") is True)
    differs("privileged", hc.get("Privileged") is False)
    differs("added capabilities", not hc.get("CapAdd"))
    dropped = {str(c).upper().removeprefix("CAP_") for c in (hc.get("CapDrop") or [])}
    differs("dropped capabilities", service.get("cap_drop") == ["ALL"]
            and ("ALL" in dropped or _PODMAN_DEFAULT_CAPS <= dropped))
    differs("no-new-privileges", any(o in ("no-new-privileges", "no-new-privileges:true")
                                     for o in (hc.get("SecurityOpt") or [])))
    differs("init", hc.get("Init") is True and service.get("init") is True)
    differs("pids limit", hc.get("PidsLimit") == service.get("pids_limit"))
    try:
        differs("memory limit", hc.get("Memory") == int(service.get("mem_limit")))
        differs("memory+swap limit", hc.get("MemorySwap") == int(service.get("memswap_limit")))
        differs("cpus", hc.get("NanoCpus") == int(float(service.get("cpus")) * 1_000_000_000))
    except (TypeError, ValueError):
        problems.append("the resolved bridge service has no complete resource limits")
    policy = hc.get("RestartPolicy") if isinstance(hc.get("RestartPolicy"), dict) else {}
    differs("restart policy", (policy.get("Name") or "no") == (service.get("restart") or "no"))
    differs("published ports", not hc.get("PortBindings") and hc.get("PublishAllPorts") is False
            and not service.get("ports"))
    network_names = {resolved["networks"][k]["name"] for k in (service.get("networks") or {})}
    differs("network mode", hc.get("NetworkMode") in ({"bridge", "default"} | network_names))
    for mode in ("PidMode", "IpcMode", "UTSMode", "UsernsMode"):
        value = hc.get(mode)
        differs(mode, isinstance(value, str) and value != "host" and not value.startswith("container:"))
    differs("devices", not hc.get("Devices"))
    log_config = hc.get("LogConfig") if isinstance(hc.get("LogConfig"), dict) else {}
    differs("log driver", log_config.get("Type") == (service.get("logging") or {}).get("driver"))
    tmpfs_expected = dict(t.split(":", 1) for t in service.get("tmpfs") or [])
    tmpfs = hc.get("Tmpfs") if isinstance(hc.get("Tmpfs"), dict) else {}
    differs("tmpfs mounts", set(tmpfs) == set(tmpfs_expected)
            and all(_options(o) <= _options(str(tmpfs[p])) for p, o in tmpfs_expected.items()))
    # Podman does not report sysctls in inspect; Docker does
    if hc.get("Sysctls"):
        differs("sysctls", {k: str(v) for k, v in hc["Sysctls"].items()}
                == {k: str(v) for k, v in (service.get("sysctls") or {}).items()})

    expected_mounts = set()
    for v in service.get("volumes") or []:
        if v.get("type") == "volume":
            expected_mounts.add(("volume", resolved["volumes"][v["source"]]["name"], v["target"], not v.get("read_only")))
        else:
            expected_mounts.add((v.get("type"), v.get("source"), v["target"], not v.get("read_only")))
    for s in service.get("secrets") or []:
        expected_mounts.add(("bind", resolved["secrets"][s["source"]]["file"],
                             "/run/secrets/" + (s.get("target") or s["source"]), False))
    actual_mounts = set()
    for m in item.get("Mounts") or []:
        kind = m.get("Type") if isinstance(m, dict) else None
        if kind == "volume":
            actual_mounts.add(("volume", m.get("Name"), m.get("Destination"), m.get("RW") is True))
        else:
            actual_mounts.add((kind, m.get("Source") if isinstance(m, dict) else None,
                               m.get("Destination") if isinstance(m, dict) else None,
                               isinstance(m, dict) and m.get("RW") is True))
    differs("mounts (volumes, uploads, token)", actual_mounts == expected_mounts)

    networks = (item.get("NetworkSettings") or {}).get("Networks")
    differs("networks", isinstance(networks, dict) and set(networks) == network_names)
    # Podman does not report the static IP of a stopped container; the bind address is
    # checked through WHATSAPP_BRIDGE_HOST above (another IP fails the bridge's listen).
    for key, net in (service.get("networks") or {}).items():
        want = (net or {}).get("ipv4_address")
        actual = ((networks or {}).get(resolved["networks"][key]["name"]) or {}).get("IPAMConfig") or {}
        if want and actual.get("IPv4Address"):
            differs("backend address", actual.get("IPv4Address") == want)
    return problems


def plan_bridge_start(ctx: Context, resolve: Callable[[], dict]) -> str:
    """Under the account lock: "create" when the account has no bridge container,
    "start" for its stopped, unchanged container; anything else is refused."""
    host, cfg = ctx.host, ctx.cfg
    bridges = bridge_containers(host, cfg)
    if len(bridges) > 1:
        raise DeployError("more than one bridge container of this account exists; nothing was started")
    if not bridges:
        return "create"
    c = bridges[0]
    if c.state == "running":
        raise DeployError("the bridge of this account is already running; start-bridge never stops, replaces "
                          "or restarts a container (to restart: stop-bridge, then start-bridge)")
    if c.state not in STOPPED_STATES:
        state = c.state if _STATE_RE.fullmatch(c.state) else "unknown"
        raise DeployError(f"the bridge container is in state {state}; it is never started, replaced or "
                          "removed automatically")
    if holds_session(host, cfg, c):
        raise DeployError("the stopped bridge may be restarted automatically by the engine (restart policy, "
                          "not stopped explicitly); run stop-bridge first")
    item = inspect_container(host, cfg, c.id)
    state = item.get("State") if item else None
    if not isinstance(state, dict) or state.get("Running") is not False:
        raise DeployError("the bridge container cannot be inspected; nothing was started")
    image_id = ctx.image_ids.get("BRIDGE_IMAGE", "")
    rc, out = host.run([runtime_cli(host, cfg), "image", "inspect", image_id], cfg)
    data = _json(out, "image inspect") if rc == 0 else None
    if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
        raise DeployError("the verified bridge image cannot be inspected; nothing was started")
    image_config = data[0].get("Config")
    try:
        problems = bridge_config_problems(item, resolve(), image_id, image_config)
    except (KeyError, TypeError, AttributeError):
        problems = ["the existing bridge container or the resolved configuration cannot be compared"]
    if problems:
        for p in problems:
            eprint(f"error: {p}")
        raise DeployError("the existing bridge container does not match the verified configuration and images; "
                          "an explicit update is required (not automated before stage 07.7); nothing was "
                          "started, changed or removed")
    return "start"


# --------------------------------------------------------------------------
# Checks used by the operations
# --------------------------------------------------------------------------

@dataclass
class Context:
    host: Host
    paths: Paths
    cfg: AccountConfig
    image_ids: Dict[str, str] = field(default_factory=dict)  # filled by full_problems when the images pass


def full_problems(ctx: Context, *, images: bool = True, volumes: bool = True) -> List[str]:
    host, cfg = ctx.host, ctx.cfg
    others = load_other_accounts(host, ctx.paths, cfg.account)
    inv = Inventory(list_networks(host, cfg), list_routes(host), others, load_reserved_networks(host, ctx.paths))
    problems = network_problems(cfg, inv) + upload_problems(cfg, ctx.paths, others)
    if backend_missing(cfg, inv):
        problems.append(f"network {cfg.network_name('backend')} is missing (run init-account.sh; "
                        "Compose never creates it)")
    engine = docker_engine_problem(host, cfg)
    if engine:
        problems.append(engine)
    mapping = id_mapping(host, cfg)
    for problem in (upload_dir_problem(host, cfg, mapping), token_file_problem(host, cfg, mapping)):
        if problem:
            problems.append(problem)
    problems += token_uniqueness_problems(ctx, others, [net.name for net in inv.networks])
    if volumes:
        for kind, vol in list_volumes(host, cfg).items():
            if vol is None:
                problems.append(f"volume {cfg.volume_name(kind)} is missing (run init-account.sh)")
                continue
            problem = dir_owner_problem(host, vol.mountpoint, mapping, f"volume {vol.name}")
            if problem:
                problems.append(problem)
    if images:
        image_problems_found, ctx.image_ids = check_images(host, cfg)
        problems += image_problems_found
    return problems


def require_ok(problems: List[str], what: str) -> None:
    if problems:
        for p in problems:
            eprint(f"error: {p}")
        raise DeployError(f"{what}: {len(problems)} problem(s); nothing was started or changed")


class AccountLock:
    """Serialises lifecycle operations of one account (wrapper only; see README)."""

    def __init__(self, ctx: Context, name: Optional[str] = None,
                 busy: str = "another lifecycle operation of this account is running", wait: float = 0):
        run_dir = ctx.paths.run_dir
        _ensure_private_dir(ctx.host, run_dir)
        self.path = run_dir / f"{name or ctx.cfg.account}.lock"
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(self.fd)
                    self.fd = -1
                    raise DeployError(busy) from None
                time.sleep(0.05)
            except BaseException:
                os.close(self.fd)
                self.fd = -1
                raise

    def release(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self) -> "AccountLock":
        return self

    def __exit__(self, *exc) -> None:
        self.release()


def _ensure_private_dir(host: Host, path: Path) -> None:
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    _check_private_dir(host, str(path), str(path.name) + " directory")


# --------------------------------------------------------------------------
# Compose invocation
# --------------------------------------------------------------------------

def compose_bin(host: Host) -> str:
    raw = host.environ.get("WA_DEPLOY_COMPOSE_BIN") or os.path.join(str(host.environ.get("HOME", "")),
                                                                      DEFAULT_COMPOSE_BIN[2:])
    if not os.path.isabs(raw):
        raise DeployError("WA_DEPLOY_COMPOSE_BIN must be an absolute path")
    try:
        st = os.stat(raw)
    except OSError:
        raise DeployError("Compose client not found (set WA_DEPLOY_COMPOSE_BIN)") from None
    if not stat.S_ISREG(st.st_mode) or not os.access(raw, os.X_OK) or stat.S_IMODE(st.st_mode) & 0o022:
        raise DeployError("Compose client must be an executable file not writable by group or others")
    rc, out = host.run([raw, "version", "--short"])
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)\S*", out.strip()) if rc == 0 else None
    if not m or tuple(int(x) for x in m.groups()) < COMPOSE_MIN_VERSION:
        raise DeployError("Compose client is missing or older than %d.%d.%d" % COMPOSE_MIN_VERSION)
    return raw


def engine_endpoint(host: Host, cfg: AccountConfig, need_engine: bool) -> str:
    if cfg.runtime == "docker":
        if need_engine:
            try:
                st = host.lstat(cfg["DOCKER_ENDPOINT"][len("unix://"):])
            except FileNotFoundError:
                st = None
            if st is None or not stat.S_ISSOCK(st.st_mode):
                raise DeployError("DOCKER_ENDPOINT is not a Unix socket")
        return cfg["DOCKER_ENDPOINT"]
    if host.getuid() == 0:
        raise DeployError("RUNTIME=podman must be rootless; do not run the wrapper as root")
    runtime_dir = host.environ.get("XDG_RUNTIME_DIR") or ""
    if not os.path.isabs(runtime_dir):
        raise DeployError("XDG_RUNTIME_DIR must be set for rootless podman")
    sock = os.path.join(runtime_dir, "podman", "podman.sock")
    if need_engine:
        try:
            st = host.lstat(sock)
        except FileNotFoundError:
            st = None
        if st is None or not stat.S_ISSOCK(st.st_mode) or st.st_uid != host.getuid():
            raise DeployError("the rootless podman socket is not active; start it explicitly with "
                              "'systemctl --user start podman.socket' (compose.sh never starts it)")
    return "unix://" + sock


def compose_environment(ctx: Context, endpoint: str, image_ids: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """With image_ids, Compose gets the verified image IDs instead of the configured tags."""
    cfg = ctx.cfg
    docker_config = ctx.paths.run_dir / "docker-config"
    _ensure_private_dir(ctx.host, ctx.paths.run_dir)
    _ensure_private_dir(ctx.host, docker_config)
    env = {"PATH": TOOL_PATH, "HOME": str(ctx.paths.home), "LANG": "C.UTF-8",
           "DOCKER_HOST": endpoint, "DOCKER_CONFIG": str(docker_config)}
    for key in ("BRIDGE_IMAGE", "MCP_IMAGE", "BACKEND_SUBNET", "EGRESS_SUBNET", "BRIDGE_IP", "UPLOAD_DIR",
                "TOKEN_FILE", "SEND_MODE", "SEND_ALLOWLIST", "CHAT_SYNC_MODE", "CHAT_ALLOWLIST",
                "ALLOW_MONITOR_WRITE", "MCP_TOOL_GROUPS", "LOG_LEVEL", "LOG_FORMAT", "MAX_OPEN_FILES"):
        env[f"WA_{key}"] = cfg[key]
    if image_ids is not None:
        for key in ("BRIDGE_IMAGE", "MCP_IMAGE"):
            if not _IMAGE_ID_RE.fullmatch(image_ids.get(key, "")):
                raise DeployError("the images were not verified; nothing was started")
            env[f"WA_{key}"] = image_ids[key]
    env["WA_ACCOUNT_ID"] = cfg.account
    return env


def compose_base(bin_path: str, cfg: AccountConfig) -> List[str]:
    argv = [bin_path, "--project-name", cfg.project, "--project-directory", str(HERE),
            "--file", str(COMPOSE_FILE)]
    if cfg["SECRET_MOUNT"] == "bind":
        argv += ["--file", str(SECRET_BIND_FILE)]
    return argv + ["--env-file", os.devnull]


OPERATION_ARGS = {
    # start-bridge: "up" only when the account has no bridge container; --no-recreate
    # keeps Compose from replacing one that appeared meanwhile. An existing, stopped
    # and verified container is started with "start", which never creates one.
    "start-bridge": ["up", "--detach", "--no-build", "--pull", "never", "--no-deps", "--no-recreate", "bridge"],
    "start-bridge-existing": ["start", "bridge"],
    "stop-bridge": ["stop", "bridge"],
    "run-mcp": ["--profile", "mcp", "run", "--rm", "--no-deps", "--no-TTY", "--pull", "never", "mcp"],
    "pair": ["--profile", "pairing", "run", "--rm", "--no-deps", "--pull", "never", "bridge-pair"],
}


def redact(resolved: dict) -> dict:
    for service in (resolved.get("services") or {}).values():
        env = service.get("environment") or {}
        for key in ("WHATSAPP_SEND_ALLOWLIST", "WHATSAPP_CHAT_ALLOWLIST"):
            if env.get(key):
                env[key] = "<redacted>"
    return resolved


def run_compose(ctx: Context, operation: str) -> int:
    if operation not in OPERATIONS:
        raise UsageError(f"operation not allowed: {operation}")
    host, cfg = ctx.host, ctx.cfg
    bin_path = compose_bin(host)
    endpoint = engine_endpoint(host, cfg, operation in ENGINE_OPERATIONS)
    env = compose_environment(ctx, endpoint)
    base = compose_base(bin_path, cfg)
    capture = lambda args: host.run(base + args, env=env, timeout=120)  # noqa: E731

    if operation == "config":
        rc, out = capture(["--profile", "mcp", "--profile", "pairing", "config", "--format", "json"])
        if rc != 0:
            raise DeployError("compose config failed")
        print(json.dumps(redact(_json(out, "compose config")), indent=2, sort_keys=True))
        return 0

    if operation == "validate":
        problems = full_problems(ctx)
        rc, _ = capture(["--profile", "mcp", "--profile", "pairing", "config", "--quiet"])
        if rc != 0:
            problems.append("compose config failed")
        require_ok(problems, "validate")
        eprint(f"ok: account {cfg.account} passed all preflight checks")
        return 0

    if operation == "status":
        # health is current only while the container runs; otherwise the engine
        # keeps the last recorded value, shown separately
        for c in list_containers(host, cfg, f"label=com.docker.compose.project={cfg.project}"):
            health, last = "-", "-"
            if c.service == "bridge":
                recorded = container_health(host, cfg, c.id)
                health, last = (recorded, "-") if c.state == "running" else ("-", recorded)
            print(f"{c.service or '?'}\t{c.state}\thealth={health}\tlast-health={last}")
        print(_registry().status_line(sys.modules[__name__], ctx))
        return 0

    def resolve() -> dict:
        """The services as Compose resolves them with the verified image IDs."""
        rc, out = host.run(base + ["config", "--format", "json"], env=compose_environment(ctx, endpoint, ctx.image_ids),
                           timeout=120)
        data = _json(out, "compose config") if rc == 0 else None
        if not isinstance(data, dict):
            raise DeployError("compose config failed; nothing was started")
        return data

    lock = AccountLock(ctx) if operation in ("start-bridge", "stop-bridge", "pair") else None
    try:
        mode = _check_before_start(ctx, operation, resolve)
        if operation in IMAGE_OPERATIONS:
            env = compose_environment(ctx, endpoint, ctx.image_ids)
    except BaseException:
        if lock:
            lock.release()
        raise
    # The lock fd is inherited, so Compose holds it until it ends (pair: the
    # whole interactive session).
    host.exec(base + OPERATION_ARGS[mode or operation], env, keep_fds=[lock.fd] if lock else [])
    return 0  # not reached with the real host


def _check_before_start(ctx: Context, operation: str, resolve: Callable[[], dict]) -> Optional[str]:
    """Checks under the account lock; returns the OPERATION_ARGS key to run."""
    host, cfg = ctx.host, ctx.cfg
    if operation == "start-bridge":
        require_ok(full_problems(ctx), "start-bridge")
        others = [c for c in session_users(host, cfg) if (c.project, c.service) != (cfg.project, "bridge")]
        if others:
            raise DeployError("the session volume is in use by another container (pairing?); not started")
        mode = "start-bridge-existing" if plan_bridge_start(ctx, resolve) == "start" else None
        _registry().guard(sys.modules[__name__], ctx, operation)
        require_recorded_images(ctx)
        return mode
    elif operation == "pair":
        if not host.isatty():
            raise DeployError("pair needs an interactive terminal")
        require_ok(full_problems(ctx), "pair")
        if session_users(host, cfg):
            raise DeployError("the session volume is in use (is the bridge running? stop it first); "
                              "two processes must never open the same session")
        _registry().guard(sys.modules[__name__], ctx, operation)
        require_recorded_images(ctx)
    elif operation == "run-mcp":
        require_ok(full_problems(ctx), "run-mcp")
        bridges = [c for c in list_containers(host, cfg, f"label=com.docker.compose.project={cfg.project}")
                   if c.service == "bridge" and c.state == "running"]
        health, image = container_state(host, cfg, bridges[0].id) if len(bridges) == 1 else ("none", None)
        if health != "healthy":
            raise DeployError("the bridge is not running and healthy; the MCP server is not started "
                              "(start-bridge does not pair; see status)")
        if image is None or image != ctx.image_ids.get("BRIDGE_IMAGE"):
            raise DeployError("the running bridge does not use the verified bridge image; the MCP server is "
                              "not started (stop-bridge, then start-bridge)")
        _registry().guard(sys.modules[__name__], ctx, operation)
        require_recorded_images(ctx)
    return None


def _registry():
    return _load_module("registry")


def require_recorded_images(ctx: Context) -> None:
    """start-bridge, pair and run-mcp use only the image pair of the last update
    or rollback (stage 07.7d): changing the account file alone is never an update.
    Before an account's first update any verified pair is used (as before 07.7d)."""
    registry = _registry()
    try:
        dep = registry.load_deployment(sys.modules[__name__], ctx)
    except registry.RegistryError as exc:
        raise DeployError(f"{exc}; nothing was started") from None
    if dep is not None and dep["current"] != {"bridge": ctx.image_ids.get("BRIDGE_IMAGE"),
                                              "mcp": ctx.image_ids.get("MCP_IMAGE")}:
        raise DeployError("the configured images are not the image pair of the last update or rollback "
                          "(run 'update --plan'); nothing was started")


# --------------------------------------------------------------------------
# Upload import
# --------------------------------------------------------------------------

def protected_dirs(ctx: Context, others: List[AccountConfig]) -> List[str]:
    """Directories a file is never imported from."""
    home = str(ctx.paths.home)
    data_home = ctx.host.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")
    dirs = [str(ctx.paths.config_dir), os.path.join(home, ".local", "share", "containers"),
            os.path.join(data_home, "containers"), str(REPO / "whatsapp-bridge" / "store"),
            str(REPO / "whatsapp-bridge" / "media"), os.path.join(home, ".ssh"), os.path.join(home, ".gnupg"),
            *_SYSTEM_TREES]
    for cfg in (ctx.cfg, *others):
        dirs += [cfg["UPLOAD_DIR"], os.path.dirname(cfg["TOKEN_FILE"])]
    return dirs


# import-upload: the file is visible under its final name, the import is not confirmed
PUBLISHED_EXIT = 3


def run_import_upload(ctx: Context, source: str) -> int:
    """Copy one file into the account's upload directory (no engine socket,
    no container, no session lock; see README, Upload import)."""
    host, cfg, ui = ctx.host, ctx.cfg, upload_import
    if cfg.runtime == "docker" and (host.getuid(), host.getgid()) != (CONTAINER_UID, CONTAINER_GID):
        raise DeployError("import-upload with RUNTIME=docker must run as UID/GID 10001, the owner of UPLOAD_DIR "
                          "(see README, Upload import); nothing was imported")
    others = load_other_accounts(host, ctx.paths, cfg.account)
    mapping = id_mapping(host, cfg)
    problems = upload_problems(cfg, ctx.paths, others)
    problem = upload_dir_problem(host, cfg, mapping)
    if problem:
        problems.append(problem)
    require_ok(problems, "import-upload")
    try:
        if source.endswith("/"):
            raise ui.UploadImportError("the source must be a file")
        name = ui.check_target_name(ui.source_components(source, os.getcwd())[-1])
        src = ui.open_source(source, host.getuid())
        try:
            problem = ui.protected_problem(src, protected_dirs(ctx, others))
            if problem:
                raise ui.UploadImportError(problem)
            if ui.forbidden_content(os.pread(src.fd, 4096, 0)):
                raise ui.UploadImportError(ui.HELPER_ERRORS["forbidden"])
            st = host.lstat(cfg["UPLOAD_DIR"])
            argv = [runtime_cli(host, cfg), "unshare"] if cfg.runtime == "podman" else []
            argv += ["/usr/bin/python3", "-I", "-B", str(HERE / "upload_import.py"), "helper", cfg["UPLOAD_DIR"],
                     str(st.st_dev), str(st.st_ino), name]
            argv += [str(v) for v in (src.dev, src.ino, src.size, src.mtime_ns, src.ctime_ns, ui.MAX_UPLOAD_BYTES,
                                      CONTAINER_UID, CONTAINER_GID)]
            rc, out = host.run_helper(argv, src.fd, cfg)
        finally:
            src.close()
    except ui.UploadImportError as exc:
        raise DeployError(f"{exc}; nothing was imported") from None
    word = out.strip()
    if rc == 0 and word == "ok":
        print(f"{ui.CONTAINER_UPLOAD_DIR}/{name}")
        return 0
    if word in ui.PUBLISHED:
        eprint(f"error: {ui.HELPER_ERRORS[word]}: {ui.CONTAINER_UPLOAD_DIR}/{name} exists; check it before "
               "importing again (see README, Upload import)")
        return PUBLISHED_EXIT
    raise DeployError(ui.HELPER_ERRORS.get(word, "the import helper failed; nothing was imported"))


# --------------------------------------------------------------------------
# Account initialisation
# --------------------------------------------------------------------------

_UNSHARE_SET_OWNER = (
    "import os, stat, sys\n"
    "path, kind, mode, dev, ino = sys.argv[1], sys.argv[2], int(sys.argv[3], 8), int(sys.argv[4]), int(sys.argv[5])\n"
    "flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | (os.O_DIRECTORY if kind == 'dir' else 0)\n"
    "fd = os.open(path, flags)\n"
    "st = os.fstat(fd)\n"
    "ok = (st.st_dev, st.st_ino) == (dev, ino) and (stat.S_ISDIR(st.st_mode) if kind == 'dir' else\n"
    "      stat.S_ISREG(st.st_mode) and st.st_nlink == 1)\n"
    "if not ok:\n"
    "    sys.exit(3)\n"
    "os.fchown(fd, %d, %d)\n"
    "os.fchmod(fd, mode)\n" % (CONTAINER_UID, CONTAINER_GID)
)


def set_owner_in_namespace(host: Host, cfg: AccountConfig, path: str, kind: str, mode: int) -> None:
    """chown to container 10001 inside the rootless user namespace, without following symlinks
    and only for exactly the inode that was checked before."""
    st = host.lstat(path)
    rc, _ = host.run([runtime_cli(host, cfg), "unshare", "/usr/bin/python3", "-I", "-c", _UNSHARE_SET_OWNER,
                      path, kind, "%o" % mode, str(st.st_dev), str(st.st_ino)], cfg)
    if rc != 0:
        raise DeployError(f"ownership of {kind} could not be set")


@dataclass
class Step:
    description: str
    action: Callable[[], None]


def plan_init(ctx: Context) -> Tuple[List[Step], List[str]]:
    """Check everything first; return the steps for missing resources and the problems."""
    host, cfg = ctx.host, ctx.cfg
    others = load_other_accounts(host, ctx.paths, cfg.account)
    inv = Inventory(list_networks(host, cfg), list_routes(host), others, load_reserved_networks(host, ctx.paths))
    problems = network_problems(cfg, inv) + upload_problems(cfg, ctx.paths, others)
    mapping = id_mapping(host, cfg)
    steps: List[Step] = []

    # Backend network: created only if missing; an existing one is verified by
    # network_problems and never changed
    if backend_missing(cfg, inv):
        steps.append(Step(f"create network {cfg.network_name('backend')} (internal, no DNS, "
                          f"{cfg.backend}, gateway {gateway_of(cfg.backend)})",
                          lambda: create_backend_network(ctx)))

    # Upload directory: created only if missing, never changed if present
    upload = cfg["UPLOAD_DIR"]
    try:
        _check_no_symlink_ancestors(host, upload, "UPLOAD_DIR")
        host.lstat(upload)
        problem = dir_owner_problem(host, upload, mapping, "UPLOAD_DIR")
        if problem:
            problems.append(problem + " (existing directories are never changed)")
    except FileNotFoundError:
        try:
            _check_private_dir(host, os.path.dirname(upload), "parent of UPLOAD_DIR")
        except DeployError as exc:
            problems.append(str(exc))

        def make_upload() -> None:
            os.mkdir(upload, 0o700)
            set_owner_in_namespace(host, cfg, upload, "dir", 0o700)
        steps.append(Step("create UPLOAD_DIR (0700, container UID/GID 10001)", make_upload))
    except DeployError as exc:
        problems.append(str(exc))

    # Token file: provided by the operator; only its owner and mode are set.
    # Its token must differ from every other account's (checked now, before any
    # step, and again under the token lock right before the owner is changed).
    network_names = [net.name for net in inv.networks]
    problems += token_uniqueness_problems(ctx, others, network_names)
    token_problem = token_file_problem(host, cfg, mapping)
    if token_problem:
        token = cfg["TOKEN_FILE"]
        try:
            raw = read_private_file(host, Path(token), "TOKEN_FILE", MAX_TOKEN_FILE_BYTES)
            check_token_text(raw)
            del raw

            def provision_token() -> None:
                with token_lock(ctx):
                    duplicate = token_uniqueness_problems(ctx, load_other_accounts(host, ctx.paths, cfg.account),
                                                          network_names, locked=True)
                    if duplicate:
                        raise DeployError("; ".join(duplicate))
                    set_owner_in_namespace(host, cfg, token, "file", 0o400)
            steps.append(Step("set TOKEN_FILE to container UID/GID 10001, mode 0400", provision_token))
        except DeployError as exc:
            problems.append(f"{token_problem}; cannot provision it: {exc}")

    # Volumes: created only if missing; existing ones are verified, never changed
    for kind, vol in list_volumes(host, cfg).items():
        if vol is not None:
            problem = dir_owner_problem(host, vol.mountpoint, mapping, f"volume {vol.name}")
            if problem:
                problems.append(problem + " (existing volumes are never changed)")
            continue
        steps.append(Step(f"create volume {cfg.volume_name(kind)} (0700, container UID/GID 10001)",
                          lambda kind=kind: create_volume(ctx, kind)))
    return steps, problems


def create_backend_network(ctx: Context) -> None:
    host, cfg = ctx.host, ctx.cfg
    name = cfg.network_name("backend")
    argv = [runtime_cli(host, cfg), "network", "create", "--driver", "bridge", "--internal", "--disable-dns",
            "--subnet", str(cfg.backend), "--gateway", str(gateway_of(cfg.backend)), "--opt", "isolate=true"]
    for key, value in sorted(backend_labels(cfg).items()):
        argv += ["--label", f"{key}={value}"]
    rc, _ = host.run(argv + [name], cfg)
    if rc != 0:
        raise DeployError(f"network {name} could not be created (it is never overwritten)")
    nets = [net for net in list_networks(host, cfg) if net.name == name]
    if len(nets) != 1 or backend_mismatches(nets[0], cfg):
        raise DeployError(f"new network {name} does not have the expected properties; it is left in place "
                          "and refused by every operation")


def create_volume(ctx: Context, kind: str) -> None:
    host, cfg = ctx.host, ctx.cfg
    name = cfg.volume_name(kind)
    rc, _ = host.run([runtime_cli(host, cfg), "volume", "create",
                      "--label", f"{LABEL}.account={cfg.account}", "--label", f"{LABEL}.volume={kind}",
                      "--label", f"{LABEL}.managed-by=init-account", name], cfg)
    if rc != 0:
        raise DeployError(f"volume {name} could not be created (it is never overwritten)")
    vol = list_volumes(host, cfg)[kind]
    if vol is None:
        raise DeployError(f"volume {name} is missing after creation")
    st = host.lstat(vol.mountpoint)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != host.getuid() \
            or host.listdir(vol.mountpoint):
        raise DeployError(f"new volume {name} is not an empty directory of container root; not changed")
    set_owner_in_namespace(host, cfg, vol.mountpoint, "dir", 0o700)


DOCKER_ADMIN_STEPS = """\
RUNTIME=docker: init-account.sh makes no changes. An administrator provisions
the account once (as root, outside the regular non-root operation):
  docker network create --driver bridge --internal --subnet {subnet} --gateway {gateway} \\
         --label {L}.account={a} --label {L}.network=backend \\
         --label {L}.managed-by=init-account wa-{a}-backend
  docker volume create --label {L}.account={a} --label {L}.volume=<kind> \\
         --label {L}.managed-by=init-account wa-{a}-<kind>   # session, messages, downloads
  chown 10001:10001 <mountpoint of each new, empty volume>; chmod 0700 <mountpoint>
  install -d -o 10001 -g 10001 -m 0700 <UPLOAD_DIR>
  chown 10001:10001 <TOKEN_FILE>; chmod 0400 <TOKEN_FILE>
Then run: deploy/compose.sh {a} validate
"""


def run_init(ctx: Context, plan_only: bool) -> int:
    # One initialisation at a time on this host: the network and route inventory
    # stays valid until the backend network is created.
    # "_init" cannot collide with an account lock ("_" is not allowed in account ids).
    with AccountLock(ctx, "_init", "another account initialisation is running"), AccountLock(ctx):
        return _run_init_locked(ctx, plan_only)


def _run_init_locked(ctx: Context, plan_only: bool) -> int:
    cfg = ctx.cfg
    if cfg.runtime == "docker":
        print(DOCKER_ADMIN_STEPS.format(L=LABEL, a=cfg.account, subnet=cfg.backend, gateway=gateway_of(cfg.backend)),
              end="")
        return 0
    steps, problems = plan_init(ctx)
    require_ok(problems, "init")
    if not steps:
        print(f"account {cfg.account}: already initialised, nothing to do")
    for step in steps:
        print(("plan: " if plan_only else "do:   ") + step.description)
    if plan_only:
        print("plan only: no changes made")
        return 0
    done = []
    for step in steps:
        try:
            step.action()
        except Exception as exc:
            eprint(f"error: {step.description}: {exc if isinstance(exc, DeployError) else type(exc).__name__}")
            eprint("completed steps (left in place, nothing is removed automatically):")
            for d in done:
                eprint(f"  {d}")
            eprint("partially created resources may remain; see README (Account initialisation)")
            return 1
        done.append(step.description)
    mapping = id_mapping(ctx.host, cfg)
    final = [p for p in (upload_dir_problem(ctx.host, cfg, mapping), token_file_problem(ctx.host, cfg, mapping)) if p]
    networks = list_networks(ctx.host, cfg)
    backend = [net for net in networks if net.name == cfg.network_name("backend")]
    if len(backend) != 1 or backend_mismatches(backend[0], cfg):
        final.append(f"network {cfg.network_name('backend')} is missing or does not match")
    final += token_uniqueness_problems(ctx, load_other_accounts(ctx.host, ctx.paths, cfg.account),
                                       [net.name for net in networks])
    for kind, vol in list_volumes(ctx.host, cfg).items():
        problem = "volume missing" if vol is None else dir_owner_problem(ctx.host, vol.mountpoint, mapping, vol.name)
        if problem:
            final.append(problem)
    require_ok(final, "init final check")
    print(f"account {cfg.account}: {'initialised and ' if steps else ''}verified")
    return 0


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

USAGE = ("usage: preflight.py compose <account> <operation> | preflight.py init <account> [--plan] | "
         "preflight.py import-upload <account> <file> | "
         "preflight.py backup <account> [--plan] [--include-downloads] | "
         "preflight.py restore <account> --plan DIR | --stage DIR --identity FILE | --activate ID "
         "[--compare-identity] | --status ID | "
         "preflight.py session <account> --status | --register | --retire ID | "
         "preflight.py update <account> --plan | --apply | --resolve ID | "
         "preflight.py rollback <account> --plan | --apply")
BACKUP_FLAGS = ("--plan", "--include-downloads")


def _restore_args(args: List[str]) -> Optional[Tuple[str, str, Optional[str], bool]]:
    """(action, value, identity, compare_identity) of the fixed restore forms; None otherwise."""
    if len(args) == 2 and args[0] in ("--plan", "--activate", "--status"):
        return args[0], args[1], None, False
    if len(args) == 3 and args[0] == "--activate" and args[2] == "--compare-identity":
        return args[0], args[1], None, True
    if len(args) == 4 and args[0] == "--stage" and args[2] == "--identity":
        return args[0], args[1], args[3], False
    return None


def main(argv: Sequence[str], host: Optional[Host] = None) -> int:
    host = host or Host()
    try:
        if len(argv) == 3 and argv[0] == "compose":
            account, operation = argv[1], argv[2]
            check_account_id(account)
            if operation not in OPERATIONS:
                raise UsageError(f"operation not allowed: {operation} (allowed: {', '.join(OPERATIONS)})")
            paths = resolve_paths(host)
            return run_compose(Context(host, paths, load_account(host, paths, account)), operation)
        if len(argv) in (2, 3) and argv[0] == "init" and (len(argv) == 2 or argv[2] == "--plan"):
            check_account_id(argv[1])
            paths = resolve_paths(host)
            return run_init(Context(host, paths, load_account(host, paths, argv[1])), len(argv) == 3)
        if len(argv) == 3 and argv[0] == "import-upload":
            check_account_id(argv[1])
            paths = resolve_paths(host)
            return run_import_upload(Context(host, paths, load_account(host, paths, argv[1])), argv[2])
        if 2 <= len(argv) <= 4 and argv[0] == "backup":
            flags = list(argv[2:])
            if len(set(flags)) != len(flags) or not set(flags) <= set(BACKUP_FLAGS):
                raise UsageError(USAGE)
            check_account_id(argv[1])
            paths = resolve_paths(host)
            backup = _load_module("backup")
            return backup.run(sys.modules[__name__], Context(host, paths, load_account(host, paths, argv[1])),
                              plan="--plan" in flags, include_downloads="--include-downloads" in flags)
        if len(argv) >= 2 and argv[0] == "restore":
            parsed = _restore_args(list(argv[2:]))
            if parsed is None:
                raise UsageError(USAGE)
            check_account_id(argv[1])
            paths = resolve_paths(host)
            restore = _load_module("restore")
            action, value, identity, compare = parsed
            return restore.run(sys.modules[__name__], Context(host, paths, load_account(host, paths, argv[1])),
                               action, value, identity, compare)
        if len(argv) in (3, 4) and argv[0] == "session" and (
                (len(argv) == 3 and argv[2] in ("--status", "--register")) or (len(argv) == 4 and argv[2] == "--retire")):
            check_account_id(argv[1])
            paths = resolve_paths(host)
            return _registry().run_session(sys.modules[__name__],
                                           Context(host, paths, load_account(host, paths, argv[1])),
                                           argv[2], argv[3] if len(argv) == 4 else None)
        if len(argv) in (3, 4) and argv[0] in ("update", "rollback") and (
                (len(argv) == 3 and argv[2] in ("--plan", "--apply"))
                or (len(argv) == 4 and argv[0] == "update" and argv[2] == "--resolve")):
            check_account_id(argv[1])
            paths = resolve_paths(host)
            return _load_module("update").run(sys.modules[__name__],
                                              Context(host, paths, load_account(host, paths, argv[1])),
                                              argv[0], argv[2], argv[3] if len(argv) == 4 else None)
        raise UsageError(USAGE)
    except DeployError as exc:
        eprint(f"error: {exc}")
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
