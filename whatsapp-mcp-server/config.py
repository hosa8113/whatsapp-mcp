"""Configuration for the WhatsApp MCP server.

All values come from environment variables. Nothing here performs network or
filesystem access, so importing this module has no side effects. Error
messages name variables but never include their values.
"""

import hashlib
import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Mapping, Optional, Tuple
from urllib.parse import urlsplit

ENV_BRIDGE_URL = "WHATSAPP_BRIDGE_URL"
ENV_BRIDGE_TOKEN = "WHATSAPP_BRIDGE_TOKEN"
ENV_MESSAGES_DB = "WHATSAPP_MESSAGES_DB"
ENV_CHAT_SYNC_MODE = "WHATSAPP_CHAT_SYNC_MODE"
ENV_CHAT_ALLOWLIST = "WHATSAPP_CHAT_ALLOWLIST"
ENV_ALLOW_MONITOR_WRITE = "WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE"
ENV_TOOL_GROUPS = "WHATSAPP_MCP_TOOL_GROUPS"

SYNC_MODES = ("none", "allowlist", "all")
# WHATSAPP_SEND_MODE is configured on the bridge only; the MCP server reads it
# from GET /api/policy to decide whether send tools are offered.
SEND_MODES = ("none", "allowlist", "all")
TOOL_GROUP_NAMES = ("read", "send", "media", "admin")
# Groups whose tools call the bridge REST API and therefore need the token.
# "read" needs it too: every data access first verifies GET /api/policy.
BRIDGE_TOOL_GROUPS = frozenset(TOOL_GROUP_NAMES)

# Must match policySemanticsVersion and the fingerprint definition in
# whatsapp-bridge/sync_policy.go. Version 2 added send_mode and
# send_allowlist_fingerprint (whatsapp-bridge/send_policy.go).
POLICY_VERSION = 2
_ALLOWLIST_FINGERPRINT_DOMAIN = "whatsapp-mcp/chat-allowlist/v1\n"

# Mirrors parseChatJID in whatsapp-bridge/sync_policy.go (shared test vectors
# in testdata/sync_policy_vectors.json keep both in sync).
_CHAT_JID_PATTERN = re.compile(
    r"(?:[0-9]+@(?:s\.whatsapp\.net|lid|newsletter)|[0-9]+(?:-[0-9]+)?@g\.us)"
)

DEFAULT_BRIDGE_URL = "http://127.0.0.1:8080"

# Repository root (parent of whatsapp-mcp-server/), independent of the CWD.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MESSAGES_DB = PROJECT_ROOT / "whatsapp-bridge" / "store" / "messages.db"

MIN_TOKEN_LENGTH = 32
MIN_TOKEN_DISTINCT_CHARS = 8
# RFC 6750 b64token; must match the bridge's validation.
_TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9\-._~+/]+=*$")
_INSECURE_TOKEN_MARKERS = (
    "changeme", "change_me", "change-me",
    "replaceme", "replace_me", "replace-me",
    "example", "placeholder",
    "your_token", "your-token", "yourtoken",
)


class ConfigError(ValueError):
    """Raised for invalid configuration. Messages never contain secret values."""


@dataclass(frozen=True)
class BridgeSettings:
    base_url: str
    token: str = field(repr=False)


def validate_bridge_url(raw: str) -> str:
    """Validate the bridge base URL and return it without a trailing slash."""
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        raise ConfigError(f"{ENV_BRIDGE_URL} is not a valid URL") from None

    if parts.scheme not in ("http", "https"):
        raise ConfigError(f"{ENV_BRIDGE_URL} must use http or https")
    if not parts.hostname:
        raise ConfigError(f"{ENV_BRIDGE_URL} must contain a host")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ConfigError(f"{ENV_BRIDGE_URL} must not contain credentials")
    if parts.query or "?" in raw:
        raise ConfigError(f"{ENV_BRIDGE_URL} must not contain query parameters")
    if parts.fragment or "#" in raw:
        raise ConfigError(f"{ENV_BRIDGE_URL} must not contain a fragment")
    if parts.path not in ("", "/"):
        raise ConfigError(f"{ENV_BRIDGE_URL} must not contain a path")
    if port == 0:
        raise ConfigError(f"{ENV_BRIDGE_URL} has an invalid port")
    if parts.scheme == "http" and not is_loopback_host(parts.hostname):
        raise ConfigError(
            f"{ENV_BRIDGE_URL}: unencrypted http is only allowed for loopback hosts"
        )
    return f"{parts.scheme}://{parts.netloc}"


def validate_token(token: Optional[str]) -> str:
    if not token:
        raise ConfigError(f"{ENV_BRIDGE_TOKEN} is required (generate one with: openssl rand -hex 32)")
    if len(token) < MIN_TOKEN_LENGTH:
        raise ConfigError(f"{ENV_BRIDGE_TOKEN} must be at least {MIN_TOKEN_LENGTH} characters long")
    if not _TOKEN_PATTERN.match(token) or token != token.strip() or "\n" in token:
        raise ConfigError(f"{ENV_BRIDGE_TOKEN} contains invalid characters")
    lower = token.lower()
    if any(marker in lower for marker in _INSECURE_TOKEN_MARKERS):
        raise ConfigError(f"{ENV_BRIDGE_TOKEN} looks like a placeholder value; generate a random token")
    if len(set(token)) < MIN_TOKEN_DISTINCT_CHARS:
        raise ConfigError(f"{ENV_BRIDGE_TOKEN} has too little variety; generate a random token")
    return token


def is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def load_bridge_settings(env: Optional[Mapping[str, str]] = None) -> BridgeSettings:
    """Load and validate everything needed to call the bridge REST API."""
    env = os.environ if env is None else env
    base_url = validate_bridge_url(env.get(ENV_BRIDGE_URL) or DEFAULT_BRIDGE_URL)
    token = validate_token(env.get(ENV_BRIDGE_TOKEN))
    return BridgeSettings(base_url=base_url, token=token)


@dataclass(frozen=True)
class SyncPolicy:
    """Storage/read policy, identical to SyncPolicy in the Go bridge.

    none:      no chat is accessible
    all:       every chat is accessible
    allowlist: chat must be in the static allowlist and, if monitor writes
               are enabled, also in the bridge's monitored_jids table
    """

    mode: str
    static: frozenset = frozenset()
    allow_monitor_write: bool = False

    def allows(self, chat_jid: str, dynamic: Optional[Callable[[str], bool]]) -> bool:
        if self.mode == "all":
            return True
        if self.mode != "allowlist" or chat_jid not in self.static:
            return False
        if not self.allow_monitor_write:
            return True
        if dynamic is None:
            return False
        try:
            return bool(dynamic(chat_jid))
        except Exception:
            return False

    def allowed_set(self, dynamic_entries: Optional[Iterable[str]]) -> Optional[frozenset]:
        """Return the accessible chat JIDs, or None if all chats are accessible.

        dynamic_entries=None means the dynamic table could not be read.
        """
        if self.mode == "all":
            return None
        if self.mode != "allowlist":
            return frozenset()
        if not self.allow_monitor_write:
            return self.static
        if dynamic_entries is None:
            return frozenset()
        return self.static & frozenset(dynamic_entries)

    def allowlist_fingerprint(self) -> str:
        """Same value as SyncPolicy.AllowlistFingerprint in the bridge.

        Detects a differing allowlist; it is not an anonymisation of the JIDs
        and must not be logged.
        """
        data = _ALLOWLIST_FINGERPRINT_DOMAIN + "\n".join(sorted(self.static))
        return "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()


def parse_chat_jid(raw: str) -> str:
    if not raw or not _CHAT_JID_PATTERN.fullmatch(raw):
        raise ConfigError("not a valid chat JID")
    return raw


def load_sync_policy(env: Optional[Mapping[str, str]] = None) -> SyncPolicy:
    env = os.environ if env is None else env
    mode = env.get(ENV_CHAT_SYNC_MODE, "") or "none"
    if mode not in SYNC_MODES:
        raise ConfigError(f"{ENV_CHAT_SYNC_MODE} must be one of: none, allowlist, all")

    raw_list = env.get(ENV_CHAT_ALLOWLIST, "")
    static = set()
    if raw_list.strip():
        for i, item in enumerate(raw_list.split(","), start=1):
            try:
                static.add(parse_chat_jid(item.strip()))
            except ConfigError:
                raise ConfigError(f"{ENV_CHAT_ALLOWLIST} entry #{i} is not a valid chat JID") from None
    if mode == "all" and static:
        raise ConfigError(f"{ENV_CHAT_ALLOWLIST} must be empty when {ENV_CHAT_SYNC_MODE}=all")

    write_raw = env.get(ENV_ALLOW_MONITOR_WRITE, "")
    if write_raw not in ("", "true", "false"):
        raise ConfigError(f"{ENV_ALLOW_MONITOR_WRITE} must be true or false")

    return SyncPolicy(mode=mode, static=frozenset(static), allow_monitor_write=write_raw == "true")


def load_tool_groups(env: Optional[Mapping[str, str]] = None) -> Tuple[str, ...]:
    """Return the enabled MCP tool groups in canonical order.

    Unset or empty means no groups. There is no wildcard or implicit "all".
    """
    env = os.environ if env is None else env
    raw = env.get(ENV_TOOL_GROUPS, "")
    if not raw.strip():
        return ()
    groups = set()
    for item in raw.split(","):
        name = item.strip()
        if name not in TOOL_GROUP_NAMES:
            raise ConfigError(f"{ENV_TOOL_GROUPS} contains an unknown group (allowed: read, send, media, admin)")
        groups.add(name)
    return tuple(g for g in TOOL_GROUP_NAMES if g in groups)


ENV_LOG_LEVEL = "WHATSAPP_LOG_LEVEL"
ENV_LOG_FORMAT = "WHATSAPP_LOG_FORMAT"
ENV_LOG_TIMEZONE = "WHATSAPP_LOG_TIMEZONE"
DEFAULT_LOG_TIMEZONE = "Europe/Zurich"
_LOG_LEVELS = {"DEBUG": 10, "INFO": 20, "WARN": 30, "ERROR": 40}


@dataclass(frozen=True)
class LogConfig:
    level: int
    json: bool
    tz: object  # tzinfo
    tz_name: str
    tz_fallback: bool  # requested zone unavailable (no tzdata), UTC used


def load_log_config(env: Optional[Mapping[str, str]] = None) -> LogConfig:
    """Same values as the bridge: WHATSAPP_LOG_LEVEL DEBUG|INFO|WARN|ERROR,
    WHATSAPP_LOG_FORMAT text|json, WHATSAPP_LOG_TIMEZONE (IANA, default Europe/Zurich)."""
    import datetime
    import zoneinfo

    env = os.environ if env is None else env
    level_raw = env.get(ENV_LOG_LEVEL, "") or "INFO"
    if level_raw not in _LOG_LEVELS:
        raise ConfigError(f"{ENV_LOG_LEVEL} must be one of: DEBUG, INFO, WARN, ERROR")
    format_raw = env.get(ENV_LOG_FORMAT, "") or "text"
    if format_raw not in ("text", "json"):
        raise ConfigError(f"{ENV_LOG_FORMAT} must be text or json")

    tz_name = env.get(ENV_LOG_TIMEZONE, "") or DEFAULT_LOG_TIMEZONE
    if tz_name.lower() == "local" or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_+\-]*(/[A-Za-z0-9_+\-]+)*", tz_name):
        raise ConfigError(f"{ENV_LOG_TIMEZONE} must be an IANA time zone such as Europe/Zurich or UTC")
    if tz_name == "UTC":
        return LogConfig(_LOG_LEVELS[level_raw], format_raw == "json", datetime.timezone.utc, "UTC", False)
    try:
        tz = zoneinfo.ZoneInfo(tz_name)
        return LogConfig(_LOG_LEVELS[level_raw], format_raw == "json", tz, tz_name, False)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        pass
    # Without any tzdata on the system the zone cannot be checked: fall back to UTC.
    if not zoneinfo.available_timezones():
        return LogConfig(_LOG_LEVELS[level_raw], format_raw == "json", datetime.timezone.utc, "UTC", True)
    raise ConfigError(f"{ENV_LOG_TIMEZONE} must be an IANA time zone such as Europe/Zurich or UTC")


ENV_MEDIA_UPLOAD_DIR = "WHATSAPP_MEDIA_UPLOAD_DIR"
ENV_MEDIA_MAX_UPLOAD_BYTES = "WHATSAPP_MEDIA_MAX_UPLOAD_BYTES"
DEFAULT_MEDIA_UPLOAD_DIR = PROJECT_ROOT / "whatsapp-bridge" / "media" / "uploads"
# Same default and upper bound as the bridge (whatsapp-bridge/runtime_dirs.go)
DEFAULT_MAX_MEDIA_BYTES = 64 << 20
MAX_MAX_MEDIA_BYTES = 1 << 30


def resolve_media_upload_dir(env: Optional[Mapping[str, str]] = None) -> str:
    """Absolute upload directory; relative paths are resolved against the repository root.

    Symlinks are not resolved here: the directory itself must not be a symlink.
    """
    env = os.environ if env is None else env
    raw = env.get(ENV_MEDIA_UPLOAD_DIR)
    if not raw:
        return str(DEFAULT_MEDIA_UPLOAD_DIR)
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ConfigError(f"{ENV_MEDIA_UPLOAD_DIR} contains control characters")
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    path = Path(os.path.normpath(path))
    if path.parent == path:
        raise ConfigError(f"{ENV_MEDIA_UPLOAD_DIR} must not be a filesystem root")
    return str(path)


def load_max_upload_bytes(env: Optional[Mapping[str, str]] = None) -> int:
    env = os.environ if env is None else env
    raw = env.get(ENV_MEDIA_MAX_UPLOAD_BYTES, "")
    if not raw:
        return DEFAULT_MAX_MEDIA_BYTES
    if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= MAX_MAX_MEDIA_BYTES:
        raise ConfigError(f"{ENV_MEDIA_MAX_UPLOAD_BYTES} must be an integer between 1 and {MAX_MAX_MEDIA_BYTES} (bytes)")
    return int(raw)


def resolve_messages_db_path(env: Optional[Mapping[str, str]] = None) -> str:
    """Return the absolute path of the message database.

    Relative paths are resolved against the repository root, not the CWD.
    """
    env = os.environ if env is None else env
    raw = env.get(ENV_MESSAGES_DB)
    if not raw:
        return str(DEFAULT_MESSAGES_DB)
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return str(path.resolve())
