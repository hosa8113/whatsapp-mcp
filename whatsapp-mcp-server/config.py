"""Configuration for the WhatsApp MCP server.

All values come from environment variables. Nothing here performs network or
filesystem access, so importing this module has no side effects. Error
messages name variables but never include their values.
"""

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Optional
from urllib.parse import urlsplit

ENV_BRIDGE_URL = "WHATSAPP_BRIDGE_URL"
ENV_BRIDGE_TOKEN = "WHATSAPP_BRIDGE_TOKEN"
ENV_MESSAGES_DB = "WHATSAPP_MESSAGES_DB"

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
