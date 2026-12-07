"""Privacy-preserving logging for the MCP server.

- Logs go to stderr only; stdout carries the MCP stdio protocol.
- Every entry has an ISO-8601 time, level, component and a stable event name;
  fields are passed explicitly by our code and never contain message
  contents, phone numbers, names, JIDs, message IDs, tokens or file paths.
- Records of third-party loggers (MCP SDK, urllib3, ...) are reduced to the
  logger name and, if present, the exception type. Their message text and
  tracebacks are dropped, because they may embed request data.
- Values are escaped, so control characters cannot forge log lines.
"""

import datetime
import json
import logging
import re
import sys
from typing import Any, Optional

from config import LogConfig

COMPONENT = "mcp-server"
LOGGER_NAME = "whatsapp_mcp"
_EVENT_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,63}")
_PLAIN_VALUE = re.compile(r"[A-Za-z0-9_.:/+\-]*")
_LEVEL_NAMES = {logging.DEBUG: "DEBUG", logging.INFO: "INFO", logging.WARNING: "WARN", logging.ERROR: "ERROR", logging.CRITICAL: "ERROR"}

_logger = logging.getLogger(LOGGER_NAME)


def log_event(level: int, event: str, **fields: Any) -> None:
    """Log a stable event name with explicitly chosen, non-personal fields."""
    _logger.log(level, event, extra={"wa_fields": fields})


def _safe_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:200]


class SafeFormatter(logging.Formatter):
    def __init__(self, json_format: bool, tz: datetime.tzinfo):
        super().__init__()
        self.json_format = json_format
        self.tz = tz

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "time": datetime.datetime.fromtimestamp(record.created, self.tz).isoformat(timespec="milliseconds"),
            "level": _LEVEL_NAMES.get(record.levelno, "INFO"),
            "component": COMPONENT,
        }
        if record.name == LOGGER_NAME or record.name.startswith(LOGGER_NAME + "."):
            event = record.msg if isinstance(record.msg, str) and _EVENT_PATTERN.fullmatch(record.msg) else "invalid_event"
            entry["event"] = event
            for key, value in (getattr(record, "wa_fields", None) or {}).items():
                if isinstance(key, str) and _EVENT_PATTERN.fullmatch(key) and key not in entry:
                    entry[key] = _safe_value(value)
        else:
            entry["event"] = "library_log"
            entry["logger"] = record.name if re.fullmatch(r"[A-Za-z0-9_.\-]{1,100}", record.name) else "invalid"
            if record.exc_info and record.exc_info[0] is not None:
                entry["exception_type"] = record.exc_info[0].__name__
        if self.json_format:
            return json.dumps(entry, ensure_ascii=True, separators=(",", ":"))
        return " ".join(f"{k}={self._text_value(v)}" for k, v in entry.items())

    @staticmethod
    def _text_value(value: Any) -> str:
        if isinstance(value, bool):
            return "true" if value else "false"
        if value is None:
            return "null"
        text = str(value)
        if isinstance(value, (int, float)) or _PLAIN_VALUE.fullmatch(text):
            return text
        return json.dumps(text, ensure_ascii=True)


def configure_logging(cfg: LogConfig, stream: Optional[Any] = None) -> logging.Handler:
    """Install the single stderr handler on the root logger (replacing others)."""
    handler = logging.StreamHandler(stream if stream is not None else sys.stderr)
    handler.setFormatter(SafeFormatter(cfg.json, cfg.tz))
    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(cfg.level)
    # Third-party request logging is noise below WARN unless DEBUG is requested.
    third_party_level = cfg.level if cfg.level <= logging.DEBUG else max(cfg.level, logging.WARNING)
    for name in ("mcp", "urllib3", "httpx", "asyncio"):
        logging.getLogger(name).setLevel(third_party_level)
    logging.captureWarnings(True)
    if cfg.tz_fallback:
        log_event(logging.WARNING, "log_timezone_fallback", timezone="UTC")
    return handler
