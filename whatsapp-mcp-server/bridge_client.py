"""Single entry point for all HTTP calls from the MCP server to the Go bridge.

- Every request carries "Authorization: Bearer <token>" and only goes to the
  configured bridge base URL plus a fixed API path.
- The bridge generates a random X-Request-ID for every request and returns
  it; that ID is logged here for correlation with the bridge logs. No ID is
  sent: the bridge would ignore it. Only metadata (ID, method, route, status,
  duration) is logged.
- Redirects are never followed, so the header cannot leak to another host.
- trust_env is disabled: proxy variables and ~/.netrc can neither reroute the
  request nor replace the Authorization header.
- The session has a single transport adapter, mounted for the configured base
  URL only, which also re-checks scheme, host and port of every prepared
  request: no other connection target is possible. The base URL is an IP
  literal or a configured host name (see config.py); with
  WHATSAPP_BRIDGE_INTERNAL_HTTP it is always an IPv4 literal, so connecting
  needs no DNS lookup.
- Timeouts: requests' "read" timeout limits each wait for data, not the whole
  call. A slowly dripping response could therefore run much longer, so the
  body is read in chunks against a total deadline and a size limit.
- Configuration is loaded lazily on first use; importing this module performs
  no network access.
"""

import logging
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

import requests
import urllib3

from app_logging import log_event
from config import BridgeSettings, load_bridge_settings


@dataclass(frozen=True)
class BridgeTimeouts:
    connect: float  # TCP connect
    read: float     # max wait for the next data (headers or body chunk)
    total: float    # whole call including the response body


# Text messages and monitor calls; the bridge's own send deadline is 60 s.
DEFAULT_TIMEOUT = BridgeTimeouts(connect=5.0, read=75.0, total=80.0)
# Media upload/download; the bridge's own media deadline is 5 min.
MEDIA_TIMEOUT = BridgeTimeouts(connect=5.0, read=320.0, total=330.0)
# The policy and send checks precede data access and media processing, so they must fail fast.
POLICY_TIMEOUT = BridgeTimeouts(connect=2.0, read=5.0, total=8.0)

MAX_RESPONSE_BYTES = 1 << 20
ALLOWED_PATHS = frozenset({"/api/send", "/api/send/check", "/api/download", "/api/monitor", "/api/policy"})

_settings: Optional[BridgeSettings] = None


class BridgeRedirectError(requests.RequestException):
    """The bridge answered with a redirect, which is never followed."""


class BridgeTotalTimeout(requests.Timeout):
    """The bridge response did not complete within the total deadline."""


class BridgeResponseTooLarge(requests.RequestException):
    """The bridge response exceeded MAX_RESPONSE_BYTES."""


class BridgeTargetError(requests.RequestException):
    """A request would have gone somewhere other than the configured bridge; nothing was sent."""


class _BridgeOnlyAdapter(requests.adapters.HTTPAdapter):
    """Transport adapter that only connects to the configured bridge endpoint."""

    def __init__(self, base_url: str):
        super().__init__()
        target = urllib3.util.parse_url(base_url)
        self._target = (target.scheme, target.host, target.port)

    def send(self, request, **kwargs):
        target = urllib3.util.parse_url(request.url)
        if (target.scheme, target.host, target.port) != self._target or target.auth is not None:
            raise BridgeTargetError("Request target differs from the configured bridge")
        return super().send(request, **kwargs)


def get_settings() -> BridgeSettings:
    global _settings
    if _settings is None:
        _settings = load_bridge_settings()
    return _settings


def reset_settings() -> None:
    """Forget cached settings (used by tests)."""
    global _settings
    _settings = None


_BRIDGE_REQUEST_ID = re.compile(r"[0-9a-f]{32}")


def bridge_request_id(response: Optional[requests.Response]) -> Optional[str]:
    """The bridge-generated request ID, or None if absent or not in the bridge's format."""
    if response is None:
        return None
    value = response.headers.get("X-Request-ID", "")
    return value if _BRIDGE_REQUEST_ID.fullmatch(value) else None


def error_category(exc: BaseException) -> str:
    if isinstance(exc, requests.ConnectTimeout):
        return "connect_timeout"
    if isinstance(exc, requests.Timeout):
        return "timeout"
    if isinstance(exc, requests.ConnectionError):
        return "connection_error"
    if isinstance(exc, BridgeRedirectError):
        return "redirect"
    if isinstance(exc, BridgeResponseTooLarge):
        return "response_too_large"
    if isinstance(exc, BridgeTargetError):
        return "target_mismatch"
    return "request_error"


def _read_body(response: requests.Response, deadline: float) -> None:
    # read1() returns whatever is available after a single receive, so the
    # deadline is checked even if the body trickles in byte by byte
    # (iter_content() would block until a full chunk has arrived).
    chunks = []
    size = 0
    while True:
        try:
            chunk = response.raw.read1(64 * 1024)
        except (urllib3.exceptions.ReadTimeoutError, TimeoutError) as exc:
            raise requests.ReadTimeout(str(exc)) from None
        except urllib3.exceptions.ProtocolError as exc:
            raise requests.ConnectionError("Bridge connection broken while reading the response") from exc
        if time.monotonic() > deadline:
            raise BridgeTotalTimeout("Bridge response exceeded the total time limit")
        if not chunk:
            break
        size += len(chunk)
        if size > MAX_RESPONSE_BYTES:
            raise BridgeResponseTooLarge("Bridge response too large")
        chunks.append(chunk)
    if time.monotonic() > deadline:
        raise BridgeTotalTimeout("Bridge response exceeded the total time limit")
    response._content = b"".join(chunks)
    response._content_consumed = True


def request(
    method: str,
    path: str,
    *,
    json: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, str]] = None,
    timeout: BridgeTimeouts = DEFAULT_TIMEOUT,
) -> requests.Response:
    if path not in ALLOWED_PATHS:
        raise ValueError("Unsupported bridge path")
    settings = get_settings()
    route = path.rsplit("/", 1)[-1]
    start = time.monotonic()
    deadline = start + timeout.total
    response = None
    try:
        with requests.Session() as session:
            session.trust_env = False
            session.adapters.clear()
            session.mount(settings.base_url + "/", _BridgeOnlyAdapter(settings.base_url))
            response = session.request(
                method,
                settings.base_url + path,
                json=json,
                params=params,
                headers={
                    "Authorization": f"Bearer {settings.token}",
                    "Accept": "application/json",
                },
                timeout=(timeout.connect, timeout.read),
                allow_redirects=False,
                stream=True,
            )
            try:
                if response.is_redirect or 300 <= response.status_code < 400:
                    raise BridgeRedirectError(f"Bridge returned an unexpected redirect (HTTP {response.status_code})")
                _read_body(response, deadline)
            finally:
                response.close()
    except requests.RequestException as exc:
        log_event(logging.WARNING, "bridge_request_failed", request_id=bridge_request_id(response), method=method, route=route,
                  error=error_category(exc), duration_ms=int((time.monotonic() - start) * 1000))
        raise
    log_event(logging.INFO, "bridge_request", request_id=bridge_request_id(response), method=method, route=route,
              status=response.status_code, duration_ms=int((time.monotonic() - start) * 1000))
    return response


def get(path: str, **kwargs: Any) -> requests.Response:
    return request("GET", path, **kwargs)


def post(path: str, **kwargs: Any) -> requests.Response:
    return request("POST", path, **kwargs)


def delete(path: str, **kwargs: Any) -> requests.Response:
    return request("DELETE", path, **kwargs)
